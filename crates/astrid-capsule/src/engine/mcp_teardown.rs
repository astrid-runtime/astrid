#[path = "mcp_cleanup.rs"]
mod cleanup;
use async_trait::async_trait;
use cleanup::{Activation, Phase};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

use astrid_mcp::{McpRegistration, SecureMcpClient};

#[async_trait]
pub(super) trait RetirementTarget: Send + Sync {
    fn begin(&self);
    async fn retire(&self) -> Result<(), String>;
}

struct ManagedRegistration {
    client: SecureMcpClient,
    handle: McpRegistration,
}

#[async_trait]
impl RetirementTarget for ManagedRegistration {
    fn begin(&self) {
        self.handle.begin_retirement();
    }

    async fn retire(&self) -> Result<(), String> {
        self.client
            .disconnect_registration(&self.handle)
            .await
            .map_err(|error| error.to_string())
    }
}

struct TeardownState {
    lifecycle: Mutex<Lifecycle>,
    activation_released: Notify,
    completed: Notify,
    #[cfg(test)]
    waiting_for_activation: Notify,
}

struct Lifecycle {
    phase: Phase,
    activation_held: bool,
    active: Option<McpRegistration>,
    registrations: Vec<Box<dyn RetirementTarget>>,
    completion: Option<Result<(), String>>,
}

/// Releases the pending activation independently of success or cancellation.
#[must_use]
pub(super) struct ActivationGuard {
    state: Arc<TeardownState>,
    hold: Option<Activation>,
    pending: Option<McpRegistration>,
}

impl ActivationGuard {
    pub(super) fn record_registration(&mut self, client: SecureMcpClient, handle: McpRegistration) {
        self.record(Box::new(ManagedRegistration {
            client,
            handle: handle.clone(),
        }));
        self.pending = Some(handle);
    }

    pub(super) fn publish_registration(&mut self) {
        let Some(hold) = self.hold.as_ref() else {
            return;
        };
        let mut lifecycle = self.state.lock_lifecycle();
        let Lifecycle { phase, active, .. } = &mut *lifecycle;
        cleanup::publish_hook_registration(phase, hold, active, &mut self.pending);
    }

    pub(super) fn record(&self, target: Box<dyn RetirementTarget>) {
        let mut lifecycle = self.state.lock_lifecycle();
        if !matches!(lifecycle.phase, Phase::Open(_)) {
            target.begin();
        }
        lifecycle.registrations.push(target);
    }
}

impl Drop for ActivationGuard {
    fn drop(&mut self) {
        if let Some(hold) = self.hold.take() {
            let mut lifecycle = self
                .state
                .lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cleanup::release_activation(&mut lifecycle.activation_held, hold);
            drop(lifecycle);
            self.state.activation_released.notify_waiters();
        }
    }
}

impl TeardownState {
    /// Recover the lifecycle lock when a holder has panicked.
    ///
    /// `Drop` still has to clear the activation hold, and the cleanup worker
    /// still has to disconnect the registration and signal completion.
    /// Leaving the poison in place kills that worker, so `unload` waits
    /// forever on a completion signal that never arrives.
    fn lock_lifecycle(&self) -> MutexGuard<'_, Lifecycle> {
        self.lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Durable, shared ownership of one MCP server's teardown.
///
/// The cleanup task owns this state, rather than borrowing the capsule engine,
/// so a timed-out unload or a lingering `Arc<Capsule>` cannot orphan the child.
#[derive(Clone)]
pub(super) struct McpTeardown {
    state: Arc<TeardownState>,
}

impl McpTeardown {
    pub(super) fn new() -> Self {
        Self {
            state: Arc::new(TeardownState {
                lifecycle: Mutex::new(Lifecycle {
                    phase: Phase::Open(None),
                    activation_held: false,
                    active: None,
                    registrations: Vec::new(),
                    completion: None,
                }),
                activation_released: Notify::new(),
                completed: Notify::new(),
                #[cfg(test)]
                waiting_for_activation: Notify::new(),
            }),
        }
    }

    pub(super) fn register(&self, server_id: String) -> Option<ActivationGuard> {
        let mut state = self.state.lock_lifecycle();
        let Lifecycle {
            phase,
            activation_held,
            active,
            ..
        } = &mut *state;
        let hold = cleanup::hold_activation(phase, activation_held, server_id)?;
        *active = None;
        Some(ActivationGuard {
            state: Arc::clone(&self.state),
            hold: Some(hold),
            pending: None,
        })
    }

    pub(super) fn hook_registration(&self) -> Option<McpRegistration> {
        let state = self.state.lock_lifecycle();
        cleanup::hook_registration(&state.phase, state.activation_held, &state.active).cloned()
    }

    pub(super) fn server_id(&self) -> Option<String> {
        self.state.lock_lifecycle().phase.target()
    }

    pub(super) fn retirement_started(&self) -> bool {
        !matches!(self.state.lock_lifecycle().phase, Phase::Open(_))
    }

    pub(super) fn start(&self) {
        let work = {
            let mut state = self.state.lock_lifecycle();
            let Some(work) = state.phase.begin() else {
                return;
            };
            state.active = None;
            for target in &state.registrations {
                target.begin();
            }
            work
        };
        let state = Arc::clone(&self.state);
        astrid_runtime::spawn(async move {
            // Subscribe before testing the hold so the worker wakes even if
            // activation releases it before the worker polls the notification.
            // The worker then parks until the activation guard settles. This
            // loop does not time that park out. The only bound is the
            // activation timeout fixed in `activate_and_wait_ready`
            // (`crates/astrid-kernel/src/lib.rs`). A forgotten activation
            // future parks cleanup until that function's timeout. The wait is
            // component hardening: `activate` takes `&mut self` and engines
            // are owned values, so the kernel's cancel and unload paths
            // cannot overlap a live activation today.
            loop {
                let released = state.activation_released.notified();
                if !state.lock_lifecycle().activation_held {
                    break;
                }
                #[cfg(test)]
                state.waiting_for_activation.notify_one();
                released.await;
            }
            let registrations = std::mem::take(&mut state.lock_lifecycle().registrations);
            let mut result = Ok(());
            for target in registrations {
                result = result.and(target.retire().await);
            }
            let completed = {
                let mut lifecycle = state.lock_lifecycle();
                let held = lifecycle.activation_held;
                let completion =
                    cleanup::report_retirement(&mut lifecycle.phase, held, work, result);
                let completed = completion.is_some();
                lifecycle.completion = completion;
                completed
            };
            if completed {
                state.completed.notify_waiters();
            }
        });
    }

    #[cfg(test)]
    pub(super) async fn wait_until_cleanup_parks(&self) {
        self.state.waiting_for_activation.notified().await;
    }

    pub(super) async fn wait(&self) -> Result<(), String> {
        self.start();
        loop {
            let completed = self.state.completed.notified();
            let result = self.state.lock_lifecycle().completion.clone();
            if let Some(result) = result {
                return result;
            }
            completed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct PendingRetirement {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl RetirementTarget for PendingRetirement {
        fn begin(&self) {}

        async fn retire(&self) -> Result<(), String> {
            self.entered.notify_one();
            self.release.notified().await;
            Err("native cleanup unconfirmed".to_owned())
        }
    }

    #[tokio::test]
    async fn retirement_before_registration_completes_without_disconnect() {
        let teardown = McpTeardown::new();
        let (first, second) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(teardown.wait(), teardown.wait())
        })
        .await
        .unwrap();
        assert_eq!(first, Ok(()));
        assert_eq!(second, Ok(()));
        assert!(teardown.register("late-server".to_owned()).is_none());
    }

    #[tokio::test]
    async fn retirement_waits_for_activation_and_reports_the_owned_cleanup_result() {
        let teardown = McpTeardown::new();
        let activation = teardown.register("capsule:test".to_owned()).unwrap();
        assert!(teardown.register("other-server".to_owned()).is_none());
        teardown.start();
        tokio::time::timeout(
            Duration::from_secs(1),
            teardown.state.waiting_for_activation.notified(),
        )
        .await
        .unwrap();
        assert!(teardown.retirement_started());
        assert_eq!(teardown.server_id().as_deref(), Some("capsule:test"));

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        activation.record(Box::new(PendingRetirement {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }));
        drop(activation);
        tokio::time::timeout(Duration::from_secs(1), entered.notified())
            .await
            .unwrap();
        let waiter = teardown.clone();
        drop(teardown);
        release.notify_one();

        let result = tokio::time::timeout(Duration::from_secs(1), waiter.wait())
            .await
            .unwrap();
        assert_eq!(result, Err("native cleanup unconfirmed".to_owned()));
        assert_eq!(waiter.wait().await, result);
        assert!(waiter.register("late-server".to_owned()).is_none());
    }

    #[test]
    fn dropping_a_guard_releases_a_poisoned_hold() {
        let teardown = McpTeardown::new();
        let activation = teardown
            .register("capsule:poison".to_owned())
            .expect("open phase accepts the activation hold");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = teardown.state.lifecycle.lock().expect("lock before poison");
            panic!("poison the teardown lock");
        }));
        assert!(panicked.is_err());
        drop(activation);
        let lifecycle = teardown
            .state
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!lifecycle.activation_held);
    }

    #[tokio::test]
    async fn cancelled_cleanup_waiter_does_not_consume_retirement_completion() {
        let teardown = McpTeardown::new();
        let activation = teardown.register("capsule:test".to_owned()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        activation.record(Box::new(PendingRetirement {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }));
        drop(activation);

        let first = tokio::spawn({
            let teardown = teardown.clone();
            async move { teardown.wait().await }
        });
        let deadline = Duration::from_secs(5);
        tokio::time::timeout(deadline, entered.notified())
            .await
            .unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        release.notify_one();
        let (left, right) = tokio::time::timeout(deadline, async {
            tokio::join!(teardown.wait(), teardown.wait())
        })
        .await
        .unwrap();
        assert_eq!(left, Err("native cleanup unconfirmed".to_owned()));
        assert_eq!(right, left);
        assert!(teardown.register("late-server".to_owned()).is_none());
    }

    #[tokio::test]
    async fn retirement_completes_after_a_poisoned_lifecycle_lock() {
        let teardown = McpTeardown::new();
        let activation = teardown.register("capsule:held".to_owned()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        activation.record(Box::new(PendingRetirement {
            entered,
            release: Arc::clone(&release),
        }));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = teardown.state.lifecycle.lock().expect("lock before poison");
            panic!("poison the teardown lock");
        }));
        assert!(panicked.is_err());
        assert!(teardown.state.lifecycle.lock().is_err());
        drop(activation);
        release.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(1), teardown.wait())
            .await
            .expect("retirement must report completion after recovering the poisoned lock");
        assert_eq!(result, Err("native cleanup unconfirmed".to_owned()));
    }
}
