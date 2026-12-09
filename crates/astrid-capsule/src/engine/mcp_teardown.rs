#[path = "mcp_cleanup.rs"]
mod cleanup;
use cleanup::Phase;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Notify;
use tracing::warn;

use astrid_mcp::SecureMcpClient;

#[async_trait]
pub(super) trait DisconnectOps: Send + Sync {
    async fn disconnect(&self, server_id: &str) -> Result<(), String>;
    async fn is_running(&self, server_id: &str) -> bool;
}

#[async_trait]
impl DisconnectOps for SecureMcpClient {
    async fn disconnect(&self, server_id: &str) -> Result<(), String> {
        SecureMcpClient::disconnect(self, server_id)
            .await
            .map_err(|error| error.to_string())
    }

    async fn is_running(&self, server_id: &str) -> bool {
        self.inner().is_server_running(server_id).await
    }
}

struct TeardownState {
    ops: Arc<dyn DisconnectOps>,
    lifecycle: Mutex<Lifecycle>,
    activation_released: Notify,
    completed: Notify,
    #[cfg(test)]
    waiting_for_activation: Notify,
}

struct Lifecycle {
    phase: Phase,
    activation_held: bool,
}

impl TeardownState {
    /// Recover the lifecycle lock when a holder has panicked.
    ///
    /// `Drop` still has to clear the activation hold, and the cleanup worker
    /// still has to disconnect the registration and signal completion.
    /// Leaving the poison in place kills that worker, so `unload` waits
    /// forever on a completion signal that never arrives.
    ///
    /// Recovery logs one warning. It is the only record that ties a recovery
    /// to this teardown, and it names the server while the phase still carries
    /// one. The poison itself is never cleared, so every later acquisition
    /// recovers and logs again until the state is rebuilt.
    fn lock_lifecycle(&self) -> MutexGuard<'_, Lifecycle> {
        self.lifecycle.lock().unwrap_or_else(|poisoned| {
            let guard = poisoned.into_inner();
            if let Some(server) = guard.phase.target() {
                warn!(
                    server = %server,
                    "MCP teardown lifecycle lock was poisoned; recovering"
                );
            } else {
                warn!("MCP teardown lifecycle lock was poisoned; recovering");
            }
            guard
        })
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

/// Holds the registered name until activation finishes or is cancelled.
///
/// Dropping the guard releases a cleanup worker that was already elected.
/// It does not elect one. The worker parks until this guard settles. The
/// only bound on that wait is the activation timeout fixed in
/// `activate_and_wait_ready` (`crates/astrid-kernel/src/lib.rs`). A forgotten
/// activation future parks cleanup until that timeout.
///
/// The guarded interleaving is component hardening. `activate` takes
/// `&mut self` and engines are owned values, so the kernel's cancel and
/// unload paths cannot overlap a live activation today.
#[must_use]
pub(super) struct ActivationGuard {
    state: Arc<TeardownState>,
}

impl Drop for ActivationGuard {
    fn drop(&mut self) {
        self.state.lock_lifecycle().activation_held = false;
        self.state.activation_released.notify_waiters();
    }
}

impl McpTeardown {
    pub(super) fn new(client: SecureMcpClient) -> Self {
        Self::with_ops(Arc::new(client))
    }

    #[cfg(test)]
    pub(super) fn from_ops(ops: Arc<dyn DisconnectOps>) -> Self {
        Self::with_ops(ops)
    }

    fn with_ops(ops: Arc<dyn DisconnectOps>) -> Self {
        Self {
            state: Arc::new(TeardownState {
                ops,
                lifecycle: Mutex::new(Lifecycle {
                    phase: Phase::Open(None),
                    activation_held: false,
                }),
                activation_released: Notify::new(),
                completed: Notify::new(),
                #[cfg(test)]
                waiting_for_activation: Notify::new(),
            }),
        }
    }

    pub(super) fn register(&self, server_id: String) -> Option<ActivationGuard> {
        // Keep the hold and registration under the same lock as cleanup
        // election. An elected worker sees the complete registered attempt.
        let mut lifecycle = self.state.lock_lifecycle();
        if lifecycle.activation_held || !lifecycle.phase.register(server_id) {
            return None;
        }
        lifecycle.activation_held = true;
        Some(ActivationGuard {
            state: Arc::clone(&self.state),
        })
    }

    pub(super) fn server_id(&self) -> Option<String> {
        self.state.lock_lifecycle().phase.target()
    }

    pub(super) fn retirement_started(&self) -> bool {
        !matches!(self.state.lock_lifecycle().phase, Phase::Open(_))
    }

    pub(super) fn start(&self) {
        let Some(work) = self.state.lock_lifecycle().phase.begin() else {
            return;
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
            if let Some(server_id) = work.target() {
                let mut retry_delay = Duration::from_millis(25);
                loop {
                    match state.ops.disconnect(server_id).await {
                        Ok(()) => break,
                        Err(_error) if !state.ops.is_running(server_id).await => break,
                        Err(error) => {
                            warn!(
                                server = %server_id,
                                %error,
                                "MCP teardown failed while server is still present; retrying"
                            );
                            tokio::time::sleep(retry_delay).await;
                            retry_delay = retry_delay
                                .checked_mul(2)
                                .unwrap_or(Duration::from_secs(1))
                                .min(Duration::from_secs(1));
                        },
                    }
                }
            }
            if state.lock_lifecycle().phase.finish(work) {
                state.completed.notify_waiters();
            }
        });
    }

    #[cfg(test)]
    pub(super) async fn wait_until_cleanup_parks(&self) {
        self.state.waiting_for_activation.notified().await;
    }

    pub(super) async fn wait(&self) {
        self.start();
        loop {
            let completed = self.state.completed.notified();
            if matches!(self.state.lock_lifecycle().phase, Phase::Done) {
                return;
            }
            completed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Counts every WARN event the current subscriber sees.
    ///
    /// Each event records the last `server` field visited on it, or `None`
    /// when that event named no server.
    #[derive(Clone)]
    struct WarningCounter {
        warnings: Arc<AtomicUsize>,
        servers: Arc<Mutex<Vec<Option<String>>>>,
    }

    /// Last `server` value visited on one event.
    struct ServerField(Option<String>);

    impl tracing::field::Visit for ServerField {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "server" {
                self.0 = Some(value.to_owned());
            }
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "server" {
                self.0 = Some(format!("{value:?}"));
            }
        }
    }

    impl tracing::Subscriber for WarningCounter {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() != tracing::Level::WARN {
                return;
            }
            let mut server = ServerField(None);
            event.record(&mut server);
            self.warnings.fetch_add(1, Ordering::SeqCst);
            self.servers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(server.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn lock_recovery_logs_one_warning_per_poisoned_acquisition() {
        let teardown = McpTeardown::with_ops(Arc::new(LatePublication {
            attempts: AtomicUsize::new(0),
            running: AtomicBool::new(true),
        }));
        let warnings = Arc::new(AtomicUsize::new(0));
        let servers = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(
            WarningCounter {
                warnings: warnings.clone(),
                servers: servers.clone(),
            },
            || {
                // With one live dispatcher, the callsite registry rebuilds
                // interest from the calling thread's default. Another test thread
                // registering this callsite would then cache it as never. A second
                // live dispatcher makes a rebuild that starts after its
                // registration consult the registry list, which includes this
                // subscriber.
                tracing::subscriber::with_default(
                    WarningCounter {
                        warnings: warnings.clone(),
                        servers: servers.clone(),
                    },
                    || {
                        tracing::callsite::rebuild_interest_cache();
                        let activation = teardown.register("capsule:held".to_string());
                        assert!(activation.is_some());
                        assert_eq!(teardown.server_id().as_deref(), Some("capsule:held"));
                        assert!(!teardown.retirement_started());
                        assert_eq!(
                            warnings.load(Ordering::SeqCst),
                            0,
                            "a healthy lock must not log a recovery"
                        );
                        let panicked =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let _held =
                                    teardown.state.lifecycle.lock().expect("lock before poison");
                                panic!("poison the teardown lock");
                            }));
                        assert!(panicked.is_err());
                        assert_eq!(teardown.server_id().as_deref(), Some("capsule:held"));
                        assert_eq!(teardown.server_id().as_deref(), Some("capsule:held"));
                        assert_eq!(
                            warnings.load(Ordering::SeqCst),
                            2,
                            "each acquisition after the poison logs one recovery"
                        );
                        assert_eq!(
                            servers
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .as_slice(),
                            [
                                Some(String::from("capsule:held")),
                                Some(String::from("capsule:held")),
                            ]
                            .as_slice(),
                            "each recovery names the server the phase still carries"
                        );
                    },
                );
            },
        );
    }

    struct FailingOnceDisconnect {
        attempts: AtomicUsize,
        first_attempt: Notify,
        release_first: Notify,
        running: AtomicBool,
    }

    #[async_trait]
    impl DisconnectOps for FailingOnceDisconnect {
        async fn disconnect(&self, server_id: &str) -> Result<(), String> {
            assert_eq!(server_id, "capsule:test");
            if self.attempts.fetch_add(1, Ordering::AcqRel) == 0 {
                self.first_attempt.notify_one();
                self.release_first.notified().await;
                Err("injected transient failure".to_string())
            } else {
                self.running.store(false, Ordering::Release);
                Ok(())
            }
        }

        async fn is_running(&self, server_id: &str) -> bool {
            assert_eq!(server_id, "capsule:test");
            self.running.load(Ordering::Acquire)
        }
    }

    struct LatePublication {
        attempts: AtomicUsize,
        running: AtomicBool,
    }

    #[async_trait]
    impl DisconnectOps for LatePublication {
        async fn disconnect(&self, server_id: &str) -> Result<(), String> {
            assert_eq!(server_id, "capsule:held");
            self.attempts.fetch_add(1, Ordering::AcqRel);
            if !self.running.swap(false, Ordering::AcqRel) {
                return Err("registration is not in the manager".into());
            }
            Ok(())
        }

        async fn is_running(&self, server_id: &str) -> bool {
            assert_eq!(server_id, "capsule:held");
            self.running.load(Ordering::Acquire)
        }
    }

    #[tokio::test]
    async fn retirement_before_registration_completes_without_disconnect() {
        let ops = Arc::new(FailingOnceDisconnect {
            attempts: AtomicUsize::new(0),
            first_attempt: Notify::new(),
            release_first: Notify::new(),
            running: AtomicBool::new(false),
        });
        let teardown = McpTeardown::with_ops(ops.clone());
        let ((), ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(teardown.wait(), teardown.wait())
        })
        .await
        .expect("both waiters should observe empty retirement");
        assert!(teardown.register("late-server".to_string()).is_none());
        assert_eq!(ops.attempts.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn cancellation_retries_to_absence_and_remains_awaitable_after_owner_drop() {
        let ops = Arc::new(FailingOnceDisconnect {
            attempts: AtomicUsize::new(0),
            first_attempt: Notify::new(),
            release_first: Notify::new(),
            running: AtomicBool::new(true),
        });
        let teardown = McpTeardown::with_ops(ops.clone());
        let activation = teardown
            .register("capsule:test".to_string())
            .expect("registration precedes cancellation");
        drop(activation);
        assert!(!teardown.retirement_started());
        assert_eq!(ops.attempts.load(Ordering::Acquire), 0);
        let waiter = teardown.clone();
        teardown.start();

        ops.first_attempt.notified().await;
        assert!(teardown.register("other-server".to_string()).is_none());
        assert_eq!(teardown.server_id().as_deref(), Some("capsule:test"));
        teardown.start();
        drop(teardown);
        ops.release_first.notify_one();

        tokio::time::timeout(Duration::from_secs(1), waiter.wait())
            .await
            .expect("durable cleanup should complete");
        assert_eq!(ops.attempts.load(Ordering::Acquire), 2);
        assert!(!ops.running.load(Ordering::Acquire));
        assert_eq!(waiter.server_id(), None);
        assert!(waiter.register("late-server".to_string()).is_none());
    }

    #[tokio::test]
    async fn cleanup_waits_for_activation_to_publish_the_frozen_registration() {
        let ops = Arc::new(LatePublication {
            attempts: AtomicUsize::new(0),
            running: AtomicBool::new(false),
        });
        let teardown = McpTeardown::with_ops(ops.clone());
        let activation = teardown
            .register("capsule:held".to_string())
            .expect("activation owns the registration");
        assert!(teardown.register("other-server".to_string()).is_none());
        teardown.start();
        assert!(teardown.retirement_started());

        tokio::time::timeout(
            Duration::from_secs(10),
            teardown.state.waiting_for_activation.notified(),
        )
        .await
        .expect("cleanup must park while activation holds the registration");
        assert!(teardown.register("other-server".to_string()).is_none());
        assert_eq!(teardown.server_id().as_deref(), Some("capsule:held"));
        assert_eq!(ops.attempts.load(Ordering::Acquire), 0);

        ops.running.store(true, Ordering::Release);
        drop(activation);
        tokio::time::timeout(Duration::from_secs(10), teardown.wait())
            .await
            .expect("cleanup must finish after activation releases the registration");

        assert!(!ops.running.load(Ordering::Acquire));
        assert_eq!(teardown.server_id(), None);
        teardown.wait().await;
        assert_eq!(ops.attempts.load(Ordering::Acquire), 1);
    }

    #[test]
    fn dropping_a_guard_releases_a_poisoned_hold() {
        let ops = Arc::new(LatePublication {
            attempts: AtomicUsize::new(0),
            running: AtomicBool::new(false),
        });
        let teardown = McpTeardown::with_ops(ops);
        let activation = teardown
            .register("capsule:poison".to_string())
            .expect("open phase accepts the registration");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = teardown.state.lifecycle.lock().expect("lock before poison");
            panic!("poison the teardown lock");
        }));
        assert!(
            panicked.is_err(),
            "the holder must panic to poison the lock"
        );
        drop(activation);
        let lifecycle = teardown
            .state
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(!lifecycle.activation_held);
    }

    #[tokio::test]
    async fn unload_returns_after_a_poisoned_lifecycle_lock() {
        let ops = Arc::new(LatePublication {
            attempts: AtomicUsize::new(0),
            running: AtomicBool::new(true),
        });
        let teardown = McpTeardown::with_ops(ops.clone());
        let activation = teardown
            .register("capsule:held".to_string())
            .expect("open phase accepts the registration");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = teardown.state.lifecycle.lock().expect("lock before poison");
            panic!("poison the teardown lock");
        }));
        assert!(
            panicked.is_err(),
            "the holder must panic to poison the lock"
        );
        // The two method sites recover the lock only if they are called while
        // it is poisoned: `register` refuses while the hold is taken, and the
        // phase is still open before cleanup is elected. The worker sites are
        // recovered by the wait below.
        assert!(
            teardown.register("late-server".to_string()).is_none(),
            "a held activation must refuse a second registration after the poison"
        );
        assert!(
            !teardown.retirement_started(),
            "retirement must not read as started before cleanup is elected"
        );
        drop(activation);
        // After the method recoveries and the guard's own recovery, the lock
        // must still be poisoned, so the worker sites that `wait` runs next
        // recover it too.
        assert!(
            teardown.state.lifecycle.lock().is_err(),
            "cleanup must observe a lock that is still poisoned"
        );

        // `unload` returns only after this wait. A worker that panics on the
        // poisoned lock never signals completion, and this call would hang.
        // The bound is only a hang detector; the asserts below decide the pass.
        tokio::time::timeout(Duration::from_secs(10), teardown.wait())
            .await
            .expect("unload's wait must return after a poisoned lifecycle lock");
        assert_eq!(ops.attempts.load(Ordering::Acquire), 1);
        assert!(!ops.running.load(Ordering::Acquire));
        assert_eq!(teardown.server_id(), None);
    }
}
