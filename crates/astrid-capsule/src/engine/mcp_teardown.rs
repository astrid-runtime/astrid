#[path = "mcp_cleanup.rs"]
mod cleanup;
use cleanup::{Activation, Phase};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Notify;
use tracing::warn;

use astrid_mcp::SecureMcpClient;

#[async_trait]
trait DisconnectOps: Send + Sync {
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

/// Releases the pending activation independently of success or cancellation.
#[must_use]
pub(super) struct ActivationGuard {
    state: Arc<TeardownState>,
    hold: Option<Activation>,
}

impl Drop for ActivationGuard {
    fn drop(&mut self) {
        if let Some(hold) = self.hold.take() {
            let mut lifecycle = self
                .state
                .lifecycle
                .lock()
                .expect("MCP teardown lock poisoned");
            cleanup::release_activation(&mut lifecycle.activation_held, hold);
            drop(lifecycle);
            self.state.activation_released.notify_waiters();
        }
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
    pub(super) fn new(client: SecureMcpClient) -> Self {
        Self::with_ops(Arc::new(client))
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
        let mut state = self
            .state
            .lifecycle
            .lock()
            .expect("MCP teardown lock poisoned");
        let Lifecycle {
            phase,
            activation_held,
        } = &mut *state;
        let hold = cleanup::hold_activation(phase, activation_held, server_id)?;
        Some(ActivationGuard {
            state: Arc::clone(&self.state),
            hold: Some(hold),
        })
    }

    pub(super) fn server_id(&self) -> Option<String> {
        self.state
            .lifecycle
            .lock()
            .expect("MCP teardown lock poisoned")
            .phase
            .target()
    }

    pub(super) fn retirement_started(&self) -> bool {
        !matches!(
            self.state
                .lifecycle
                .lock()
                .expect("MCP teardown lock poisoned")
                .phase,
            Phase::Open(_)
        )
    }

    pub(super) fn start(&self) {
        let Some(work) = self
            .state
            .lifecycle
            .lock()
            .expect("MCP teardown lock poisoned")
            .phase
            .begin()
        else {
            return;
        };
        let state = Arc::clone(&self.state);
        astrid_runtime::spawn(async move {
            loop {
                let released = state.activation_released.notified();
                if !state
                    .lifecycle
                    .lock()
                    .expect("MCP teardown lock poisoned")
                    .activation_held
                {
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
            let completed = {
                let mut lifecycle = state.lifecycle.lock().expect("MCP teardown lock poisoned");
                let held = lifecycle.activation_held;
                cleanup::finish_after_activation(&mut lifecycle.phase, held, work)
            };
            if completed {
                state.completed.notify_waiters();
            }
        });
    }

    pub(super) async fn wait(&self) {
        self.start();
        loop {
            let completed = self.state.completed.notified();
            if matches!(
                self.state
                    .lifecycle
                    .lock()
                    .expect("MCP teardown lock poisoned")
                    .phase,
                Phase::Done
            ) {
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
    async fn retirement_waits_for_the_pending_activation_guard() {
        let ops = Arc::new(FailingOnceDisconnect {
            attempts: AtomicUsize::new(0),
            first_attempt: Notify::new(),
            release_first: Notify::new(),
            running: AtomicBool::new(false),
        });
        let teardown = McpTeardown::with_ops(ops.clone());
        let activation = teardown.register("capsule:test".to_string()).unwrap();
        assert!(teardown.register("other-server".to_string()).is_none());
        teardown.start();
        tokio::time::timeout(
            Duration::from_secs(1),
            teardown.state.waiting_for_activation.notified(),
        )
        .await
        .unwrap();
        assert!(teardown.retirement_started());
        assert_eq!(ops.attempts.load(Ordering::Acquire), 0);
        assert_eq!(teardown.server_id().as_deref(), Some("capsule:test"));
        ops.running.store(true, Ordering::Release);
        drop(activation);
        ops.release_first.notify_one();
        tokio::time::timeout(Duration::from_secs(1), teardown.wait())
            .await
            .unwrap();
        assert_eq!(ops.attempts.load(Ordering::Acquire), 2);
        assert!(!ops.running.load(Ordering::Acquire));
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
        let activation = teardown.register("capsule:test".to_string()).unwrap();
        drop(activation);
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
}
