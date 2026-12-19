//! Shared publication gate for staged routed subscriptions.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use astrid_types::Topic;
use astrid_types::ipc::{RequestOwnerId, ResponseTicket};
use uuid::Uuid;

mod state;

impl std::fmt::Debug for state::GateState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.observe().fmt(f)
    }
}

/// Admission gate shared by every routed subscription owned by one runtime.
///
/// A staged runtime can create its subscriptions and become internally ready
/// while this gate is closed. Publishing the runtime opens the same atomic gate
/// for every route without rebuilding subscriptions or draining a pre-publish
/// backlog (closed routes reject events during matching and enqueue).
#[derive(Clone, Debug)]
pub struct RouteAdmissionGate {
    state: Arc<state::GateState>,
    response_live: Arc<AtomicBool>,
    commit: Arc<parking_lot::Mutex<()>>,
    retired: Arc<tokio::sync::Notify>,
}

/// Short synchronous publication guard. Never retain it across an admission
/// wait or invoke external observers while holding it.
pub struct RouteCommitGuard {
    _guard: parking_lot::ArcMutexGuard<parking_lot::RawMutex, ()>,
}

impl RouteAdmissionGate {
    /// Construct a gate for an already-published runtime.
    #[must_use]
    pub fn published() -> Self {
        Self {
            state: Arc::new(state::GateState::new(true)),
            response_live: Arc::new(AtomicBool::new(true)),
            commit: Arc::new(parking_lot::Mutex::new(())),
            retired: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Construct a closed gate for a staged runtime.
    #[must_use]
    pub fn staged() -> Self {
        Self {
            state: Arc::new(state::GateState::new(false)),
            response_live: Arc::new(AtomicBool::new(false)),
            commit: Arc::new(parking_lot::Mutex::new(())),
            retired: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Atomically admit future matching events on every route sharing this gate.
    pub fn publish(&self) {
        let _guard = self.commit.lock();
        self.state.publish();
        if state::admits(self.state.observe()) {
            self.response_live.store(true, Ordering::Release);
        }
    }

    /// Atomically reject all future events for a retiring runtime.
    pub fn retire(&self) {
        let _guard = self.commit.lock();
        self.response_live.store(false, Ordering::Release);
        self.state.retire();
        self.retired.notify_waiters();
    }

    /// Whether this runtime's routes currently admit external events.
    #[must_use]
    pub fn is_published(&self) -> bool {
        state::admits(self.state.observe())
    }

    /// Linearize delivery after extracting the payload from its private queue.
    pub(super) fn release<T>(&self, pending: T) -> Option<T> {
        state::release(self.state.observe(), pending)
    }

    /// Mint host-only reply authority for this exact live runtime generation.
    #[must_use]
    pub fn response_ticket(
        &self,
        topic: Topic,
        principal: String,
        owner: RequestOwnerId,
        source_id: Uuid,
        generation: u64,
    ) -> Option<ResponseTicket> {
        let _guard = self.commit_guard()?;
        Some(ResponseTicket::from_host_generation(
            topic,
            principal,
            owner,
            source_id,
            generation,
            Arc::downgrade(&self.response_live),
        ))
    }

    /// Wait for permanent retirement, including retirement before registration.
    /// A staged generation has not retired and remains pending.
    /// Used by idle consumers to release generation ownership on retirement.
    pub async fn wait_until_retired(&self) {
        loop {
            let notified = self.retired.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.state.observe() == state::RETIRED {
                return;
            }
            notified.await;
        }
    }

    /// Fence a reserved publication against concurrent retirement. A closed
    /// generation cannot be replaced by another generation's gate.
    #[must_use]
    pub fn commit_guard(&self) -> Option<RouteCommitGuard> {
        let guard = self.commit.lock_arc();
        state::release(self.state.observe(), RouteCommitGuard { _guard: guard })
    }
    /// Acquire the route generation for a short queue commit without waiting.
    pub(crate) fn try_commit_guard(&self) -> Option<RouteCommitGuard> {
        let guard = self.commit.try_lock_arc()?;
        state::release(self.state.observe(), RouteCommitGuard { _guard: guard })
    }
}

impl Default for RouteAdmissionGate {
    fn default() -> Self {
        Self::published()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn staged_and_published_generations_do_not_signal_retirement() {
        let gate = RouteAdmissionGate::staged();
        let mut retired = Box::pin(gate.wait_until_retired());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut retired)
                .await
                .is_err()
        );
        gate.publish();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut retired)
                .await
                .is_err()
        );
        gate.retire();
        tokio::time::timeout(std::time::Duration::from_secs(1), retired)
            .await
            .unwrap();
        gate.publish();
        assert!(!gate.is_published(), "a retired generation cannot reopen");
        gate.wait_until_retired().await;
    }

    #[test]
    fn retirement_is_terminal_across_clones_while_a_new_generation_can_publish() {
        let old = RouteAdmissionGate::staged();
        let publisher = old.clone();
        let retiree = old.clone();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                publisher.publish();
            });
            start.wait();
            retiree.retire();
        });

        // Exercise a late publication through a clone regardless of which thread won.
        publisher.publish();
        let replacement = RouteAdmissionGate::staged();
        replacement.publish();
        assert!(replacement.commit_guard().is_some());
        assert!(old.commit_guard().is_none());
        assert!(publisher.release(17).is_none());
    }

    #[test]
    fn retirement_waits_for_short_commit_guard_and_then_refuses_new_commits() {
        let gate = RouteAdmissionGate::published();
        let guard = gate.commit_guard().expect("published generation");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (retired_tx, retired_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                entered_tx.send(()).unwrap();
                gate.retire();
                retired_tx.send(()).unwrap();
            });
            entered_rx.recv().unwrap();
            assert!(
                retired_rx
                    .recv_timeout(std::time::Duration::from_millis(10))
                    .is_err()
            );
            drop(guard);
            retired_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap();
        });
        assert!(!gate.is_published());
        assert!(gate.commit_guard().is_none());
    }

    #[test]
    fn response_ticket_expires_when_generation_is_retired_or_dropped() {
        let topic = Topic::kernel_response("request-id");
        let owner = RequestOwnerId::generate();
        let source = Uuid::new_v4();
        let gate = RouteAdmissionGate::published();
        let ticket = gate
            .response_ticket(topic.clone(), "alice".into(), owner, source, 7)
            .unwrap();
        assert!(ticket.authorizes(&topic, "alice", Some(owner), source, Some(7)));
        assert!(crate::ipc::ticket_authorizes(
            &ticket,
            &topic,
            "alice",
            Some(owner),
            source,
            Some(7),
        ));
        assert!(crate::ipc::ticket_matches_frame(
            &ticket,
            &topic,
            "alice",
            Some(owner),
            source,
        ));
        assert!(!crate::ipc::ticket_authorizes(
            &ticket,
            &topic,
            "alice",
            Some(owner),
            source,
            Some(8),
        ));
        gate.retire();
        assert!(!ticket.is_live());
        assert!(!crate::ipc::ticket_matches_frame(
            &ticket,
            &topic,
            "alice",
            Some(owner),
            source,
        ));
        gate.publish();
        assert!(
            !ticket.is_live(),
            "retired generation cannot revive its ticket"
        );

        let gate = RouteAdmissionGate::published();
        let ticket = gate
            .response_ticket(topic, "alice".into(), owner, source, 8)
            .unwrap();
        drop(gate);
        assert!(!ticket.is_live());
    }
}
