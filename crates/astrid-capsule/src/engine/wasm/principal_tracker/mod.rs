//! Counts admitted operations until retirement can reclaim principal state.

use std::sync::Arc;

mod state;
use state::PrincipalInvocation;

#[derive(Default)]
pub(in crate::engine) struct PrincipalInvocationTracker {
    state: std::sync::Mutex<TrackerState>,
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct TrackerState {
    retired: bool,
    entries: std::collections::HashMap<astrid_core::PrincipalId, PrincipalInvocation>,
}

pub(crate) struct PrincipalInvocationGuard {
    tracker: Arc<PrincipalInvocationTracker>,
    principal: Option<astrid_core::PrincipalId>,
}

#[cfg(test)]
pub(crate) struct QuiescenceObservationHook {
    pub(crate) observed: tokio::sync::oneshot::Sender<()>,
    pub(crate) resume: tokio::sync::oneshot::Receiver<()>,
}

impl PrincipalInvocationTracker {
    pub(super) fn begin(
        self: &Arc<Self>,
        principal: &astrid_core::PrincipalId,
    ) -> Option<PrincipalInvocationGuard> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let principal = state::acquire_for_instance(state.retired, &mut state.entries, principal)?;
        Some(PrincipalInvocationGuard {
            tracker: Arc::clone(self),
            principal: Some(principal),
        })
    }

    pub(super) fn retire(&self, principal: &astrid_core::PrincipalId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state::retire_locked(&mut state.entries, principal.clone());
    }

    pub(super) fn retire_all(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired = true;
    }

    pub(super) async fn wait_for_all(&self) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entries
                .values()
                .all(|entry| entry.active() == 0)
            {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn resume(&self, principal: &astrid_core::PrincipalId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state::drain_locked(
            &mut state.entries,
            principal.clone(),
            state::DrainAction::Resume,
        );
    }

    pub(super) fn active(&self, principal: &astrid_core::PrincipalId) -> usize {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state::active_locked(&state.entries, principal)
    }

    pub(super) async fn wait_for_quiescence(&self, principal: &astrid_core::PrincipalId) {
        self.wait_for_quiescence_inner(
            principal,
            #[cfg(test)]
            None,
        )
        .await;
    }

    async fn wait_for_quiescence_inner(
        &self,
        principal: &astrid_core::PrincipalId,
        #[cfg(test)] mut observation_hook: Option<QuiescenceObservationHook>,
    ) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            // notify_waiters does not retain a permit for a future that has
            // not registered yet. Register before sampling active, otherwise
            // the final guard can drop between the sample and first poll and
            // leave retirement asleep after the principal is already drained.
            notified.as_mut().enable();
            let active = self.active(principal);
            #[cfg(test)]
            if let Some(hook) = observation_hook.take() {
                let _ = hook.observed.send(());
                let _ = hook.resume.await;
            }
            if active == 0 {
                return;
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn wait_for_quiescence_with_observation_hook(
        &self,
        principal: &astrid_core::PrincipalId,
        hook: QuiescenceObservationHook,
    ) {
        self.wait_for_quiescence_inner(principal, Some(hook)).await;
    }
}

impl PrincipalInvocationGuard {
    /// Admit a worker start against the same retirement lock as this guard.
    pub(super) fn may_start(&self) -> bool {
        let Some(principal) = self.principal.as_ref() else {
            return false;
        };
        let state = self
            .tracker
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state::may_start_locked(state.retired, &state.entries, principal)
    }

    pub(super) fn belongs_to(
        &self,
        tracker: &Arc<PrincipalInvocationTracker>,
        principal: &astrid_core::PrincipalId,
    ) -> bool {
        state::covers(
            &self.tracker,
            self.principal.as_ref(),
            tracker,
            principal,
            Arc::ptr_eq,
        )
    }
}

impl Drop for PrincipalInvocationGuard {
    fn drop(&mut self) {
        let Some(principal) = self.principal.take() else {
            return;
        };
        let mut state = self
            .tracker
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state::drain_locked(&mut state.entries, principal, state::DrainAction::Finish);
        drop(state);
        self.tracker.changed.notify_waiters();
    }
}
#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::PrincipalInvocationTracker;

    #[tokio::test]
    async fn instance_retirement_drains_unregistered_principals() {
        let tracker = Arc::new(PrincipalInvocationTracker::default());
        let caller = astrid_core::PrincipalId::new("unregistered-caller").unwrap();
        let admitted = tracker.begin(&caller).unwrap();
        tracker.retire_all();
        assert!(tracker.begin(&caller).is_none());
        assert!(
            tracker
                .begin(&astrid_core::PrincipalId::default())
                .is_none()
        );
        let mut wait = Box::pin(tracker.wait_for_all());
        assert!(
            std::future::Future::poll(
                wait.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        drop(admitted);
        wait.await;
    }
}
