//! Admission and drain tracking for in-flight principal invocations.
//!
//! The tracker types stay on the engine. Callers outside this module reach
//! the same operations through the parent.

use std::sync::Arc;

#[cfg(test)]
use super::QuiescenceObservationHook;
use super::{PrincipalInvocationGuard, PrincipalInvocationTracker};

impl PrincipalInvocationTracker {
    pub(super) fn begin(
        self: &Arc<Self>,
        principal: &astrid_core::PrincipalId,
    ) -> Option<PrincipalInvocationGuard> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.retired_all || state.retired.contains(principal) {
            return None;
        }
        *state.active.entry(principal.clone()).or_default() += 1;
        Some(PrincipalInvocationGuard {
            tracker: Arc::clone(self),
            principal: principal.clone(),
        })
    }

    pub(super) fn retire(&self, principal: &astrid_core::PrincipalId) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired
            .insert(principal.clone());
    }

    pub(super) fn retire_all(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired_all = true;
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
                .active
                .is_empty()
            {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn resume(&self, principal: &astrid_core::PrincipalId) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired
            .remove(principal);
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
            let active = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active
                .get(principal)
                .copied()
                .unwrap_or(0);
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

impl Drop for PrincipalInvocationGuard {
    fn drop(&mut self) {
        let mut state = self
            .tracker
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = state.active.get_mut(&self.principal) {
            *active = active.saturating_sub(1);
            if *active == 0 {
                state.active.remove(&self.principal);
            }
        }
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
