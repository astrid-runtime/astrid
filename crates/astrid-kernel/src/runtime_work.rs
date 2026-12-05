//! Close admission, then join already admitted kernel lifecycle work.

use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

#[derive(Default)]
struct State {
    closing: bool,
    active: usize,
}

#[derive(Default)]
struct RuntimeWorkInner {
    state: Mutex<State>,
    drained: Notify,
}

#[derive(Default)]
pub(crate) struct RuntimeWork(Arc<RuntimeWorkInner>);

pub(crate) struct WorkPermit(Arc<RuntimeWorkInner>);

impl RuntimeWork {
    fn state(&self) -> MutexGuard<'_, State> {
        // Only scalar updates occur while held. A panic cannot leave a partial
        // external publication; admission still observes the closing fence.
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn admit(&self) -> Option<WorkPermit> {
        let mut state = self.state();
        if state.closing {
            return None;
        }
        state.active = state.active.strict_add(1);
        Some(WorkPermit(Arc::clone(&self.0)))
    }

    pub(crate) async fn close(&self) {
        self.state().closing = true;
        loop {
            // Register before testing the count so the last drop cannot be lost.
            let notified = self.0.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.state().active == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl WorkPermit {
    /// Continue an already admitted operation in a task that may outlive its
    /// caller. Shutdown still waits for both permits after admission closes.
    pub(crate) fn split(&self) -> Self {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active = state.active.strict_add(1);
        Self(Arc::clone(&self.0))
    }
}

impl Drop for WorkPermit {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active = state.active.strict_sub(1);
        if state.active == 0 {
            self.0.drained.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RuntimeWork;

    #[tokio::test]
    async fn close_waits_for_work_and_rejects_new_and_nested_admission() {
        let work = RuntimeWork::default();
        let first = work.admit().unwrap();
        let nested = work.admit().unwrap();
        let mut close = Box::pin(work.close());
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        assert!(work.admit().is_none());
        drop(nested);
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        drop(first);
        close.await;
        assert!(work.admit().is_none());
        work.close().await;
    }

    #[tokio::test]
    async fn admitted_cleanup_continues_after_shutdown_closes_admission() {
        let work = RuntimeWork::default();
        let request = work.admit().unwrap();
        let cleanup = request.split();
        let mut close = Box::pin(work.close());
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        assert!(work.admit().is_none());
        drop(request);
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending(),
            "shutdown must retain the cleanup continuation"
        );
        drop(cleanup);
        close.await;
    }
}
