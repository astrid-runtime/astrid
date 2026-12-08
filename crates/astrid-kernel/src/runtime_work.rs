//! Close admission, then join already admitted kernel lifecycle work.

use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

#[derive(Default)]
struct State {
    closing: bool,
    active: usize,
}

#[derive(Default)]
pub(crate) struct RuntimeWork {
    state: Mutex<State>,
    drained: Notify,
}

pub(crate) struct WorkPermit<'a>(&'a RuntimeWork);

/// One admission that may be shared with a worker it must outlive.
///
/// Every clone shares the admission. The count is released once, when the
/// last clone drops. The field is never read; it exists for its `Drop`.
#[derive(Clone)]
pub(crate) struct OwnedWorkPermit {
    _admission: Arc<Admission>,
}

struct Admission(Arc<RuntimeWork>);

impl RuntimeWork {
    fn state(&self) -> MutexGuard<'_, State> {
        // Only scalar updates occur while held. A panic cannot leave a partial
        // external publication; admission still observes the closing fence.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn admit(&self) -> Option<WorkPermit<'_>> {
        self.try_count().then(|| WorkPermit(self))
    }

    pub(crate) fn admit_owned(self: &Arc<Self>) -> Option<OwnedWorkPermit> {
        self.try_count().then(|| OwnedWorkPermit {
            _admission: Arc::new(Admission(Arc::clone(self))),
        })
    }

    fn try_count(&self) -> bool {
        let mut state = self.state();
        if state.closing {
            return false;
        }
        state.active = state.active.strict_add(1);
        true
    }

    fn release(&self) {
        let mut state = self.state();
        state.active = state.active.strict_sub(1);
        if state.active == 0 {
            self.drained.notify_waiters();
        }
    }

    pub(crate) async fn close(&self) {
        self.state().closing = true;
        loop {
            // Register before testing the count so the last drop cannot be lost.
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.state().active == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for WorkPermit<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[cfg(not(target_family = "wasm"))]
impl astrid_storage::principal_state::AdmissionKeepAlive for OwnedWorkPermit {}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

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
    async fn an_owned_permit_is_released_by_its_last_clone() {
        let work = Arc::new(RuntimeWork::default());
        let owned = work.admit_owned().expect("admit");
        let worker = owned.clone();
        drop(owned);

        let mut close = Box::pin(work.close());
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        assert!(work.admit_owned().is_none());

        drop(worker);
        tokio::time::timeout(std::time::Duration::from_secs(5), close)
            .await
            .expect("the last clone releases the admission");
    }
}
