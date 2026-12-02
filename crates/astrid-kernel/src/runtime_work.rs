//! Close admission, then join already admitted kernel lifecycle work.

use std::sync::{Mutex, MutexGuard};
use tokio::sync::Notify;

mod state;
use state::State;

pub(crate) struct RuntimeWork {
    state: Mutex<State>,
    drained: Notify,
}

impl Default for RuntimeWork {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::new()),
            drained: Notify::new(),
        }
    }
}

pub(crate) struct WorkPermit<'a>(&'a RuntimeWork);

impl RuntimeWork {
    fn state(&self) -> MutexGuard<'_, State> {
        // Only scalar updates occur while held. A panic cannot leave a partial
        // external publication; admission still observes the closing fence.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn admit(&self) -> Option<WorkPermit<'_>> {
        if self.state().admit() {
            Some(WorkPermit(self))
        } else {
            None
        }
    }

    pub(crate) async fn close(&self) {
        self.state().close();
        loop {
            // Register before testing the count so the last drop cannot be lost.
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.state().drained() {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for WorkPermit<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        if state
            .release()
            .expect("runtime work permit must be counted")
        {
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
    async fn cancelling_a_task_releases_its_work_permit_before_drain() {
        use std::sync::Arc;
        use tokio::sync::oneshot;

        let work = Arc::new(RuntimeWork::default());
        let task_work = Arc::clone(&work);
        let (started, admission) = oneshot::channel();
        let worker = tokio::spawn(async move {
            let _permit = task_work.admit().unwrap();
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        admission.await.unwrap();

        let mut close = Box::pin(work.close());
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        assert!(work.admit().is_none());
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        close.await;
        assert!(work.admit().is_none());
    }
}
