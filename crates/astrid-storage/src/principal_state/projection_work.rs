//! Keep the admission permit owned by the blocking projection worker.

use crate::error::{StorageError, StorageResult};

pub(super) async fn run<T: Send + 'static>(
    work: impl Send + 'static,
    project: impl FnOnce() -> StorageResult<T> + Send + 'static,
) -> StorageResult<T> {
    tokio::task::spawn_blocking(move || {
        let _work = work;
        project()
    })
    .await
    .map_err(|error| {
        StorageError::Internal(format!("projection-name diagnostic worker failed: {error}"))
    })?
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use tokio::sync::oneshot;

    struct NotifyDrop(Option<oneshot::Sender<()>>);

    impl Drop for NotifyDrop {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    #[tokio::test]
    async fn projection_worker_keeps_the_permit_until_the_blocking_effect_exits() {
        let (started, entered) = oneshot::channel();
        let (release, released) = mpsc::channel();
        let (finished, mut permit_dropped) = oneshot::channel();
        let work = NotifyDrop(Some(finished));
        let timeout = Duration::from_secs(5);
        let waiter = tokio::spawn(super::run(work, move || {
            started.send(()).expect("worker admission");
            released.recv_timeout(timeout).expect("release worker");
            Ok(())
        }));

        tokio::time::timeout(timeout, entered)
            .await
            .expect("worker starts")
            .expect("worker signalled admission");
        waiter.abort();
        assert!(waiter.await.expect_err("cancelled waiter").is_cancelled());
        assert!(matches!(
            permit_dropped.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        release.send(()).expect("release worker");
        tokio::time::timeout(timeout, permit_dropped)
            .await
            .expect("worker releases its admission")
            .expect("permit dropped");
    }
}
