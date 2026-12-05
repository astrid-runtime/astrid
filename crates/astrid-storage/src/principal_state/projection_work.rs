//! Keep the admission permit owned by the blocking projection worker.

#[cfg(feature = "test-support")]
use std::sync::Arc;
#[cfg(feature = "test-support")]
use std::sync::OnceLock;
#[cfg(feature = "test-support")]
use std::time::Duration;

use crate::error::{StorageError, StorageResult};

/// A caller's admission to kernel lifecycle work, held for a whole effect.
///
/// The kernel implements this marker for its owned permit. The bound exists so
/// a call site cannot hand over `()` or another placeholder: a worker that
/// holds nothing would release the admission as soon as its waiter is dropped.
pub trait AdmissionKeepAlive: Send + 'static {}

pub(super) async fn run<T: Send + 'static>(
    work: impl AdmissionKeepAlive,
    project: impl FnOnce() -> StorageResult<T> + Send + 'static,
) -> StorageResult<T> {
    tokio::task::spawn_blocking(move || {
        let _work = work;
        #[cfg(feature = "test-support")]
        if let Some(gate) = parked_worker() {
            gate.park();
        }
        project()
    })
    .await
    .map_err(|error| {
        StorageError::Internal(format!("projection-name diagnostic worker failed: {error}"))
    })?
}

/// A storage test's stand-in for a caller that holds no kernel admission.
#[cfg(test)]
pub(super) struct WithoutAdmission;

#[cfg(test)]
impl AdmissionKeepAlive for WithoutAdmission {}

/// One-shot latch that parks a projection worker after it takes its permit.
///
/// Available with `test-support`. [`park_next_projection_worker`] arms the
/// gate for the next worker in this process. That worker reports itself
/// through the receiver and then blocks until [`ProjectionWorkerGate::release`]
/// or for ten seconds, so a test that never releases cannot pin a thread.
#[cfg(feature = "test-support")]
#[derive(Clone)]
pub struct ProjectionWorkerGate {
    entered: std::sync::mpsc::Sender<()>,
    latch: Arc<GateLatch>,
}

#[cfg(feature = "test-support")]
struct GateLatch {
    released: parking_lot::Mutex<bool>,
    notify: parking_lot::Condvar,
}

#[cfg(feature = "test-support")]
impl ProjectionWorkerGate {
    /// Create the gate and a receiver that fires once the parked worker holds its permit.
    #[must_use]
    pub fn new() -> (Self, std::sync::mpsc::Receiver<()>) {
        let (entered, observed) = std::sync::mpsc::channel();
        (
            Self {
                entered,
                latch: Arc::new(GateLatch {
                    released: parking_lot::Mutex::new(false),
                    notify: parking_lot::Condvar::new(),
                }),
            },
            observed,
        )
    }

    /// Let the parked worker continue. Returns `false` when it was already released.
    #[must_use]
    pub fn release(&self) -> bool {
        let mut released = self.latch.released.lock();
        if *released {
            return false;
        }
        *released = true;
        self.latch.notify.notify_all();
        true
    }

    fn park(&self) {
        let _ = self.entered.send(());
        let mut released = self.latch.released.lock();
        if !*released {
            let _ = self
                .latch
                .notify
                .wait_for(&mut released, Duration::from_secs(10));
        }
    }
}

/// Park the next projection worker after it has taken ownership of its permit.
#[cfg(feature = "test-support")]
pub fn park_next_projection_worker(gate: ProjectionWorkerGate) {
    *next_gate().lock() = Some(gate);
}

#[cfg(feature = "test-support")]
fn next_gate() -> &'static parking_lot::Mutex<Option<ProjectionWorkerGate>> {
    static NEXT: OnceLock<parking_lot::Mutex<Option<ProjectionWorkerGate>>> = OnceLock::new();
    NEXT.get_or_init(|| parking_lot::Mutex::new(None))
}

#[cfg(feature = "test-support")]
fn parked_worker() -> Option<ProjectionWorkerGate> {
    next_gate().lock().take()
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use tokio::sync::oneshot;

    struct NotifyDrop(Option<oneshot::Sender<()>>);

    impl super::AdmissionKeepAlive for NotifyDrop {}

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
