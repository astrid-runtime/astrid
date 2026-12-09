//! Custody of a process storage mount the caller has not taken yet.

use super::{Arc, Kernel};
use crate::{capsule_candidate::ownership, runtime_work::OwnedWorkPermit};

/// Own an undelivered mount and its shutdown admission until the caller
/// actually takes the result from the channel.
pub(super) struct PendingMount {
    pending: Option<(
        astrid_capsule::context::ProcessStorageMount,
        OwnedWorkPermit,
    )>,
    kernel: Arc<Kernel>,
    executor: tokio::runtime::Handle,
}

impl PendingMount {
    pub(super) fn new(
        mount: astrid_capsule::context::ProcessStorageMount,
        kernel: Arc<Kernel>,
        work: OwnedWorkPermit,
        executor: tokio::runtime::Handle,
    ) -> Self {
        Self {
            pending: Some((mount, work)),
            kernel,
            executor,
        }
    }

    pub(super) fn claim(mut self) -> astrid_capsule::context::ProcessStorageMount {
        let (mount, work) = ownership::take(&mut self.pending).expect("pending process mount");
        drop(work);
        mount
    }
}

impl Drop for PendingMount {
    fn drop(&mut self) {
        let Some((mount, work)) = ownership::take(&mut self.pending) else {
            return;
        };
        // Move the existing admission into teardown and release it only after
        // the undelivered mount has closed.
        schedule_undelivered_mount(
            mount,
            Arc::clone(&self.kernel),
            work,
            &self.executor,
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
            },
        );
    }
}

/// Run teardown where the admitting runtime cannot cancel it.
///
/// The dedicated thread owns a runtime independent of the admitting runtime.
/// Custody stays with the caller until the worker confirms readiness, and
/// falls back to the admitting runtime if startup or delivery fails. After
/// `close_async` transfers the callback, the callback itself holds the kernel
/// and the permit until it finishes, even if the waiting task is cancelled.
fn schedule_undelivered_mount(
    mount: astrid_capsule::context::ProcessStorageMount,
    kernel: Arc<Kernel>,
    work: OwnedWorkPermit,
    executor: &tokio::runtime::Handle,
    build_runtime: impl FnOnce() -> std::io::Result<tokio::runtime::Runtime> + Send + 'static,
) {
    let (send, receive) = std::sync::mpsc::channel();
    let (ready, readiness) = std::sync::mpsc::sync_channel(0);
    let spawned = std::thread::Builder::new()
        .name("astrid-pending-mount-cleanup".to_owned())
        .spawn(move || {
            let Ok(runtime) = build_runtime() else {
                return;
            };
            if ready.send(()).is_err() {
                return;
            }
            let Ok((mount, kernel, work)) = receive.recv() else {
                return;
            };
            // `block_on` panics leave the runtime context entered. Catch the
            // panic, drop the runtime, then resume so the permit still drops.
            let teardown = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime.block_on(await_undelivered_mount(
                    mount,
                    CleanupAdmission::new(kernel, work),
                ));
            }));
            drop(runtime);
            if let Err(payload) = teardown {
                std::panic::resume_unwind(payload);
            }
        });
    let owned = (mount, kernel, work);
    // Only runtime construction runs before this receive. The worker needs
    // neither the launching runtime nor the mount to announce readiness.
    let ready = spawned.is_ok() && readiness.recv().is_ok();
    let retained = send_to_cleanup_worker(&send, ready, owned);
    if let Some((mount, kernel, work)) = retained {
        executor.spawn(await_undelivered_mount(
            mount,
            CleanupAdmission::new(kernel, work),
        ));
    }
}

fn send_to_cleanup_worker<T>(
    sender: &std::sync::mpsc::Sender<T>,
    ready: bool,
    custody: T,
) -> Option<T> {
    ownership::handoff_or_retain(custody, ready, |custody| {
        sender.send(custody).map_err(|error| error.0)
    })
}

struct CleanupAdmission {
    custody: Option<(Arc<Kernel>, OwnedWorkPermit)>,
    finished: bool,
}

impl CleanupAdmission {
    fn new(kernel: Arc<Kernel>, work: OwnedWorkPermit) -> Self {
        Self {
            custody: Some((kernel, work)),
            finished: false,
        }
    }
}

impl Drop for CleanupAdmission {
    fn drop(&mut self) {
        let Some((kernel, work)) = ownership::take(&mut self.custody) else {
            return;
        };
        crate::storage_mount::lease_authority::shutdown::release_projection_cleanup(
            work,
            kernel,
            self.finished,
            |kernel| {
                kernel
                    .projection_cleanup_interrupted
                    .store(true, std::sync::atomic::Ordering::Release);
            },
            drop,
            drop,
        );
    }
}

async fn await_undelivered_mount(
    mut mount: astrid_capsule::context::ProcessStorageMount,
    admission: CleanupAdmission,
) {
    mount.retain_cleanup_guard(admission, |mut admission| {
        admission.finished = true;
        drop(admission);
    });
    mount.close_async().await;
}

#[cfg(test)]
mod tests;
