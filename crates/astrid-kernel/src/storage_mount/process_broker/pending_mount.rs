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
/// `Drop` often runs because that runtime is itself being dropped. A task
/// spawned onto it is then never polled, or is dropped at its next await, and
/// both the kernel and the shutdown permit go with it. `cleanup_projection_state`
/// fails closed without a live kernel, and the provider is left running.
/// This thread owns a current-thread runtime and awaits `close_async` to
/// completion, including when that future hands the callback to another thread
/// after its first poll. The kernel and the permit stay on this stack until
/// that wait returns. The admitting runtime is the fallback only when this
/// thread cannot start, exits before it takes the mount, or cannot build its
/// own runtime. Custody stays with the caller until the worker confirms
/// its runtime is ready.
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
    kernel: Option<Arc<Kernel>>,
    work: Option<OwnedWorkPermit>,
    finished: bool,
}

impl CleanupAdmission {
    fn new(kernel: Arc<Kernel>, work: OwnedWorkPermit) -> Self {
        Self {
            kernel: Some(kernel),
            work: Some(work),
            finished: false,
        }
    }
}

impl Drop for CleanupAdmission {
    fn drop(&mut self) {
        let Some(work) = self.work.take() else {
            return;
        };
        let kernel = self
            .kernel
            .take()
            .expect("cleanup admission owns the kernel");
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
    mount: astrid_capsule::context::ProcessStorageMount,
    mut admission: CleanupAdmission,
) {
    mount.close_async().await;
    admission.finished = true;
}

#[cfg(test)]
mod tests;
