//! Custody of a process storage mount the caller has not taken yet.

use super::{Arc, Kernel};

/// Own an undelivered mount and its shutdown admission until the caller
/// actually takes the result from the channel.
pub(super) struct PendingMount {
    mount: Option<astrid_capsule::context::ProcessStorageMount>,
    kernel: Arc<Kernel>,
    work: Option<crate::runtime_work::OwnedWorkPermit>,
    executor: tokio::runtime::Handle,
}

impl PendingMount {
    pub(super) fn new(
        mount: astrid_capsule::context::ProcessStorageMount,
        kernel: Arc<Kernel>,
        work: crate::runtime_work::OwnedWorkPermit,
        executor: tokio::runtime::Handle,
    ) -> Self {
        Self {
            mount: Some(mount),
            kernel,
            work: Some(work),
            executor,
        }
    }

    pub(super) fn claim(mut self) -> astrid_capsule::context::ProcessStorageMount {
        self.mount.take().expect("pending process mount")
    }
}

impl Drop for PendingMount {
    fn drop(&mut self) {
        let Some(mount) = self.mount.take() else {
            return;
        };
        // Move the existing admission into teardown and release it only after
        // the undelivered mount has closed.
        finish_undelivered_mount(
            mount,
            Arc::clone(&self.kernel),
            self.work
                .take()
                .expect("pending mount retains its admission"),
            &self.executor,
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
/// own runtime.
fn finish_undelivered_mount(
    mount: astrid_capsule::context::ProcessStorageMount,
    kernel: Arc<Kernel>,
    work: crate::runtime_work::OwnedWorkPermit,
    executor: &tokio::runtime::Handle,
) {
    let (send, receive) = std::sync::mpsc::channel();
    let fallback = executor.clone();
    let spawned = std::thread::Builder::new()
        .name("astrid-pending-mount-cleanup".to_owned())
        .spawn(move || {
            let Ok((mount, kernel, work)) = receive.recv() else {
                return;
            };
            // Keep the runtime outside the callback so a panic in teardown
            // does not drop it while its context is entered.
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                fallback.spawn(await_undelivered_mount(mount, kernel, work));
                return;
            };
            // `block_on` panics leave the runtime context entered. Catch the
            // panic, drop the runtime, then resume so the permit still drops.
            let teardown = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime.block_on(await_undelivered_mount(mount, kernel, work));
            }));
            drop(runtime);
            if let Err(payload) = teardown {
                std::panic::resume_unwind(payload);
            }
        });
    match spawned {
        Ok(_worker) => {
            if let Err(std::sync::mpsc::SendError((mount, kernel, work))) =
                send.send((mount, kernel, work))
            {
                // The thread exited before taking custody.
                executor.spawn(await_undelivered_mount(mount, kernel, work));
            }
        },
        Err(_) => {
            executor.spawn(await_undelivered_mount(mount, kernel, work));
        },
    }
}

async fn await_undelivered_mount(
    mount: astrid_capsule::context::ProcessStorageMount,
    kernel: Arc<Kernel>,
    work: crate::runtime_work::OwnedWorkPermit,
) {
    mount.close_async().await;
    drop(kernel);
    drop(work);
}
