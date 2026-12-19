//! Native process storage projection and its teardown.

use std::path::PathBuf;

mod cleanup_guard;

#[cfg(not(target_family = "wasm"))]
/// Awaitable process-projection teardown callback.
pub type ProcessStorageMountCleanupFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
#[cfg(not(target_family = "wasm"))]
/// Owned process-projection teardown callback.
pub type ProcessStorageMountCleanup = Box<dyn FnOnce() -> ProcessStorageMountCleanupFuture + Send>;

type TrackedCleanupFuture = std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;
type TrackedCleanup = Box<dyn FnOnce() -> TrackedCleanupFuture + Send>;

/// Native filesystem projection held by a spawned child process.
///
/// The paths are private run-time mountpoints issued by the kernel.  They are
/// never selected by a capsule or serialized over the public provider wire;
/// the broker fixes their owner/branch targets before returning this value.
#[cfg(not(target_family = "wasm"))]
pub struct ProcessStorageMount {
    /// Native path containing the caller's workspace attachment.
    pub workspace_root: PathBuf,
    /// Native path containing the caller's owner-local home projection.
    pub home_root: PathBuf,
    /// Optional explicitly-authorized Fleet `shared/` attachment.
    /// This is never the acting principal's HOME and is only populated when
    /// Fleet ownership grants the process a separate shared view.
    pub fleet_shared_root: Option<PathBuf>,
    cleanup: Option<TrackedCleanup>,
}

#[cfg(not(target_family = "wasm"))]
impl ProcessStorageMount {
    /// Construct a projection with an optional teardown callback.
    pub fn new(
        workspace_root: PathBuf,
        home_root: PathBuf,
        cleanup: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self::new_async(workspace_root, home_root, move || {
            Box::pin(async move { cleanup() })
        })
    }

    /// Construct a projection with an awaitable teardown. Callers that own a
    /// process lifecycle should invoke [`Self::close_async`] before dropping
    /// the guard; `Drop` remains only the emergency fallback for abandoned
    /// handles or runtime shutdown.
    pub fn new_async(
        workspace_root: PathBuf,
        home_root: PathBuf,
        cleanup: impl FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + 'static,
    ) -> Self {
        Self::new_tracked(workspace_root, home_root, move || {
            Box::pin(async move {
                cleanup().await;
                true
            })
        })
    }

    /// Construct a projection whose cleanup reports whether teardown completed.
    pub fn new_tracked(
        workspace_root: PathBuf,
        home_root: PathBuf,
        cleanup: impl FnOnce() -> TrackedCleanupFuture + Send + 'static,
    ) -> Self {
        Self {
            workspace_root,
            home_root,
            fleet_shared_root: None,
            cleanup: Some(Box::new(cleanup)),
        }
    }

    /// Keep the supplied guard with the cleanup callback through completion.
    ///
    /// The completion function runs only after the callback returns. If
    /// cleanup is abandoned or panics, the guard drops without that signal.
    pub fn retain_cleanup_guard<G, Finish>(&mut self, guard: G, finish: Finish)
    where
        G: Send + 'static,
        Finish: FnOnce(G) + Send + 'static,
    {
        cleanup_guard::retain(
            &mut self.cleanup,
            guard,
            finish,
            |cleanup, guard, finish| {
                Box::new(move || {
                    Box::pin(async move {
                        let completed = cleanup().await;
                        cleanup_guard::finish_if_completed(completed, guard, finish, drop);
                        completed
                    })
                })
            },
            |guard, finish| finish(guard),
        );
    }

    /// Await provider unmount, lease revocation, and projection cleanup.
    ///
    /// The callback runs on a dedicated thread with its own current-thread
    /// runtime. Dropping the caller's runtime cancels tasks that runtime owns,
    /// including during daemon shutdown, and cancelling this waiter must not
    /// abandon a mount that has already started closing. An active caller
    /// still waits for completion and resumes any panic from the callback.
    /// If the thread cannot be spawned, or it dies before taking the callback,
    /// the callback runs inline instead of being reported as finished.
    pub async fn close_async(mut self) {
        if self.cleanup.is_none() {
            return;
        }

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (callback_tx, callback_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        match spawn_cleanup_thread(ready_tx, callback_rx, done_tx) {
            Ok(worker) => {
                // Detach. Joining would keep the cleanup on this waiter, and
                // joining at process exit is the same exposure as `Drop`'s
                // unjoined fallback thread.
                drop(worker);
            },
            Err(_) => {
                run_cleanup_inline(self.cleanup.take()).await;
                return;
            },
        }

        self.finish_close(ready_rx, callback_tx, done_rx).await;
    }

    pub(super) async fn finish_close(
        mut self,
        ready_rx: tokio::sync::oneshot::Receiver<()>,
        callback_tx: std::sync::mpsc::Sender<TrackedCleanup>,
        done_rx: tokio::sync::oneshot::Receiver<CleanupReport>,
    ) {
        // Keep cleanup on the mount until readiness resolves so the drop
        // fallback still owns it if the waiter is cancelled here.
        let ready = ready_rx.await.is_ok();
        if self.cleanup.is_none() {
            return;
        }
        if let Some(cleanup) = cleanup_guard::handoff(&mut self.cleanup, ready, |cleanup| {
            callback_tx.send(cleanup).map_err(|error| error.0)
        }) {
            run_cleanup_inline(Some(cleanup)).await;
            return;
        }

        match cleanup_guard::completion(done_rx.await.ok()) {
            Ok(completed) => report_incomplete_cleanup(completed),
            Err(Some(payload)) => std::panic::resume_unwind(payload),
            Err(None) => panic!("process mount cleanup ended without reporting completion"),
        }
    }
}

type CleanupReport = Result<bool, Box<dyn std::any::Any + Send>>;

fn spawn_cleanup_thread(
    ready: tokio::sync::oneshot::Sender<()>,
    callbacks: std::sync::mpsc::Receiver<TrackedCleanup>,
    done: tokio::sync::oneshot::Sender<CleanupReport>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("astrid-storage-mount-cleanup".to_owned())
        .spawn(move || drive_mount_cleanup(ready, callbacks, done))
}

fn drive_mount_cleanup(
    ready: tokio::sync::oneshot::Sender<()>,
    callbacks: std::sync::mpsc::Receiver<TrackedCleanup>,
    done: tokio::sync::oneshot::Sender<CleanupReport>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        // Dropping `ready` tells the caller to run the callback itself.
        Err(_) => return,
    };
    if ready.send(()).is_err() {
        // The waiter left before the handoff. The callback is still on the
        // guard, so `Drop` owns it.
        return;
    }
    let Ok(cleanup) = callbacks.recv() else {
        return;
    };
    cleanup_guard::run_and_report(
        cleanup,
        |cleanup| execute_mount_cleanup(runtime, cleanup),
        |outcome| {
            let _ = done.send(outcome);
        },
    );
}

pub(super) fn execute_mount_cleanup(
    runtime: tokio::runtime::Runtime,
    cleanup: TrackedCleanup,
) -> CleanupReport {
    // Keep runtime teardown outside the cleanup unwind while preserving the panic payload.
    let outcome =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(cleanup())));
    drop(runtime);
    outcome
}

fn run_detached_mount_cleanup(runtime: tokio::runtime::Runtime, cleanup: TrackedCleanup) {
    match execute_mount_cleanup(runtime, cleanup) {
        Ok(completed) => report_incomplete_cleanup(completed),
        Err(_) => tracing::error!("detached process storage mount cleanup panicked"),
    }
}

async fn run_cleanup_inline(cleanup: Option<TrackedCleanup>) {
    if let Some(cleanup) = cleanup {
        report_incomplete_cleanup(cleanup().await);
    }
}

fn report_incomplete_cleanup(completed: bool) {
    if !completed {
        tracing::warn!("process storage mount teardown reported incomplete");
    }
}

// Use a dedicated executor even when Drop occurs inside a runtime. That
// runtime may already be closing and discard tasks without polling them.
pub(super) fn schedule_drop_cleanup(
    cleanup: TrackedCleanup,
    build_runtime: impl FnOnce() -> std::io::Result<tokio::runtime::Runtime> + Send + 'static,
) {
    let fallback = tokio::runtime::Handle::try_current().ok();
    let worker_fallback = fallback.clone();
    let (send, receive) = std::sync::mpsc::channel::<TrackedCleanup>();
    let worker = std::thread::Builder::new()
        .name("astrid-storage-mount-cleanup".to_owned())
        .spawn(move || {
            let Ok(cleanup) = receive.recv() else {
                return;
            };
            let runtime = build_runtime().ok();
            cleanup_guard::execute_drop(cleanup, runtime, run_detached_mount_cleanup, |cleanup| {
                spawn_drop_fallback(worker_fallback, cleanup)
            });
        });
    let ready = worker.is_ok();
    if let Some(cleanup) = cleanup_guard::deliver(cleanup, ready, |cleanup| {
        send.send(cleanup).map_err(|error| error.0)
    }) {
        spawn_drop_fallback(fallback, cleanup);
    }
}

fn spawn_drop_fallback(fallback: Option<tokio::runtime::Handle>, cleanup: TrackedCleanup) {
    if let Some(handle) = fallback {
        handle.spawn(run_cleanup_inline(Some(cleanup)));
    }
}

#[cfg(not(target_family = "wasm"))]
impl Drop for ProcessStorageMount {
    fn drop(&mut self) {
        self.drop_with_runtime_builder(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
        });
    }
}

impl ProcessStorageMount {
    pub(super) fn drop_with_runtime_builder(
        &mut self,
        build_runtime: impl FnOnce() -> std::io::Result<tokio::runtime::Runtime> + Send + 'static,
    ) {
        if let Some(cleanup) = self.cleanup.take() {
            schedule_drop_cleanup(cleanup, build_runtime);
        }
    }
}
