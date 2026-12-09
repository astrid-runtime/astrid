//! Native process storage projection and its teardown.

use std::path::PathBuf;

#[cfg(not(target_family = "wasm"))]
/// Awaitable process-projection teardown callback.
pub type ProcessStorageMountCleanupFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
#[cfg(not(target_family = "wasm"))]
/// Owned process-projection teardown callback.
pub type ProcessStorageMountCleanup = Box<dyn FnOnce() -> ProcessStorageMountCleanupFuture + Send>;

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
    cleanup: Option<ProcessStorageMountCleanup>,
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
        Self {
            workspace_root,
            home_root,
            fleet_shared_root: None,
            cleanup: Some(Box::new(cleanup)),
        }
    }

    /// Await provider unmount, lease revocation, and projection cleanup.
    /// Cleanup runs in its own task so it can finish after waiter cancellation.
    /// An active caller still waits for completion and receives any panic.
    pub async fn close_async(mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            match tokio::spawn(async move { cleanup().await }).await {
                Ok(()) => {},
                Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                Err(error) => tracing::warn!(%error, "Process mount cleanup task was cancelled"),
            }
        }
    }
}

#[cfg(not(target_family = "wasm"))]
impl Drop for ProcessStorageMount {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(cleanup());
            } else {
                // A synchronous drop during runtime shutdown still gets an
                // emergency drain. Explicit lifecycle paths should use
                // `close_async` so this detached fallback is not needed.
                let _ = std::thread::Builder::new()
                    .name("astrid-storage-mount-cleanup".to_owned())
                    .spawn(move || {
                        if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            runtime.block_on(cleanup());
                        }
                    });
            }
        }
    }
}
