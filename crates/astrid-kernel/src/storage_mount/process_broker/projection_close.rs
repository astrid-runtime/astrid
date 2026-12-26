use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use super::projection_release::{ClosingProjection, ProjectionRetry};
use super::{
    CachedProcessProjection, ProcessProjectionKey, ProjectionCache, evict_cleaned_projection,
};

pub(super) async fn finish_projection_close(
    closing: ClosingProjection<'_, Arc<CachedProcessProjection>>,
    cache: &ProjectionCache,
    key: ProcessProjectionKey,
) -> bool {
    struct RetryOnDrop<'a>(ProjectionRetry<'a, AtomicBool>);

    impl Drop for RetryOnDrop<'_> {
        fn drop(&mut self) {
            if let Some(retry) = self.0.take() {
                retry.store(true, Ordering::Release);
            }
        }
    }

    // The close fence is already installed. Keep this guard through eviction
    // since waiting for the cache mutex can also be interrupted.
    let mut interrupted = RetryOnDrop(ProjectionRetry::arm(&closing.selected().cleanup_failed));
    let cleanup_ok = (closing.selected().cleanup)().await;
    let Some(selected) = closing.finish(cleanup_ok, |selected| {
        selected.cleanup_failed.store(true, Ordering::Release);
    }) else {
        return false;
    };
    evict_cleaned_projection(&mut *cache.lock().await, &key, selected, true, false);
    interrupted.0.disarm();
    true
}
