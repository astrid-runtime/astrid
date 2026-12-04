//! In-process signal that a revocation fence was published.
//!
//! The watch value carries no principal, device, or epoch. A subscriber
//! re-checks the bearer it already authenticated.

use tokio::sync::watch;

/// Signals that the gateway published a live revocation fence.
#[derive(Clone)]
pub(crate) struct StreamWake(watch::Sender<()>);

impl StreamWake {
    pub(crate) fn new() -> Self {
        Self(watch::channel(()).0)
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.0.subscribe()
    }

    /// Wake current subscribers. Dropped receivers do not make this fail.
    pub(crate) fn published(&self) {
        self.0.send_replace(());
    }
}
