//! Serialize cancellation against the actual native release write.

use std::io;
use std::sync::{Arc, Mutex};

use crate::process_transport::launch_release_policy;

/// Lifetime shared by a capsule and its parked native launch attempts.
///
/// Cancellation closes the lifetime before returning. A release that already
/// holds the lifetime lock may complete its write before cancellation returns.
#[derive(Clone, Default)]
pub struct NativeLaunchLifetime(Arc<Mutex<bool>>);

#[derive(Debug, thiserror::Error)]
#[error("native MCP launch was cancelled before payload release")]
struct Cancelled;

impl NativeLaunchLifetime {
    /// Close this lifetime to subsequent payload releases.
    pub fn cancel(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }

    pub(super) fn is_live(&self) -> bool {
        self.0.lock().is_ok_and(|cancelled| !*cancelled)
    }

    pub(super) fn while_live<T>(&self, effect: impl FnOnce(()) -> io::Result<T>) -> io::Result<T> {
        let lock = self.0.lock().map_err(|_| stopped())?;
        let result = launch_release_policy::release_if_live((), !*lock, stopped(), effect);
        drop(lock);
        result
    }
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, Cancelled)
}

pub(super) fn is_cancellation(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Cancelled>)
}
