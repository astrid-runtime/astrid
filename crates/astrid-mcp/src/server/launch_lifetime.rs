//! Serialize cancellation against the actual native release write.

use std::io;
use std::sync::{Arc, Mutex};

use crate::process_transport::launch_release_policy;

/// Lifetime shared by a capsule and its parked native launch attempts.
///
/// Cancellation closes the lifetime before returning. A release that already
/// holds the lifetime lock may complete its write before cancellation returns.
#[derive(Clone, Default)]
pub struct NativeLaunchLifetime {
    cancelled: Arc<Mutex<bool>>,
    publication: Option<astrid_storage::PackageLaunchAuthority>,
}

#[derive(Debug, thiserror::Error)]
#[error("native MCP launch was cancelled before payload release")]
struct Cancelled;

impl NativeLaunchLifetime {
    /// Constrain release to the admitted durable package publication.
    #[must_use]
    pub fn with_publication(mut self, publication: astrid_storage::PackageLaunchAuthority) -> Self {
        self.publication = Some(publication);
        self
    }

    /// Return the durable owner whose publication must still authorize release.
    #[must_use]
    pub fn package_owner(&self) -> Option<astrid_core::PrincipalUid> {
        self.publication
            .as_ref()
            .map(astrid_storage::PackageLaunchAuthority::owner)
    }

    /// Close this lifetime to subsequent payload releases.
    pub fn cancel(&self) {
        *self
            .cancelled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }

    pub(super) fn is_live(&self) -> bool {
        self.cancelled.lock().is_ok_and(|cancelled| !*cancelled)
    }

    pub(super) fn while_live<T>(&self, effect: impl FnOnce(()) -> io::Result<T>) -> io::Result<T> {
        let release = || {
            let lock = self.cancelled.lock().map_err(|_| stopped())?;
            let result = launch_release_policy::release_if_live((), !*lock, stopped(), effect);
            drop(lock);
            result
        };
        match &self.publication {
            Some(publication) => publication
                .while_current(release)
                .map_err(io::Error::other)?
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "native MCP package changed before payload release",
                    )
                })?,
            None => release(),
        }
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
