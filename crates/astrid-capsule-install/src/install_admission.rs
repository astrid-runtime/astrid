//! Optional daemon admission at the native package effect boundaries.

use std::sync::Arc;

use astrid_core::{
    PrincipalUid,
    profile::device_sessions::{DeviceSession, PrincipalEffect},
};

mod decision;

/// Retain a registered device in the revocation drain while the admitted effect runs.
pub enum InstallPermit {
    /// The current policy admits an unstamped compatibility request.
    Policy,
    /// An unkeyed gateway bearer effect participates in principal retirement.
    Principal(PrincipalEffect),
    /// This exact registration remains counted until the native effect returns.
    Registered(DeviceSession),
}

/// Observe the originating daemon authority at a native install boundary.
#[derive(Clone)]
pub struct InstallAdmission(Arc<dyn Fn(PrincipalUid) -> Option<InstallPermit> + Send + Sync>);

impl InstallAdmission {
    /// Use an immutable host callback. It must not hold guards across the install.
    pub fn new(
        check: impl Fn(PrincipalUid) -> Option<InstallPermit> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(check))
    }

    /// Recheck this authority against the exact durable package owner.
    ///
    /// # Errors
    /// Returns an error when the originating request lost its authority.
    pub fn check(&self, owner: PrincipalUid) -> anyhow::Result<()> {
        self.run(owner, |_| Ok(()))
    }

    /// Acquire the original policy's current permit for the exact owner.
    ///
    /// # Errors
    /// Returns an error when the hosted install is no longer admitted.
    pub fn permit(&self, owner: PrincipalUid) -> anyhow::Result<InstallPermit> {
        (self.0)(owner).ok_or_else(|| anyhow::anyhow!("hosted install authority is no longer live"))
    }

    /// Admit a synchronous effect on this exact owner and retain its permit
    /// until the effect finishes.
    ///
    /// # Errors
    /// Returns the denial or the error from the admitted effect.
    pub fn run<T>(
        &self,
        owner: PrincipalUid,
        effect: impl FnOnce(PrincipalUid) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        decision::run(owner, |owner| (self.0)(owner), effect)
            .ok_or_else(|| anyhow::anyhow!("hosted install authority is no longer live"))?
    }
}
