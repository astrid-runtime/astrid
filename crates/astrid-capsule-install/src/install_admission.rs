//! Optional daemon admission at the native package effect boundaries.

use std::sync::Arc;

use astrid_core::PrincipalUid;

mod decision;

/// Observe the originating daemon authority at a native install boundary.
#[derive(Clone)]
pub struct InstallAdmission(Arc<dyn Fn(PrincipalUid) -> bool + Send + Sync>);

impl InstallAdmission {
    /// Use an immutable host callback. It must not hold guards across the install.
    pub fn new(check: impl Fn(PrincipalUid) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(check))
    }

    /// Recheck this authority against the exact durable package owner.
    ///
    /// # Errors
    /// Returns an error when the originating request lost its authority.
    pub fn check(&self, owner: PrincipalUid) -> anyhow::Result<()> {
        self.run(owner, |_| Ok(()))
    }

    pub(crate) fn run<T>(
        &self,
        owner: PrincipalUid,
        effect: impl FnOnce(PrincipalUid) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        decision::run(owner, |owner| (self.0)(owner), effect)
            .ok_or_else(|| anyhow::anyhow!("hosted install authority is no longer live"))?
    }
}
