//! Install effects and caller-supplied options.

use std::sync::Arc;

use anyhow::Context;
use astrid_events::EventBus;
use astrid_storage::RuntimePrincipalStore;

/// Options passed to [`super::install_from_local_path`].
#[derive(Default)]
pub struct InstallOptions {
    /// Install into the selected project's capsules directory instead of the
    /// principal's home directory.
    pub workspace: bool,
    /// The source string the user originally typed (e.g. a GitHub
    /// URL). Stored verbatim in `meta.json` so
    /// `astrid capsule update` can re-fetch from the same place.
    /// `None` for direct local-path installs where the source IS the
    /// path.
    pub original_source: Option<String>,
    /// Skip the post-install import-satisfaction warning. CLI's batch
    /// distro init sets this — every capsule in a distro is installed
    /// together so partial-state warnings aren't useful.
    pub skip_import_check: bool,
    /// External event bus to plumb through the lifecycle hook. The
    /// CLI passes one with a stdin elicit handler subscribed. The
    /// kernel-side handler passes `None` — no human at the daemon end
    /// to answer prompts.
    pub lifecycle_bus: Option<EventBus>,
    /// Authoritative principal store used to publish the package. When set,
    /// the native target is only a verified disposable materialization; the
    /// durable package is committed before this function reports success.
    /// It may be absent only for an explicitly external workspace install;
    /// non-workspace callers fail closed and must route through the typed
    /// kernel install API.
    pub storage: Option<Arc<RuntimePrincipalStore>>,
    /// Immutable owner captured by the daemon before staging any install effects.
    pub admitted_uid: Option<astrid_core::PrincipalUid>,
    /// Daemon policy to recheck at hosted install effect boundaries.
    pub hosted_admission: Option<crate::InstallAdmission>,
    /// Bounded distro provenance copied into the durable `meta.json` package
    /// record. These fields are integrity/audit metadata only.
    pub provenance_distro: Option<String>,
    /// Canonical source-artifact digest copied into durable metadata.
    pub provenance_source_digest: Option<String>,
    /// Daemon journal attempt to publish with durable prior-package custody.
    pub publication_attempt: Option<uuid::Uuid>,
    /// Observed package generation; filtered refresh fail-closes on mismatch.
    pub expected_package_generation: Option<astrid_storage::CapsulePackageGeneration>,
    /// Host-audit sink for the lifecycle hook's host calls. The daemon passes
    /// its signed audit sink; `None` leaves them on observability tracing.
    pub audit_sink: Option<Arc<dyn astrid_capsule::HostAuditSink>>,
    /// Kernel-owned execution accounting, shared with active capsules rather
    /// than reset for each installation. Absent for standalone previews.
    pub lifecycle_cpu: Option<astrid_capsule::user_cpu::throttle::ExecutionThrottle>,
}

impl InstallOptions {
    /// Check the daemon authority held by a blocking worker before it starts.
    ///
    /// # Errors
    /// Returns an error for lost authority or a missing hosted owner.
    pub fn worker_admission(&self) -> anyhow::Result<Option<crate::InstallPermit>> {
        self.hosted_admission
            .as_ref()
            .map(|admission| {
                let owner = self
                    .admitted_uid
                    .context("hosted install worker has no admitted owner")?;
                admission.permit(owner)
            })
            .transpose()
    }
}
