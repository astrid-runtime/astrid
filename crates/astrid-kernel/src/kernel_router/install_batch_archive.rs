//! Immutable install archive snapshots and their downstream consumers.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use astrid_capsule_install::{AuthorityDecision, InstallAdmission, InstallOptions, InstallOutput};
use astrid_core::PrincipalUid;
use astrid_core::kernel_api::{CapsuleInstallAuthority, CapsuleInstallBatchMember};

mod snapshot_decision;

/// The same bound as the batch member and provenance digest paths.
pub(super) use snapshot_decision::MAX_SOURCE_BYTES;

pub(super) struct ArchiveSnapshot {
    bytes: Vec<u8>,
    manifest: astrid_capsule::manifest::CapsuleManifest,
}

impl ArchiveSnapshot {
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) const fn manifest(&self) -> &astrid_capsule::manifest::CapsuleManifest {
        &self.manifest
    }
}

/// Check the original authority in the worker before it touches a pathname.
pub(super) async fn read_source<T: Send + 'static>(
    owner: PrincipalUid,
    admission: Option<InstallAdmission>,
    read: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (sender, result) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let read_if_waiting = || {
            snapshot_decision::queued_read(!sender.is_closed(), read)
                .ok_or_else(|| anyhow::anyhow!("install source read was cancelled"))?
                .map_err(anyhow::Error::msg)
        };
        let outcome = match admission {
            Some(gate) => gate.run(owner, |_| read_if_waiting()),
            None => read_if_waiting(),
        };
        let _ = sender.send(outcome.map_err(|error| error.to_string()));
    });
    result
        .await
        .map_err(|error| format!("install source task stopped: {error}"))?
}

pub(super) fn prepare_archive(
    source: &Path,
    member: Option<&CapsuleInstallBatchMember>,
) -> Result<ArchiveSnapshot, String> {
    let bytes = if let Some(member) = member {
        snapshot_batch_archive(source, member)?
    } else {
        let (file, size) = super::install_batch::open_install_archive_source(source)?;
        snapshot(source, file, size)?
    };
    let manifest = astrid_capsule_install::read_archive_manifest_bytes(&bytes)
        .map_err(|error| format!("validate capsule archive manifest: {error:#}"))?;
    if let Some(member) = member
        && (manifest.package.name != member.id || manifest.package.version != member.version)
    {
        return Err(format!(
            "batch member identity mismatch: expected {} {}, got {} {}",
            member.id, member.version, manifest.package.name, manifest.package.version
        ));
    }
    Ok(ArchiveSnapshot { bytes, manifest })
}

pub(super) fn snapshot_batch_archive(
    source: &Path,
    expected: &CapsuleInstallBatchMember,
) -> Result<Vec<u8>, String> {
    let file = super::install_batch::open_batch_archive_source(source, expected)?;
    snapshot(source, file, expected.source_bytes)
}

fn snapshot(source: &Path, file: File, size: u64) -> Result<Vec<u8>, String> {
    let limit = snapshot_decision::read_limit(size).ok_or_else(|| {
        format!(
            "capsule source {} exceeds {MAX_SOURCE_BYTES}-byte archive limit",
            source.display()
        )
    })?;
    let capacity = usize::try_from(size).map_err(|_| {
        format!(
            "capsule source {} is too large for this host",
            source.display()
        )
    })?;
    let mut bytes = Vec::with_capacity(capacity);
    let mut bounded = std::io::Read::take(file, limit);
    let copied = std::io::copy(&mut bounded, &mut bytes)
        .map_err(|error| format!("snapshot capsule source {}: {error}", source.display()))?;
    snapshot_decision::accept(size, copied, bytes).ok_or_else(|| {
        format!(
            "capsule source {} changed while it was being snapshotted",
            source.display()
        )
    })
}

pub(super) async fn run_authorized_archive_install(
    kernel: &Arc<crate::Kernel>,
    principal: &astrid_core::principal::PrincipalId,
    archive: ArchiveSnapshot,
    home: astrid_core::dirs::AstridHome,
    options: InstallOptions,
    authority: CapsuleInstallAuthority,
    install_guard: std::sync::Arc<crate::principal_install_gate::PrincipalInstallGuard>,
) -> Result<InstallOutput, String> {
    let workspace_layout = kernel.workspace_layout.clone();
    let workspace_root = kernel.workspace_root.clone();
    let principal = principal.clone();
    tokio::task::spawn_blocking(move || {
        // Transaction keeps its Arc. This clone outlives a cancelled async waiter.
        let _install_guard = install_guard;
        let _worker_permit = options.worker_admission()?;
        let authority = if authority == CapsuleInstallAuthority::Automatic {
            AuthorityDecision::Automatic
        } else {
            let inspection =
                astrid_capsule_install::inspect_archive_bytes_for_principal_in_workspace(
                    archive.bytes(),
                    &home,
                    &principal,
                    false,
                    Some(&workspace_root),
                    &workspace_layout,
                )
                .map_err(|error| anyhow::anyhow!("inspect capsule install authority: {error:#}"))?;
            match authority {
                CapsuleInstallAuthority::Automatic => AuthorityDecision::Automatic,
                CapsuleInstallAuthority::ExplicitApproval => AuthorityDecision::ExplicitApproval {
                    content_digest: inspection.content_digest,
                },
                CapsuleInstallAuthority::OperatorDistribution => {
                    AuthorityDecision::OperatorDistribution {
                        content_digest: inspection.content_digest,
                    }
                },
            }
        };
        astrid_capsule_install::unpack_and_install_authorized_bytes_for_principal_in_workspace(
            archive.bytes(),
            &home,
            options,
            &principal,
            Some(&workspace_root),
            &authority,
            &workspace_layout,
        )
    })
    .await
    .map_err(|error| format!("install task panicked: {error}"))?
    .map_err(|error| format!("install failed: {error:#}"))
}
