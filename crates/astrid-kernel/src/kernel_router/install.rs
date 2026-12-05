//! Kernel-side `InstallCapsule` handler.
//!
//! Delegates to the shared install library at
//! [`astrid_capsule_install`]. The handler is **path-only**: network
//! sources (`@org/repo`, GitHub URLs, `gh:`, raw HTTPS)
//! are rejected with a structured error. The daemon must not fetch
//! arbitrary bytes during an install — that posture is enforced here.
//!
//! Flow:
//!
//! 1. Resolve the source string to a local path (rejecting remote shapes
//!    and `file://` is stripped to a real path).
//! 2. Hand the path to the authorized archive/directory installer. The daemon
//!    has no human interaction channel here, so only artifacts signed by this
//!    runtime's build identity are accepted automatically.
//! 3. On success, content-addressing has populated `bin/<hash>.wasm` /
//!    `wit/<hash>.wit` and the per-capsule directory now holds the
//!    manifest + meta. Reconcile that exact capsule into a fresh live runtime
//!    generation so installs and upgrades take effect without daemon restart.
//! 4. Serialize the [`InstallOutput`] as a flat JSON payload the
//!    dashboard can render.
//!
//! [`InstallOutput`]: astrid_capsule_install::InstallOutput

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use astrid_capsule_install::{
    AuthorityDecision, InstallAdmission, InstallOptions, InstallOutput, InstallPhase,
    inspect_directory_for_principal_with_layout,
};
use astrid_core::kernel_api::{
    CapsuleInstallAuthority, CapsuleInstallBatchMember, CapsuleInstallEnv,
    CapsuleInstallProvenance, EnvStorageScope, EnvValueKind, InstalledCapsuleGeneration,
};
use astrid_events::kernel_api::KernelResponse;
use astrid_storage::{KvBatchCondition, KvBatchMutation, KvEntryKey, KvMutationBatch};

mod directory_source;
pub(super) mod env_edit;
pub(super) mod env_journal;
pub(super) mod policy;
mod transaction_owner;

use crate::principal_install_gate::PrincipalInstallGuard;

use super::install_batch_archive::{self, ArchiveSnapshot};
use directory_source::DirectorySource;
use env_edit::EnvEdit;

struct EnvSnapshot {
    scope: EnvStorageScope,
    key: KvEntryKey,
    previous: Option<Vec<u8>>,
    staged: Option<Vec<u8>>,
}

struct EnvTransaction {
    journal: Option<tokio::sync::Mutex<env_journal::Journal>>,
    _default_fence: tokio::sync::OwnedRwLockWriteGuard<()>,
}

impl EnvTransaction {
    async fn rollback(self, kernel: &Arc<crate::Kernel>) -> Result<(), String> {
        if let Some(journal) = self.journal {
            journal
                .into_inner()
                .rollback(kernel.kv.as_ref(), kernel.principal_store.as_ref())
                .await
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    async fn prepare_activation(
        &mut self,
        kernel: &crate::Kernel,
        owner: astrid_core::PrincipalUid,
        output: &InstallOutput,
    ) -> Result<(), String> {
        if let Some(journal) = &mut self.journal {
            let publication = output.publication.ok_or_else(|| {
                "install with environment intent returned no publication receipt".to_owned()
            })?;
            journal
                .get_mut()
                .prepare_activation(
                    kernel.kv.as_ref(),
                    owner,
                    output.capsule_id.as_str(),
                    publication,
                )
                .await
                .map_err(|error| format!("prepare install environment activation: {error}"))?;
        }
        Ok(())
    }

    async fn finish_activation(self, kernel: &crate::Kernel) {
        if let Some(journal) = self.journal
            && let Err(error) = journal
                .into_inner()
                .finish_with_store(kernel.kv.as_ref(), kernel.principal_store.as_ref())
                .await
        {
            tracing::error!(%error, "activated install environment journal still requires cleanup");
        }
    }
}

/// Handle `KernelRequest::InstallCapsule` by delegating to the shared
/// install library.
pub(super) struct InstallCapsuleRequest<'a> {
    pub(super) caller: &'a astrid_core::principal::PrincipalId,
    pub(super) requested_target: Option<&'a astrid_core::principal::PrincipalId>,
    pub(super) captured_target_uid: astrid_core::PrincipalUid,
    pub(super) admission: Option<InstallAdmission>,
    pub(super) source: &'a str,
    pub(super) workspace: bool,
    pub(super) provenance: Option<&'a CapsuleInstallProvenance>,
    pub(super) authority: CapsuleInstallAuthority,
    pub(super) env: &'a [CapsuleInstallEnv],
    pub(super) expected_generation: Option<&'a InstalledCapsuleGeneration>,
    pub(super) batch_member: Option<&'a CapsuleInstallBatchMember>,
}

pub(super) async fn handle_install_capsule(
    kernel: &Arc<crate::Kernel>,
    request: InstallCapsuleRequest<'_>,
) -> KernelResponse {
    let expected_package_generation = match super::install_generation::expected_package_generation(
        request.expected_generation,
        request.batch_member,
    ) {
        Ok(generation) => generation,
        Err(error) => return KernelResponse::Error(error),
    };
    let InstallCapsuleRequest {
        caller,
        requested_target,
        captured_target_uid,
        admission,
        source,
        workspace,
        provenance,
        authority,
        env,
        expected_generation: _,
        batch_member,
    } = request;
    if workspace {
        return KernelResponse::Error(
            "workspace installs are CLI-only — the daemon has no meaningful CWD; \
             use a daemon install (drop the --workspace flag) instead"
                .to_string(),
        );
    }

    let target = requested_target.unwrap_or(caller);
    let admitted_uid =
        match validate_install_target(kernel, target, captured_target_uid, admission.as_ref()) {
            Ok(uid) => uid,
            Err(error) => return KernelResponse::Error(error),
        };

    let install_guard = match admit_install(kernel, target).await {
        Ok(guard) => guard,
        Err(error) => return KernelResponse::Error(error),
    };
    let package = match prepare_install_source(
        source,
        kernel.astrid_home.root(),
        admitted_uid,
        admission.as_ref(),
        batch_member,
    )
    .await
    {
        Ok(package) => package,
        Err(error) => return KernelResponse::Error(error),
    };
    if let Err(error) = validate_install_provenance(package.archive_bytes(), provenance) {
        return KernelResponse::Error(error);
    }
    let lifecycle_cpu = match crate::user_resources::execution_throttle(
        &kernel.user_cpu,
        &kernel.profile_cache,
        &kernel.groups,
        target,
    )
    .await
    {
        Ok(throttle) => throttle,
        Err(error) => return KernelResponse::Error(error),
    };
    let mut options = daemon_install_options(
        kernel,
        admitted_uid,
        source,
        provenance,
        expected_package_generation,
        lifecycle_cpu,
    );
    options.hosted_admission = admission;
    let transaction = InstallTransaction {
        target: target.clone(),
        owner: admitted_uid,
        package,
        authority,
        env: env.to_vec(),
        options,
        install_guard,
    };
    let Some((transaction, work)) =
        transaction_owner::attach(transaction, kernel.runtime_work.admit_owned())
    else {
        return KernelResponse::Error("runtime is shutting down".to_owned());
    };

    let kernel = Arc::clone(kernel);
    // The observer may be dropped while a storage or install worker is
    // outstanding. The task retains the shutdown permit and rollback duty
    // until the transaction commits or concludes its compensation.
    match tokio::spawn(async move {
        let _work = work;
        execute_install_transaction(&kernel, transaction).await
    })
    .await
    {
        Ok(Ok(output)) => KernelResponse::Success(install_output_json(&output)),
        Ok(Err(error)) => KernelResponse::Error(error),
        Err(error) => KernelResponse::Error(format!("install transaction task failed: {error}")),
    }
}

pub(super) async fn admit_install(
    kernel: &crate::Kernel,
    target: &astrid_core::PrincipalId,
) -> Result<Arc<PrincipalInstallGuard>, String> {
    let guard = kernel
        .principal_install_gate
        .try_enter(target)
        .ok_or_else(|| {
            format!(
                "principal {target} has an install, provisioning, or retirement in progress; retry"
            )
        })?;
    // Exclude a new deletion reservation while checking for one retained
    // by an interrupted deletion, including after daemon restart.
    kernel
        .ownership_store
        .ensure_alias_available(target)
        .await
        .map_err(|error| format!("principal {target} is unavailable for install: {error}"))?;
    if let Some(store) = kernel.principal_store.as_ref()
        && crate::invite::PendingEnrollment::exists(store.kv().as_ref(), target)
            .await
            .map_err(|error| format!("check invite enrollment for {target}: {error}"))?
    {
        return Err(format!(
            "principal {target} has a pending invite enrollment"
        ));
    }
    Ok(guard)
}

struct InstallTransaction {
    target: astrid_core::PrincipalId,
    owner: astrid_core::PrincipalUid,
    package: InstallSource,
    authority: CapsuleInstallAuthority,
    env: Vec<CapsuleInstallEnv>,
    options: InstallOptions,
    /// Alias exclusion held through compensation. Workers keep a clone.
    install_guard: Arc<PrincipalInstallGuard>,
}

/// Validate the captured directory binding before reading or staging the source.
fn validate_install_target(
    kernel: &crate::Kernel,
    target: &astrid_core::PrincipalId,
    captured_uid: astrid_core::PrincipalUid,
    admission: Option<&astrid_capsule_install::InstallAdmission>,
) -> Result<astrid_core::PrincipalUid, String> {
    let uid = kernel
        .principal_directory
        .bound_uid(target, Some(captured_uid))
        .map_err(|error| format!("resolve target principal {target}: {error}"))?;
    if let Some(admission) = admission {
        admission.check(uid).map_err(|error| error.to_string())?;
    }
    Ok(uid)
}

/// Stage, install and activate on the same task, compensating on failure.
async fn execute_install_transaction(
    kernel: &Arc<crate::Kernel>,
    transaction: InstallTransaction,
) -> Result<InstallOutput, String> {
    let InstallTransaction {
        target,
        owner,
        package,
        authority,
        env,
        mut options,
        install_guard,
    } = transaction;
    let target = &target;
    let admitted_uid = owner;
    let home = kernel.astrid_home.clone();
    let admission = options.hosted_admission.clone();
    let mut env_transaction = stage_env_values(
        kernel,
        target,
        admitted_uid,
        package.manifest(),
        &env,
        admission.as_ref(),
    )
    .await?;
    options.publication_attempt = env_transaction
        .as_mut()
        .and_then(|transaction| transaction.journal.as_mut())
        .and_then(|journal| journal.get_mut().package_attempt());
    let install = match package {
        InstallSource::Archive(archive) => {
            install_batch_archive::run_authorized_archive_install(
                kernel,
                target,
                *archive,
                home,
                options,
                authority,
                Arc::clone(&install_guard),
            )
            .await
        },
        InstallSource::Directory(snapshot) => {
            run_authorized_directory_install(
                kernel,
                target,
                *snapshot,
                home,
                options,
                authority,
                Arc::clone(&install_guard),
            )
            .await
        },
    };
    let output = match install {
        Ok(output) => output,
        Err(error) => {
            return Err(rollback_failed_install(kernel, env_transaction, error).await);
        },
    };

    if let Some(transaction) = &mut env_transaction
        && let Err(error) = transaction
            .prepare_activation(kernel, admitted_uid, &output)
            .await
    {
        return Err(rollback_failed_install(kernel, env_transaction, error).await);
    }

    // Reconcile the exact installed capsule into the live runtime. An upgrade
    // must create a new runtime generation even when its bytes/hash are
    // unchanged (configuration and lifecycle state may have changed); merely
    // calling `ensure_principal_loaded` would return early on the old view.
    if let Err(error) = activate_installed_capsule(
        kernel,
        target,
        admitted_uid,
        &output,
        admission.as_ref(),
        env_transaction
            .as_ref()
            .and_then(|transaction| transaction.journal.as_ref()),
    )
    .await
    {
        return Err(rollback_failed_install(kernel, env_transaction, error).await);
    }
    if let Some(transaction) = env_transaction {
        transaction.finish_activation(kernel).await;
    }
    crate::capsule_audit::record_capsule_installed(kernel, target, &output).await;
    Ok(output)
}

async fn rollback_failed_install(
    kernel: &Arc<crate::Kernel>,
    transaction: Option<EnvTransaction>,
    error: String,
) -> String {
    if let Some(transaction) = transaction
        && let Err(rollback) = transaction.rollback(kernel).await
    {
        return format!("{error}; install environment recovery pending: {rollback}");
    }
    error
}

fn daemon_install_options(
    kernel: &Arc<crate::Kernel>,
    admitted_uid: astrid_core::PrincipalUid,
    source: &str,
    provenance: Option<&CapsuleInstallProvenance>,
    expected_package_generation: Option<astrid_storage::CapsulePackageGeneration>,
    lifecycle_cpu: Option<astrid_capsule::user_cpu::throttle::ExecutionThrottle>,
) -> InstallOptions {
    InstallOptions {
        workspace: false,
        original_source: Some(source.to_string()),
        skip_import_check: false,
        // Kernel installs run unattended. Capsules needing install-time
        // elicitation must receive configuration through the request env.
        lifecycle_bus: None,
        storage: kernel.principal_store.clone().map(Arc::new),
        admitted_uid: Some(admitted_uid),
        hosted_admission: None,
        publication_attempt: None,
        provenance_distro: provenance.and_then(|value| value.distro.clone()),
        provenance_source_digest: provenance.and_then(|value| value.source_digest.clone()),
        expected_package_generation,
        // Install and upgrade hooks record their host calls (file writes,
        // network, HTTP) on the signed audit log like a running capsule.
        audit_sink: Some(Arc::new(kernel.audit_sink.as_ref().clone())),
        lifecycle_cpu,
    }
}

enum InstallSource {
    Archive(Box<ArchiveSnapshot>),
    Directory(Box<DirectorySource>),
}

impl InstallSource {
    fn manifest(&self) -> &astrid_capsule::manifest::CapsuleManifest {
        match self {
            Self::Archive(archive) => archive.manifest(),
            Self::Directory(snapshot) => snapshot.manifest(),
        }
    }

    fn archive_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Archive(archive) => Some(archive.bytes()),
            Self::Directory(_) => None,
        }
    }
}

/// Parse the transport spelling without performing a pathname operation.
fn local_install_path(source: &str) -> Result<PathBuf, String> {
    let is_remote = source.starts_with("https://")
        || source.starts_with("http://")
        || source.starts_with("github.com/")
        || source.starts_with('@')
        || source.starts_with("gh:");
    if is_remote {
        return Err(format!(
            "kernel-side install accepts only local paths; resolve '{source}' via the \
             gateway registry route first (the daemon never fetches URLs)"
        ));
    }
    Ok(PathBuf::from(
        source.strip_prefix("file://").unwrap_or(source),
    ))
}

/// A replay may disclose the completed package only after reading and
/// verifying the declared source with a fresh receipt. Re-observe the package
/// under a separate live receipt after this potentially slow read.
pub(super) async fn verify_completed_batch_install(
    kernel: &Arc<crate::Kernel>,
    owners: &super::install_batch::InstallOwners,
    source: &str,
    member: &CapsuleInstallBatchMember,
    admission: InstallAdmission,
) -> Result<Option<super::install_batch::VerifiedInstalledBatchMember>, String> {
    let path = local_install_path(source)?;
    let owner = owners.target_uid();
    let declared = member.clone();
    install_batch_archive::read_source(owner, Some(admission.clone()), move || {
        super::install_batch::verify_completed_archive_source(&path, &declared)
    })
    .await?;
    let _permit = admission.permit(owner).map_err(|error| error.to_string())?;
    owners.ensure_current(&kernel.principal_directory)?;
    let observed = super::install_batch::verified_installed_member(kernel, owner, member)?;
    owners.ensure_current(&kernel.principal_directory)?;
    Ok(observed)
}

async fn prepare_install_source(
    source: &str,
    private_home: &Path,
    owner: astrid_core::PrincipalUid,
    admission: Option<&InstallAdmission>,
    member: Option<&CapsuleInstallBatchMember>,
) -> Result<InstallSource, String> {
    let path = local_install_path(source)?;
    let admission = admission.cloned();
    let member = member.cloned();
    let private_home = private_home.to_path_buf();
    install_batch_archive::read_source(owner, admission, move || {
        if member.is_some()
            || path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("capsule"))
        {
            return install_batch_archive::prepare_archive(&path, member.as_ref())
                .map(Box::new)
                .map(InstallSource::Archive);
        }
        DirectorySource::capture(&path, &private_home)
            .map(Box::new)
            .map(InstallSource::Directory)
            .map_err(|error| format!("prepare capsule directory: {error:#}"))
    })
    .await
}

async fn run_authorized_directory_install(
    kernel: &Arc<crate::Kernel>,
    principal: &astrid_core::principal::PrincipalId,
    snapshot: DirectorySource,
    home: astrid_core::dirs::AstridHome,
    options: InstallOptions,
    authority: CapsuleInstallAuthority,
    install_guard: Arc<PrincipalInstallGuard>,
) -> Result<InstallOutput, String> {
    let workspace_layout = kernel.workspace_layout.clone();
    let workspace_root = kernel.workspace_root.clone();
    let principal = principal.clone();
    tokio::task::spawn_blocking(move || {
        // Transaction keeps its Arc. This clone outlives a cancelled async waiter.
        let _install_guard = install_guard;
        let _worker_permit = options.worker_admission()?;
        let path = snapshot.path();
        let authority =
            daemon_directory_authority(&path, &home, &principal, &workspace_layout, authority)?;
        astrid_capsule_install::install_from_local_path_authorized_for_principal_in_workspace(
            &path,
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

fn daemon_directory_authority(
    path: &Path,
    home: &astrid_core::dirs::AstridHome,
    principal: &astrid_core::principal::PrincipalId,
    workspace_layout: &astrid_core::dirs::WorkspaceLayout,
    authority: CapsuleInstallAuthority,
) -> anyhow::Result<AuthorityDecision> {
    if authority == CapsuleInstallAuthority::Automatic {
        return Ok(AuthorityDecision::Automatic);
    }
    let inspection =
        inspect_directory_for_principal_with_layout(path, home, principal, false, workspace_layout)
            .map_err(|error| anyhow::anyhow!("inspect capsule install authority: {error:#}"))?;
    Ok(match authority {
        CapsuleInstallAuthority::Automatic => AuthorityDecision::Automatic,
        CapsuleInstallAuthority::ExplicitApproval => AuthorityDecision::ExplicitApproval {
            content_digest: inspection.content_digest,
        },
        CapsuleInstallAuthority::OperatorDistribution => AuthorityDecision::OperatorDistribution {
            content_digest: inspection.content_digest,
        },
    })
}

const MAX_PROVENANCE_TEXT_BYTES: usize = 128;
const MAX_SOURCE_DIGEST_BYTES: u64 = install_batch_archive::MAX_SOURCE_BYTES;

/// Validate and, when supplied, bind source provenance to the exact local
/// archive bytes before the install transaction stages env or publishes a
/// durable package. The wire accepts only canonical lowercase BLAKE3 text;
/// callers cannot use a path or an arbitrary label as a digest.
fn validate_install_provenance(
    archive: Option<&[u8]>,
    provenance: Option<&CapsuleInstallProvenance>,
) -> Result<(), String> {
    let Some(provenance) = provenance else {
        return Ok(());
    };
    if let Some(distro) = provenance.distro.as_deref()
        && (distro.is_empty()
            || distro.len() > MAX_PROVENANCE_TEXT_BYTES
            || distro.chars().any(char::is_control))
    {
        return Err(
            "install provenance distro must be 1..=128 bytes and contain no control characters"
                .to_owned(),
        );
    }
    let Some(expected) = provenance.source_digest.as_deref() else {
        return Ok(());
    };
    if expected.len() != 71
        || !expected.starts_with("blake3:")
        || !expected[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(
            "install provenance source_digest must be canonical blake3:<64 lowercase hex>"
                .to_owned(),
        );
    }
    let bytes = archive.ok_or_else(|| {
        "install provenance source_digest is supported only for a local capsule archive".to_owned()
    })?;
    if bytes.len() as u64 > MAX_SOURCE_DIGEST_BYTES {
        return Err(format!(
            "install provenance source exceeds {MAX_SOURCE_DIGEST_BYTES}-byte digest limit"
        ));
    }
    let actual = format!("blake3:{}", blake3::hash(bytes).to_hex());
    if actual != expected {
        return Err(format!(
            "install provenance source_digest mismatch: expected {expected}, got {actual}"
        ));
    }
    Ok(())
}

async fn stage_env_values(
    kernel: &Arc<crate::Kernel>,
    target: &astrid_core::principal::PrincipalId,
    admitted_uid: astrid_core::PrincipalUid,
    manifest: &astrid_capsule::manifest::CapsuleManifest,
    values: &[CapsuleInstallEnv],
    admission: Option<&astrid_capsule_install::InstallAdmission>,
) -> Result<Option<EnvTransaction>, String> {
    let capsule = manifest.package.name.clone();
    validate_env_values(manifest, values)?;

    // Keep defaults, inherited grants and other installs out through commit/rollback,
    // including installs with no environment changes. Package publication must not
    // race a grant's absence check and inherited configuration copy.
    // Otherwise one rollback can restore another failed install's staged value.
    // Never wait here: activation may itself request an install.
    let default_fence = Arc::clone(&kernel.env_install_fence)
        .try_write_owned()
        .map_err(|_| "environment transaction in progress; retry the install".to_owned())?;
    // Serialize shared/agent environment staging with admin default writes.
    // Keep the lock only for the KV transaction, never capsule activation.
    let _env_guard = kernel.admin_write_lock.lock().await;

    let uid = kernel
        .principal_directory
        .bound_uid(target, Some(admitted_uid))
        .map_err(|error| format!("validate install environment owner: {error}"))?;
    // Snapshot values are observations of privileged principal and site
    // state. Retain the original authority's drain receipt until the reads
    // finish. Each staged write acquires its own fresh receipt at the writer.
    let read_permit = admission
        .map(|gate| gate.permit(uid))
        .transpose()
        .map_err(|error| error.to_string())?;
    let mut snapshots = Vec::with_capacity(values.len());
    for value in values {
        let (scope, key) = install_env_address(uid, &capsule, value)?;
        let previous = kernel
            .kv
            .get(key.namespace(), key.key())
            .await
            .map_err(|error| format!("read previous environment value: {error}"))?;
        let staged = if value.kind == EnvValueKind::Secret && value.value.is_empty() {
            None
        } else {
            Some(value.value.as_bytes().to_vec())
        };
        if previous == staged {
            continue;
        }
        snapshots.push(EnvSnapshot {
            scope,
            key,
            previous,
            staged,
        });
    }
    drop(read_permit);
    let (agent, shared) = partition_env_snapshots(snapshots);
    let journal = stage_env_groups(kernel, uid, &capsule, admission, &agent, &shared).await?;
    Ok(Some(EnvTransaction {
        journal: Some(tokio::sync::Mutex::new(journal)),
        _default_fence: default_fence,
    }))
}

async fn stage_env_groups(
    kernel: &Arc<crate::Kernel>,
    uid: astrid_core::PrincipalUid,
    capsule: &str,
    admission: Option<&InstallAdmission>,
    agent: &[EnvSnapshot],
    shared: &[EnvSnapshot],
) -> Result<env_journal::Journal, String> {
    let journal = env_journal::Journal::begin(
        kernel.kv.as_ref(),
        uid,
        capsule,
        !agent.is_empty(),
        !shared.is_empty(),
        env_write_admission(admission, uid),
        true,
    )
    .await
    .map_err(|error| format!("begin install environment intent: {error}"))?;
    for (scope, group) in [
        (EnvStorageScope::Agent, agent),
        (EnvStorageScope::Shared, shared),
    ] {
        let result = apply_env_snapshot_group(
            kernel,
            group,
            env_write_admission(admission, uid),
            &journal,
            scope,
        )
        .await;
        let error = match result {
            Ok(true) => continue,
            Ok(false) => {
                "stage install environment values lost a concurrent update; retry the install"
                    .to_owned()
            },
            Err(error) => error,
        };
        if let Err(recovery) = journal.finish(kernel.kv.as_ref()).await {
            return Err(format!(
                "{error}; install environment recovery pending: {recovery}"
            ));
        }
        return Err(error);
    }
    Ok(journal)
}

fn env_write_admission(
    admission: Option<&InstallAdmission>,
    uid: astrid_core::PrincipalUid,
) -> Option<astrid_storage::kv::KvWriteAdmission> {
    admission.cloned().map(|gate| {
        let admit: astrid_storage::kv::KvWriteAdmission = Box::new(move || {
            gate.permit(uid)
                .ok()
                .map(|permit| Box::new(permit) as Box<dyn Send>)
        });
        admit
    })
}

fn validate_env_values(
    manifest: &astrid_capsule::manifest::CapsuleManifest,
    values: &[CapsuleInstallEnv],
) -> Result<(), String> {
    let mut seen = HashSet::new();
    for value in values {
        if !seen.insert(value.key.clone()) {
            return Err(format!("duplicate install environment key {:?}", value.key));
        }
        if value.key.is_empty() || value.key.contains('\0') || value.key.contains(':') {
            return Err(
                "install environment key must be non-empty and must not contain ':'".into(),
            );
        }
        let declaration = manifest.env.get(&value.key).ok_or_else(|| {
            format!(
                "install environment key {:?} is not declared by capsule",
                value.key
            )
        })?;
        let is_secret = declaration.env_type.eq_ignore_ascii_case("secret");
        if is_secret != (value.kind == EnvValueKind::Secret) {
            return Err(format!(
                "install environment key {:?} has the wrong typed projection",
                value.key
            ));
        }
        let limit = if is_secret { 64 * 1024 } else { 1 << 20 };
        if value.value.len() > limit {
            return Err(format!(
                "install environment value for {:?} exceeds {limit}-byte limit",
                value.key
            ));
        }
        if !declaration.enum_values.is_empty()
            && !declaration
                .enum_values
                .iter()
                .any(|allowed| allowed == &value.value)
        {
            return Err(format!(
                "invalid value for install environment key {:?}",
                value.key
            ));
        }
    }

    Ok(())
}

fn install_env_address(
    uid: astrid_core::PrincipalUid,
    capsule: &str,
    value: &CapsuleInstallEnv,
) -> Result<(EnvStorageScope, KvEntryKey), String> {
    // Install secrets are the site credential. Every assigned principal
    // reads them via Shared fallback unless they set their own Agent secret.
    // Non-secret values stay Agent-scoped so AgentModify can copy `__env:`.
    let destination =
        env_edit::destination(value.kind == EnvValueKind::Secret, uid, capsule, &value.key);
    let (scope, namespace, key) = match destination {
        env_edit::Destination::PrincipalText {
            owner,
            capsule,
            field,
        } => (
            EnvStorageScope::Agent,
            astrid_storage::env::principal_capsule_namespace(owner, capsule),
            astrid_storage::env::env_key(field),
        ),
        env_edit::Destination::SharedSecret { capsule, field } => (
            EnvStorageScope::Shared,
            astrid_storage::env::system_secret_namespace(capsule),
            format!("{}{field}", astrid_storage::env::SECRET_KEY_PREFIX),
        ),
    };
    let key = KvEntryKey::new(namespace, key)
        .map_err(|error| format!("create environment batch key: {error}"))?;
    Ok((scope, key))
}

#[cfg(test)]
fn env_namespace(
    uid: astrid_core::identity::PrincipalUid,
    capsule: &str,
    kind: EnvValueKind,
    scope: EnvStorageScope,
) -> String {
    match (kind, scope) {
        (EnvValueKind::Text, EnvStorageScope::Agent) => {
            astrid_storage::env::principal_capsule_namespace(uid, capsule)
        },
        (EnvValueKind::Text, EnvStorageScope::Shared) => {
            astrid_storage::env::system_capsule_namespace(capsule)
        },
        (EnvValueKind::Secret, EnvStorageScope::Agent) => {
            astrid_storage::env::principal_secret_namespace(uid, capsule)
        },
        (EnvValueKind::Secret, EnvStorageScope::Shared) => {
            astrid_storage::env::system_secret_namespace(capsule)
        },
    }
}

#[cfg(test)]
fn env_storage_key(value: &CapsuleInstallEnv) -> String {
    match value.kind {
        EnvValueKind::Text => astrid_storage::env::env_key(&value.key),
        EnvValueKind::Secret => format!("{}{}", astrid_storage::env::SECRET_KEY_PREFIX, value.key),
    }
}

fn partition_env_snapshots(snapshots: Vec<EnvSnapshot>) -> (Vec<EnvSnapshot>, Vec<EnvSnapshot>) {
    let mut agent = Vec::new();
    let mut shared = Vec::new();
    for snapshot in snapshots {
        match snapshot.scope {
            EnvStorageScope::Agent => agent.push(snapshot),
            EnvStorageScope::Shared => shared.push(snapshot),
        }
    }
    (agent, shared)
}

async fn apply_env_snapshot_group(
    kernel: &Arc<crate::Kernel>,
    snapshots: &[EnvSnapshot],
    admission: Option<astrid_storage::kv::KvWriteAdmission>,
    journal: &env_journal::Journal,
    scope: EnvStorageScope,
) -> Result<bool, String> {
    if snapshots.is_empty() {
        return Ok(true);
    }
    let mut conditions = Vec::with_capacity(snapshots.len());
    let mut mutations = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let (key, expected, replacement) = EnvEdit::Stage.operands(
            snapshot.key.clone(),
            snapshot.previous.clone(),
            snapshot.staged.clone(),
        );
        conditions.push(KvBatchCondition::ValueEquals {
            key: key.clone(),
            expected,
        });
        mutations.push(match replacement {
            Some(value) => KvBatchMutation::Set { key, value },
            None => KvBatchMutation::Delete { key },
        });
    }
    journal
        .record_scope(scope, snapshots, &mut conditions, &mut mutations)
        .map_err(|error| format!("record install environment undo: {error}"))?;
    let batch = KvMutationBatch::new(conditions, mutations)
        .map_err(|error| format!("construct environment mutation batch: {error}"))?;
    let outcome = match admission {
        Some(admit) => kernel.kv.apply_batch_with_admission(&batch, admit).await,
        None => kernel.kv.apply_batch(&batch).await.map(Some),
    }
    .map_err(|error| format!("stage install environment values atomically: {error}"))?
    .ok_or_else(|| "hosted install environment write was not admitted".to_owned())?;
    Ok(outcome.applied)
}

async fn activate_installed_capsule(
    kernel: &Arc<crate::Kernel>,
    target: &astrid_core::principal::PrincipalId,
    admitted_uid: astrid_core::PrincipalUid,
    output: &InstallOutput,
    admission: Option<&astrid_capsule_install::InstallAdmission>,
    env: Option<&tokio::sync::Mutex<env_journal::Journal>>,
) -> Result<(), String> {
    let activate = async {
        let publication = output.publication.ok_or_else(|| {
            anyhow::anyhow!("hosted install completed without a durable publication receipt")
        })?;
        let route = crate::capsule_restart::InstallRoute::new(
            kernel,
            target,
            admitted_uid,
            &output.capsule_id,
            publication,
            admission,
        )?
        .with_environment(env);
        // Keep the management dispatch future small while Wasmtime prepares
        // and publishes this install's candidate.
        Box::pin(kernel.activate_install_route(route)).await
    };
    activate
        .await
        .map_err(|error| format!("capsule installed on disk but live activation failed: {error:#}"))
}

fn install_output_json(o: &InstallOutput) -> serde_json::Value {
    serde_json::json!({
        "target_dir": o.target_dir.display().to_string(),
        "phase": match o.phase {
            InstallPhase::Install => "install",
            InstallPhase::Upgrade => "upgrade",
        },
        "installed_version": o.installed_version,
        "previous_version": o.previous_version,
        "wasm_hash": o.wasm_hash,
        "env_path": o.env_path.display().to_string(),
        "env_needs_prompt": o.env_needs_prompt,
        "missing_imports": o.missing_imports.iter().map(|m| serde_json::json!({
            "namespace": m.namespace,
            "interface": m.interface,
            "requirement": m.requirement,
        })).collect::<Vec<_>>(),
        "export_conflicts": o.export_conflicts.iter().map(|c| serde_json::json!({
            "interface": c.interface,
            "existing_capsule": c.existing_capsule,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
#[path = "install_internal_tests.rs"]
mod tests;
