use std::path::Path;
use std::sync::Arc;

use astrid_core::principal::PrincipalId;
use astrid_events::kernel_api::AdminResponseBody;

use crate::principal_install_gate::PrincipalInstallGuard;

use super::super::handlers::{AGENT_IDENTITY_PLATFORM, err_internal, principal_profile_path};

pub(super) async fn rollback_after_failure(
    kernel: &Arc<crate::Kernel>,
    install_guard: &Arc<PrincipalInstallGuard>,
    original: AdminResponseBody,
) -> AdminResponseBody {
    rollback_with_initialization(kernel, install_guard, None, Vec::new(), original).await
}

pub(super) async fn rollback_failed_initialization(
    kernel: &Arc<crate::Kernel>,
    install_guard: &Arc<PrincipalInstallGuard>,
    initialization: &astrid_storage::ownership::PrincipalInitialization,
    original: AdminResponseBody,
) -> AdminResponseBody {
    rollback_failed_initialization_with_views(
        kernel,
        install_guard,
        initialization,
        Vec::new(),
        original,
    )
    .await
}

/// Keep queued capsule loaders outside a failed initialization until its exact
/// assignment is reserved and both retirement fences have closed admission.
pub(super) async fn rollback_failed_initialization_with_views(
    kernel: &Arc<crate::Kernel>,
    install_guard: &Arc<PrincipalInstallGuard>,
    initialization: &astrid_storage::ownership::PrincipalInitialization,
    views: Vec<crate::CapsuleViewGuard>,
    original: AdminResponseBody,
) -> AdminResponseBody {
    rollback_with_initialization(kernel, install_guard, Some(initialization), views, original).await
}

async fn rollback_with_initialization(
    kernel: &Arc<crate::Kernel>,
    install_guard: &Arc<PrincipalInstallGuard>,
    initialization: Option<&astrid_storage::ownership::PrincipalInitialization>,
    views: Vec<crate::CapsuleViewGuard>,
    original: AdminResponseBody,
) -> AdminResponseBody {
    match rollback_derived_principal(kernel, install_guard, initialization, views).await {
        Ok(()) => original,
        Err(error) => err_internal(format!(
            "derived principal provisioning failed ({original:?}) and rollback could not complete: {error}"
        )),
    }
}

async fn rollback_derived_principal(
    kernel: &Arc<crate::Kernel>,
    install_guard: &Arc<PrincipalInstallGuard>,
    initialization: Option<&astrid_storage::ownership::PrincipalInitialization>,
    views: Vec<crate::CapsuleViewGuard>,
) -> Result<(), String> {
    let pending = prepare_rollback(kernel, install_guard, initialization).await?;
    reclaim_derived_principal(
        kernel,
        install_guard.principal(),
        pending,
        views,
        initialization,
    )
    .await
}

async fn prepare_rollback(
    kernel: &Arc<crate::Kernel>,
    install_guard: &Arc<PrincipalInstallGuard>,
    initialization: Option<&astrid_storage::ownership::PrincipalInitialization>,
) -> Result<super::super::agent_delete::PendingIdentityRemoval, String> {
    let principal = install_guard.principal();
    crate::legacy_migration_barrier::ensure_principal_delete_allowed(
        &kernel.astrid_home,
        principal,
    )
    .map_err(|error| format!("legacy migration barrier blocked rollback: {error}"))?;
    ensure_legacy_secret_rollback_allowed(kernel, principal)?;
    match initialization {
        Some(initialization) => {
            super::super::agent_delete::prepare_initialization_rollback(
                kernel,
                install_guard,
                initialization,
            )
            .await
        },
        None => super::super::agent_delete::prepare_identity_removal(kernel, install_guard).await,
    }
    .map_err(|response| format!("identity removal preparation returned {response:?}"))
}

async fn reclaim_derived_principal(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    pending: super::super::agent_delete::PendingIdentityRemoval,
    views: Vec<crate::CapsuleViewGuard>,
    initialization: Option<&astrid_storage::ownership::PrincipalInitialization>,
) -> Result<(), String> {
    fence_failed_initialization(kernel, principal, pending.principal_uid(), views).await?;
    kernel
        .identity_store
        .unlink(AGENT_IDENTITY_PLATFORM, principal.as_str())
        .await
        .map_err(|error| format!("identity unlink failed: {error}"))?;
    let mut cleanup_errors = Vec::new();
    if let Err(error) = kernel.unload_principal_capsules(principal).await {
        cleanup_errors.push(format!("capsule retirement failed: {error}"));
    }
    let capsule_ids = pending
        .principal_uid()
        .and_then(|uid| kernel.principal_store.as_ref().map(|store| (store, uid)))
        .map(|(store, uid)| {
            store
                .capsules()
                .list(&astrid_storage::StateOwner::Principal(uid))
                .map(|summaries| {
                    summaries
                        .into_iter()
                        .map(|summary| summary.id().to_owned())
                        .collect::<Vec<String>>()
                })
        })
        .transpose()
        .map_err(|error| {
            cleanup_errors.push(format!("list durable capsule packages: {error}"));
            cleanup_errors.join("; ")
        })?
        .unwrap_or_default();
    if initialization.is_some()
        && let Some(uid) = pending.principal_uid()
    {
        reclaim_initializing_installs(kernel, uid, &capsule_ids, &mut cleanup_errors);
    }
    for capsule in capsule_ids {
        if let Err(error) = kernel
            .kv
            .clear_namespace(&format!("{principal}:capsule:{capsule}"))
            .await
        {
            cleanup_errors.push(format!("KV namespace for capsule '{capsule}': {error}"));
        }
    }
    collect_remove_dir(
        kernel.astrid_home.principal_home(principal).root(),
        "principal home",
        &mut cleanup_errors,
    );
    collect_remove_file(
        &kernel
            .astrid_home
            .keys_dir()
            .join(format!("{principal}.key")),
        "principal key",
        &mut cleanup_errors,
    );
    let legacy_secrets = kernel.astrid_home.secrets_dir().join(principal.as_str());
    let secret_source_must_be_absent = match pending.principal_uid() {
        Some(uid) => crate::legacy_migration_barrier::legacy_secret_source_must_be_absent(
            &kernel.astrid_home,
            uid,
        )
        .map_err(|error| {
            cleanup_errors.push(format!("legacy secret migration provenance: {error}"));
            cleanup_errors.join("; ")
        })?,
        None => false,
    };
    if let Err(error) = super::super::agent_delete::reclaim_legacy_secret_root(
        &legacy_secrets,
        secret_source_must_be_absent,
    ) {
        cleanup_errors.push(format!(
            "principal secrets {}: {error}",
            legacy_secrets.display()
        ));
    }
    kernel.profile_cache.invalidate(principal);
    if !cleanup_errors.is_empty() {
        // Dropping `pending` intentionally retains its durable ownership
        // reservation. The capability and allowance retirement fences also
        // remain closed. A retry must finish reclamation before this alias can
        // acquire fresh authority.
        return Err(cleanup_errors.join("; "));
    }
    pending.retire_workspaces(kernel).await?;
    // Reclamation resolves quota through this profile. Keep it available for
    // retry if any package, KV or native cleanup above failed.
    collect_remove_file(
        &principal_profile_path(kernel, principal),
        "profile",
        &mut cleanup_errors,
    );
    if !cleanup_errors.is_empty() {
        return Err(cleanup_errors.join("; "));
    }
    super::super::agent_delete::finish_identity_removal(kernel, pending)
        .await
        .map_err(|response| format!("identity removal completion returned {response:?}"))
}

/// Reclaim only packages from a failed fresh initialization. The caller has
/// reserved that exact assignment and closed runtime admission; ordinary
/// principal deletion deliberately retains its historical content catalog.
fn reclaim_initializing_installs(
    kernel: &crate::Kernel,
    uid: astrid_core::PrincipalUid,
    capsules: &[String],
    errors: &mut Vec<String>,
) {
    let Some(store) = kernel.principal_store.as_ref() else {
        return;
    };
    let registry = store.capsules();
    let owner = astrid_storage::StateOwner::Principal(uid);
    for capsule in capsules {
        let result = registry.get_snapshot(&owner, capsule).and_then(|snapshot| {
            snapshot.map_or(Ok(false), |snapshot| {
                registry.remove_checked(&owner, capsule, snapshot.publication_expectation())
            })
        });
        if let Err(error) = result {
            errors.push(format!("durable capsule '{capsule}' reclamation: {error}"));
        }
    }
}

pub(super) async fn fence_failed_initialization(
    kernel: &crate::Kernel,
    principal: &PrincipalId,
    #[cfg_attr(
        all(target_arch = "wasm32", target_os = "unknown"),
        expect(unused_variables, reason = "native storage leases are host-only")
    )]
    principal_uid: Option<astrid_core::PrincipalUid>,
    views: Vec<crate::CapsuleViewGuard>,
) -> Result<(), String> {
    {
        // Match ordinary deletion: a constructor already past the retiring
        // check must finish before the retirement/unload snapshot can begin.
        let _load_guard = kernel.capsule_load_lock.lock().await;
        kernel
            .capabilities
            .begin_principal_retirement(principal.clone())
            .await;
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        crate::storage_mount::retire_requester(kernel, principal, principal_uid).await;
        kernel
            .allowance_store
            .begin_principal_retirement(principal)
            .map_err(|error| format!("allowance retirement fence failed: {error}"))?;
    }
    // Unload takes these same view locks. A parked loader can now proceed only
    // to the retirement check, never to a partially initialized runtime.
    // Exact-assignment reservation must succeed before this function is called.
    drop(views);
    kernel
        .device_sessions
        .retire_principal(principal)
        .await
        .map_err(|error| format!("principal session retirement failed: {error}"))
}

fn ensure_legacy_secret_rollback_allowed(
    kernel: &crate::Kernel,
    principal: &PrincipalId,
) -> Result<(), String> {
    if let Ok(uid) = kernel.principal_directory().uid_for(principal)
        && let Err(error) = crate::legacy_migration_barrier::ensure_legacy_secret_deletion_allowed(
            &kernel.astrid_home,
            principal,
            uid,
        )
    {
        return Err(format!(
            "legacy secret provenance blocked rollback: {error}"
        ));
    }
    Ok(())
}

pub(super) fn collect_remove_file(path: &Path, label: &str, errors: &mut Vec<String>) {
    if let Err(error) = std::fs::remove_file(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        errors.push(format!("{label} {}: {error}", path.display()));
    }
}

pub(super) fn collect_remove_dir(path: &Path, label: &str, errors: &mut Vec<String>) {
    if let Err(error) = super::super::agent_delete::reclaim_empty_dir(path) {
        errors.push(format!("{label} {}: {error}", path.display()));
    }
}

/// Roll back a freshly provisioned identity only when ownership assignment
/// is confirmed absent. An unreadable graph or an existing assignment is
/// treated as unconfirmed/committed: deleting identity would orphan a UID
/// the graph already owns.
pub(super) async fn rollback_created_identity_unless_assigned(
    kernel: &crate::Kernel,
    principal: &PrincipalId,
    user_id: uuid::Uuid,
    profile_path: &Path,
) {
    let assigned = match kernel.principal_directory.uid_for(principal) {
        Ok(uid) => match kernel.ownership_store.load().await {
            Ok(graph) => graph.principal_owner(uid).is_some(),
            Err(_) => true,
        },
        Err(_) => false,
    };
    if assigned {
        tracing::warn!(
            %principal,
            "preserving provisioned identity after ownership assignment error because assignment is present or unconfirmed"
        );
        return;
    }
    rollback_created_identity(kernel, principal, user_id, profile_path, true).await;
}

pub(super) async fn rollback_created_identity(
    kernel: &crate::Kernel,
    principal: &PrincipalId,
    user_id: uuid::Uuid,
    profile_path: &Path,
    remove_home: bool,
) {
    let _ = kernel
        .identity_store
        .unlink(AGENT_IDENTITY_PLATFORM, principal.as_str())
        .await;
    let _ = kernel.identity_store.delete_user(user_id).await;
    let _ = std::fs::remove_file(profile_path);
    if remove_home {
        if crate::legacy_migration_barrier::ensure_principal_delete_allowed(
            &kernel.astrid_home,
            principal,
        )
        .is_ok()
        {
            let _ = std::fs::remove_dir(kernel.astrid_home.principal_home(principal).root());
        } else {
            tracing::warn!(%principal, "preserving principal home during rollback because legacy migration is incomplete");
        }
    }
    remove_principal_key(kernel, principal);
}

pub(super) fn remove_principal_key(kernel: &crate::Kernel, principal: &PrincipalId) {
    let _ = std::fs::remove_file(
        kernel
            .astrid_home
            .keys_dir()
            .join(format!("{principal}.key")),
    );
}
