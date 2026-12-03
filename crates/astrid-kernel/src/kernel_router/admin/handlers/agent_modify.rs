//! Apply an admitted profile delta without selecting the owner again.
use std::sync::Arc;

use astrid_core::PrincipalId;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use astrid_core::PrincipalUid;
use astrid_core::profile::{CapsuleGrant, GroupName, PrincipalProfile, ProfileReplacement};
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};

use super::super::profile_state::{ProfileChanges, ProfileCommit, ProfileStateTarget};
use super::agent_enabled::{err_unauthorized, require_current_authority};
use super::capsule_assignment::materialize_added_capsule_installs;
use super::inheritance_journal::InheritanceJournal;
use super::{
    apply_set_delta, err_bad_input, err_internal, err_profile, require_principal_exists,
    success_json,
};
use crate::kernel_router::AuthorizedRequest;

const REQUIRED: &str = "agent:modify";

pub(super) async fn dispatch(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    request: AdminRequestKind,
) -> AdminResponseBody {
    let AdminRequestKind::AgentModify {
        principal,
        add_groups,
        remove_groups,
        add_capsules,
        remove_capsules,
    } = request
    else {
        return err_internal("agent.modify received the wrong operation".to_owned());
    };
    let changes = ProfileChanges {
        add_groups,
        remove_groups,
        add_capsules,
        remove_capsules,
    };
    let Some(admitted) = authorization else {
        return err_unauthorized("profile modification has no admission".to_owned());
    };
    let Some(target) = admitted.profile_modify_target.as_ref() else {
        return err_unauthorized("profile modification has no admitted target".to_owned());
    };
    if !target.matches(&principal, &changes) {
        return err_unauthorized("profile modification differs from admission".to_owned());
    }
    execute(kernel, admitted, &principal, target)
        .await
        .unwrap_or_else(|error| error)
}

async fn execute(
    kernel: &Arc<crate::Kernel>,
    admitted: &AuthorizedRequest,
    principal: &PrincipalId,
    target: &ProfileStateTarget<ProfileChanges>,
) -> Result<AdminResponseBody, AdminResponseBody> {
    let _guard = kernel.admin_write_lock.lock().await;
    if kernel
        .capabilities
        .is_principal_retiring(&admitted.principal)
        .await
        || kernel.capabilities.is_principal_retiring(principal).await
    {
        return Err(err_unauthorized(
            "profile mutation caller or target is retiring".to_owned(),
        ));
    }
    let authorize = || require_current_authority(kernel, admitted, REQUIRED);
    let prepared = applied(target.commit(
        &kernel.principal_directory,
        authorize,
        |owner, changes| prepare_update(kernel, owner, changes),
    ))?;
    if prepared.before == prepared.after {
        return Ok(modify_response(principal, &prepared.after, false));
    }

    let mut install_fence = None;
    let journal = if prepared.capsules_changed && !prepared.added_capsules.is_empty() {
        // Never wait for an installer that can itself be waiting on admin_write_lock.
        install_fence = Some(
            Arc::clone(&kernel.env_install_fence)
                .try_write_owned()
                .map_err(|_| {
                    err_internal("capsule install in progress; retry the grant".to_owned())
                })?,
        );
        Some(stage_inheritance(kernel, principal, target, &prepared).await?)
    } else {
        None
    };

    let mut write_attempted = false;
    let outcome = applied(
        target.commit(&kernel.principal_directory, authorize, |owner, _| {
            prepared.persist(kernel, owner, journal.is_some(), &mut write_attempted)
        }),
    );
    if let Some(journal) = journal
        && (outcome.is_ok() || !write_attempted)
    {
        finish_inheritance(kernel, journal)
            .await
            .map_err(err_internal)?;
    }
    outcome?;
    drop(install_fence);
    audit_changes(kernel, principal, &prepared).await;

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    if prepared.capsules_changed
        && let Some(uid) = target.uid()
    {
        let kernel = Arc::clone(kernel);
        let principal = principal.clone();
        astrid_runtime::spawn(async move {
            let Some(_work) = kernel.runtime_work.admit() else {
                return;
            };
            if kernel
                .principal_directory
                .bound_uid(&principal, Some(uid))
                .is_err()
            {
                return;
            }
            kernel
                .ensure_principal_loaded_for_owner(&principal, Some(uid))
                .await;
            kernel
                .publish_capsules_loaded_for_owner(&principal, Some(uid))
                .await;
        });
    }
    Ok(modify_response(principal, &prepared.after, true))
}

struct PreparedUpdate {
    before: PrincipalProfile,
    after: PrincipalProfile,
    added_capsules: Vec<String>,
    capsules_changed: bool,
}

impl PreparedUpdate {
    fn persist(
        &self,
        kernel: &crate::Kernel,
        owner: &PrincipalId,
        durable: bool,
        write_attempted: &mut bool,
    ) -> Result<(), AdminResponseBody> {
        if durable {
            let destination =
                ProfileReplacement::open(PrincipalProfile::path_for(&kernel.astrid_home, owner))
                    .map_err(|error| err_profile(owner, &error))?;
            if destination
                .load()
                .map_err(|error| err_profile(owner, &error))?
                != self.before
            {
                return Err(err_internal(
                    "profile changed before modification commit".to_owned(),
                ));
            }
            *write_attempted = true;
            destination
                .save(&self.after)
                .map_err(|error| err_profile(owner, &error))?;
            kernel.profile_cache.invalidate(owner);
            destination
                .confirm()
                .map_err(|error| err_internal(format!("confirm inherited profile: {error}")))?;
        } else {
            let current = PrincipalProfile::load_required(&kernel.astrid_home, owner)
                .map_err(|error| err_profile(owner, &error))?;
            if current != self.before {
                return Err(err_internal(
                    "profile changed before modification commit".to_owned(),
                ));
            }
            *write_attempted = true;
            self.after
                .save(&kernel.astrid_home, owner)
                .map_err(|error| err_profile(owner, &error))?;
            kernel.profile_cache.invalidate(owner);
        }
        Ok(())
    }
}

async fn stage_inheritance(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    target: &ProfileStateTarget<ProfileChanges>,
    prepared: &PreparedUpdate,
) -> Result<InheritanceJournal, AdminResponseBody> {
    let uid = target
        .uid()
        .ok_or_else(|| err_internal("capsule grant has no durable owner".to_owned()))?;
    if kernel.principal_store.is_none() {
        return Err(err_internal(
            "authoritative principal store is unavailable".to_owned(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let capsules = prepared
        .added_capsules
        .iter()
        .filter(|id| seen.insert(*id))
        .cloned()
        .collect();
    let journal = InheritanceJournal::begin(
        kernel.kv.as_ref(),
        uid,
        capsules,
        prepared.before.clone(),
        prepared.after.clone(),
    )
    .await
    .map_err(|error| err_internal(error.to_string()))?;
    let result = async {
        materialize_added_capsule_installs(kernel, principal, &journal, &prepared.added_capsules)
            .await?;
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        project_publications(kernel, principal, uid, &prepared.added_capsules).await?;
        Ok::<(), String>(())
    }
    .await;
    if let Err(error) = result {
        let result = finish_inheritance(kernel, journal).await;
        return Err(err_internal(match result {
            Ok(()) => error,
            Err(recovery) => format!("{error}. Inheritance recovery is pending: {recovery}"),
        }));
    }
    Ok(journal)
}

async fn finish_inheritance(
    kernel: &crate::Kernel,
    journal: InheritanceJournal,
) -> Result<(), String> {
    let store = kernel
        .principal_store
        .as_ref()
        .ok_or_else(|| "authoritative principal store is unavailable".to_owned())?;
    journal
        .finish(
            kernel.kv.as_ref(),
            store,
            &kernel.principal_directory,
            &kernel.astrid_home,
        )
        .await
        .map_err(|error| error.to_string())
}

fn prepare_update(
    kernel: &crate::Kernel,
    principal: &PrincipalId,
    changes: &ProfileChanges,
) -> Result<PreparedUpdate, AdminResponseBody> {
    require_principal_exists(
        principal,
        &PrincipalProfile::path_for(&kernel.astrid_home, principal),
    )
    .map_err(err_bad_input)?;
    let before = PrincipalProfile::load_required(&kernel.astrid_home, principal)
        .map_err(|error| err_profile(principal, &error))?;
    let mut after = before.clone();
    apply_set_delta::<GroupName>(
        &mut after.groups,
        &changes.add_groups,
        &changes.remove_groups,
    )
    .map_err(|error| err_bad_input(format!("group delta rejected: {error}")))?;
    if let Some(rejection) = reject_default_admin_group_removal(principal, &after) {
        return Err(rejection);
    }
    let capsules_changed = apply_set_delta::<CapsuleGrant>(
        &mut after.capsules,
        &changes.add_capsules,
        &changes.remove_capsules,
    )
    .map_err(|error| err_bad_input(format!("capsule delta rejected: {error}")))?;
    after
        .validate()
        .map_err(|error| err_bad_input(format!("profile rejected: {error}")))?;
    if before == after {
        kernel.profile_cache.invalidate(principal);
    }
    Ok(PreparedUpdate {
        before,
        after,
        added_capsules: changes.add_capsules.clone(),
        capsules_changed,
    })
}

fn applied<T>(
    outcome: Result<ProfileCommit<T>, AdminResponseBody>,
) -> Result<T, AdminResponseBody> {
    match outcome? {
        ProfileCommit::Applied(value) => Ok(value),
        ProfileCommit::CallerChanged => Err(err_unauthorized(
            "profile mutation caller binding changed".to_owned(),
        )),
        ProfileCommit::TargetChanged => Err(err_unauthorized(
            "profile mutation target binding changed".to_owned(),
        )),
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
async fn project_publications(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    uid: PrincipalUid,
    capsules: &[String],
) -> Result<(), String> {
    let kernel = Arc::clone(kernel);
    let principal = principal.clone();
    let capsules = capsules.to_vec();
    tokio::task::spawn_blocking(move || {
        kernel.project_added_capsule_publications(&principal, uid, &capsules)
    })
    .await
    .map_err(|error| format!("project added capsules: {error}"))?
}

async fn audit_changes(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    prepared: &PreparedUpdate,
) {
    for (kind, before, after) in [
        ("group", &prepared.before.groups, &prepared.after.groups),
        (
            "capsule",
            &prepared.before.capsules,
            &prepared.after.capsules,
        ),
    ] {
        let change = crate::grant_audit::set_diff(before, after);
        crate::grant_audit::record_grant_change(
            kernel,
            principal,
            kind,
            change,
            "admin.agent.modify",
            crate::grant_audit::ADMIN_REQUEST_REASON,
        )
        .await;
    }
}

fn reject_default_admin_group_removal(
    principal: &PrincipalId,
    profile: &PrincipalProfile,
) -> Option<AdminResponseBody> {
    if principal == &PrincipalId::default()
        && !profile
            .groups
            .iter()
            .any(|group| group == astrid_core::groups::BUILTIN_ADMIN)
    {
        return Some(err_bad_input(
            "cannot remove the built-in `admin` group from the `default` principal — it is the \
             single-tenant bootstrap anchor"
                .to_string(),
        ));
    }
    None
}

/// Build the `agent.modify` success body reporting the principal's
/// resulting groups + capsule grants and whether the call changed state.
fn modify_response(
    principal: &PrincipalId,
    profile: &PrincipalProfile,
    changed: bool,
) -> AdminResponseBody {
    success_json(serde_json::json!({
        "principal": principal.as_str(),
        "groups": profile.groups,
        "capsules": profile.capsules,
        "changed": changed,
    }))
}
