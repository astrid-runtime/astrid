//! Enable and disable a principal without disabling a rebound alias.
use std::sync::Arc;

use astrid_core::principal::PrincipalId;
use astrid_core::profile::PrincipalProfile;
use astrid_events::kernel_api::AdminResponseBody;

use super::super::profile_state::ProfileStateTarget;
use crate::kernel_router::AuthorizedRequest;

use super::{
    err_bad_input, err_internal, err_profile, principal_profile_path, require_principal_exists,
    success_json,
};

pub(super) async fn agent_set_enabled(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    principal: PrincipalId,
    enabled: bool,
) -> AdminResponseBody {
    // Refuse to disable `default` — it is the bootstrap admin anchor and
    // disabling it would lock the operator out of the management API
    // (the Layer 5 preamble denies every request from a disabled
    // principal). Re-enabling `default` is fine and idempotent.
    if !enabled && principal == PrincipalId::default() {
        return err_bad_input(
            "cannot disable the `default` principal — it is the single-tenant bootstrap anchor"
                .to_string(),
        );
    }

    let fallback;
    let target = if let Some(authorization) = authorization {
        let Some(target) = authorization.profile_state_target.as_ref() else {
            return err_internal("profile state target was not captured".to_owned());
        };
        if !target.matches(&principal, enabled) {
            return err_internal("profile state target differs from authorization".to_owned());
        }
        target
    } else {
        fallback = ProfileStateTarget::capture(&kernel.principal_directory, &principal, enabled);
        &fallback
    };
    #[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
    if !enabled {
        kernel.pending_mount_issues.wait_for_disable_lookup().await;
    }

    let _guard = kernel.admin_write_lock.lock().await;
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let captured_requester = if enabled { None } else { target.uid() };
    let changed = match target.commit(&kernel.principal_directory, |owner, enabled| {
        let path = principal_profile_path(kernel, owner);
        require_principal_exists(owner, &path).map_err(err_bad_input)?;
        let mut profile =
            PrincipalProfile::load_from_path(&path).map_err(|error| err_profile(owner, &error))?;
        let changed = profile.enabled != enabled;
        if changed {
            profile.enabled = enabled;
            profile
                .save_to_path(&path)
                .map_err(|error| err_profile(owner, &error))?;
        }
        Ok(changed)
    }) {
        Some(Ok(changed)) => changed,
        Some(Err(error)) => return error,
        None => {
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
            if !enabled
                && let Err(message) = crate::storage_mount::retire_disabled_alias(
                    kernel,
                    &principal,
                    captured_requester,
                )
                .await
            {
                return err_internal(message);
            }
            return err_internal("principal binding changed before profile update".to_owned());
        },
    };
    kernel.profile_cache.invalidate(&principal);
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    if !enabled
        && let Err(message) =
            crate::storage_mount::retire_disabled_alias(kernel, &principal, captured_requester)
                .await
    {
        // The profile commit already happened under the captured binding.
        // Do not write the previous enabled bit onto a later replacement.
        return err_internal(message);
    }
    success_json(serde_json::json!({
        "principal": principal.as_str(),
        "enabled": enabled,
        "changed": changed,
    }))
}
