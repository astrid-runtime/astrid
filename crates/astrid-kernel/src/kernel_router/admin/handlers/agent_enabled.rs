//! Enable and disable a principal without disabling a rebound alias.
use std::sync::Arc;

use astrid_core::principal::PrincipalId;
use astrid_core::profile::{DeviceKeyId, PrincipalProfile};
use astrid_events::kernel_api::AdminResponseBody;

use super::super::profile_state::ProfileCommit;
#[cfg(test)]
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

    #[cfg(test)]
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
        #[cfg(not(test))]
        return err_unauthorized("profile mutation has no admission".to_owned());
        #[cfg(test)]
        {
            fallback =
                ProfileStateTarget::capture(&kernel.principal_directory, &principal, enabled);
            &fallback
        }
    };
    #[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
    if !enabled {
        kernel.pending_mount_issues.wait_for_disable_lookup().await;
    }

    let _guard = kernel.admin_write_lock.lock().await;
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let captured_requester = if enabled { None } else { target.uid() };
    if let Some(admitted) = authorization
        && kernel
            .capabilities
            .is_principal_retiring(&admitted.principal)
            .await
    {
        return err_unauthorized("profile mutation caller is retiring".to_owned());
    }
    let changed = match target.commit(
        &kernel.principal_directory,
        || {
            if let Some(admitted) = authorization {
                require_current_authority(kernel, admitted, enabled)?;
            }
            Ok(())
        },
        |owner, enabled| {
            let path = principal_profile_path(kernel, owner);
            require_principal_exists(owner, &path).map_err(err_bad_input)?;
            let mut profile = PrincipalProfile::load_required(&kernel.astrid_home, owner)
                .map_err(|error| err_profile(owner, &error))?;
            let changed = profile.enabled != enabled;
            if changed {
                profile.enabled = enabled;
                profile
                    .save_to_path(&path)
                    .map_err(|error| err_profile(owner, &error))?;
            }
            Ok(changed)
        },
    ) {
        Ok(ProfileCommit::Applied(changed)) => changed,
        Err(error) => return error,
        Ok(ProfileCommit::CallerChanged) => {
            return err_unauthorized("profile mutation caller binding changed".to_owned());
        },
        Ok(ProfileCommit::TargetChanged) => {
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

/// Recheck the admitted capability and the current profile and device
/// registration while the caller still holds its bound alias.
fn require_current_authority(
    kernel: &crate::Kernel,
    admitted: &AuthorizedRequest,
    enabled: bool,
) -> Result<(), AdminResponseBody> {
    let required = if enabled {
        "agent:enable"
    } else {
        "agent:disable"
    };
    let caller = &admitted.principal;
    admitted
        .capability_check()
        .require(required)
        .map_err(|error| err_unauthorized(error.to_string()))?;
    let profile = PrincipalProfile::load_required(&kernel.astrid_home, caller)
        .map_err(|error| err_unauthorized(format!("profile mutation caller profile: {error}")))?;
    if !profile.enabled {
        return Err(err_unauthorized(
            "profile mutation caller is disabled".to_owned(),
        ));
    }
    let device = astrid_events::ipc::DeviceStamp {
        fingerprint: admitted.device_key_id.as_ref().map(DeviceKeyId::as_str),
        registration: admitted.device_registration.map(Into::into),
    };
    let record =
        crate::kernel_router::device_scope::resolve_stamp(&profile, caller, device, required)
            .map_err(|error| err_unauthorized(error.to_string()))?;
    let groups = kernel.groups.load();
    let check = astrid_capabilities::CapabilityCheck::new(&profile, &groups, caller.clone());
    let check = match record {
        Some(device) => check.with_device_scope(&device.scope),
        None => check,
    };
    check
        .require(required)
        .map_err(|error| err_unauthorized(error.to_string()))
}

fn err_unauthorized(message: String) -> AdminResponseBody {
    tracing::warn!(security_event = true, error = %message, "profile mutation denied");
    AdminResponseBody::Error(message)
}
