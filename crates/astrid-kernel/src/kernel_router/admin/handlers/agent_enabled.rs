//! Enable and disable a principal without disabling a rebound alias.
use std::sync::Arc;

use astrid_core::principal::PrincipalId;
use astrid_core::profile::PrincipalProfile;
use astrid_events::kernel_api::AdminResponseBody;

use super::{
    err_bad_input, err_internal, err_profile, principal_profile_path, require_principal_exists,
    success_json,
};

pub(super) async fn agent_set_enabled(
    kernel: &Arc<crate::Kernel>,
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

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let captured_requester = if enabled {
        None
    } else {
        let uid = kernel.principal_directory.uid_for(&principal).ok();
        #[cfg(test)]
        kernel.pending_mount_issues.wait_for_disable_lookup().await;
        uid
    };

    let _guard = kernel.admin_write_lock.lock().await;
    let path = principal_profile_path(kernel, &principal);
    if let Err(msg) = require_principal_exists(&principal, &path) {
        return err_bad_input(msg);
    }
    let mut profile = match PrincipalProfile::load_from_path(&path) {
        Ok(p) => p,
        Err(e) => return err_profile(&principal, &e),
    };
    let save_enabled = |profile: &mut PrincipalProfile| {
        let changed = profile.enabled != enabled;
        if changed {
            profile.enabled = enabled;
            profile.save_to_path(&path)?;
        }
        Ok(changed)
    };
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let changed = if enabled {
        match save_enabled(&mut profile) {
            Ok(changed) => changed,
            Err(error) => return err_profile(&principal, &error),
        }
    } else {
        match crate::storage_mount::commit_disabled_profile(
            &kernel.principal_directory,
            &principal,
            captured_requester,
            || save_enabled(&mut profile),
        ) {
            Err(error) => return err_profile(&principal, &error),
            Ok(crate::storage_mount::DisableProfileCommit::Rebound) => {
                if let Err(message) = crate::storage_mount::retire_disabled_alias(
                    kernel,
                    &principal,
                    captured_requester,
                )
                .await
                {
                    return err_internal(message);
                }
                return err_internal("storage mount requester changed while disabling".to_owned());
            },
            Ok(crate::storage_mount::DisableProfileCommit::Written { changed }) => changed,
        }
    };
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    let changed = match save_enabled(&mut profile) {
        Ok(changed) => changed,
        Err(error) => return err_profile(&principal, &error),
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
