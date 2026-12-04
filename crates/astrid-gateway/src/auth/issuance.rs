//! Issue a new device bearer only after its revocation epoch has passed.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use astrid_core::PrincipalId;
use astrid_core::identity::PrincipalUid;
use astrid_core::profile::DeviceRegistrationId;
use astrid_storage::gateway_fences::device_address;

use super::{mint_bound_device_bearer, verify_bearer};
use crate::error::GatewayError;
use crate::state::GatewayState;

/// Whole-second fences must precede the new bearer's `iat`. The bounded wait
/// applies only after the kernel has committed the new registration; locks are
/// released before suspension. A tombstone, deleted principal, or clock skew
/// fails closed instead of returning an unusable bearer.
pub(crate) async fn mint_live_bound_device_bearer(
    state: &GatewayState,
    principal: &PrincipalId,
    key_id: &str,
    registration: Option<DeviceRegistrationId>,
    uid: Option<PrincipalUid>,
) -> Result<String, GatewayError> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(2))
        .ok_or(GatewayError::Unauthorized)?;
    let scoped = device_address(principal.as_str(), key_id);
    loop {
        let principal_fence = state
            .revoked_at
            .read()
            .map_err(|_| GatewayError::Unauthorized)?
            .get(principal)
            .copied()
            .unwrap_or(0);
        let fence = {
            let device_fence = state
                .revoked_key_ids
                .read()
                .map_err(|_| GatewayError::Unauthorized)?;
            device_fence
                .get(key_id)
                .copied()
                .unwrap_or(0)
                .max(device_fence.get(&scoped).copied().unwrap_or(0))
        };
        if fence == u64::MAX {
            return Err(GatewayError::Unauthorized);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| GatewayError::Unauthorized)?;
        // Pair-device redeem never creates a principal. A deletion fence
        // cannot be waited out on behalf of the old principal identity.
        if principal_fence >= now.as_secs() {
            return Err(GatewayError::Unauthorized);
        }
        if Instant::now() >= deadline {
            return Err(GatewayError::Unauthorized);
        }
        if now.as_secs() > fence {
            let bearer = mint_bound_device_bearer(
                &state.signing.signer,
                principal,
                key_id,
                registration,
                uid,
                state.config.session_lifetime_secs,
            );
            verify_bearer(state, &bearer)?;
            return Ok(bearer);
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(GatewayError::Unauthorized)?;
        let until_next_epoch = Duration::from_secs(fence.saturating_add(1)).saturating_sub(now);
        tokio::time::sleep(
            until_next_epoch
                .max(Duration::from_millis(1))
                .min(remaining),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn same_second_repair_keeps_old_bearer_dead_and_issues_live_one() {
        let state = super::super::tests::test_state();
        let principal = PrincipalId::new("repaired").unwrap();
        let key_id = "repaired-key";
        let old =
            mint_bound_device_bearer(&state.signing.signer, &principal, key_id, None, None, 3600);
        let revoked_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs();
        state
            .revoked_key_ids
            .write()
            .unwrap()
            .insert(device_address(principal.as_str(), key_id), revoked_at);
        assert!(verify_bearer(&state, &old).is_err());

        let new = mint_live_bound_device_bearer(&state, &principal, key_id, None, None)
            .await
            .expect("re-pair must issue after the fence");
        let caller = verify_bearer(&state, &new).expect("new bearer is immediately usable");
        assert!(caller.issued_at_epoch > revoked_at);
    }
}
