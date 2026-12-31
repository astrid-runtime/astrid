//! Issue a new device bearer only after its revocation epoch has passed.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use astrid_core::PrincipalId;
use astrid_core::identity::PrincipalUid;
use astrid_core::profile::DeviceRegistrationId;
use astrid_storage::gateway_fences::device_address;

use super::{mint_bound_device_bearer, verify_bearer};
use crate::error::GatewayError;
use crate::state::GatewayState;

pub(crate) struct IssuedDeviceBearer {
    pub(crate) token: String,
    pub(crate) expires_at_epoch: u64,
}

fn device_fence(state: &GatewayState, key_id: &str, scoped: &str) -> Result<u64, GatewayError> {
    let fences = state
        .revoked_key_ids
        .read()
        .map_err(|_| GatewayError::Unauthorized)?;
    Ok(fences
        .get(key_id)
        .copied()
        .unwrap_or(0)
        .max(fences.get(scoped).copied().unwrap_or(0)))
}

/// Whole-second fences must precede the new bearer's `iat`. The bounded wait
/// applies only after the kernel has committed the new registration; locks are
/// released before suspension. A tombstone, newly advanced revocation, or
/// clock skew fails closed instead of returning an unusable bearer.
pub(crate) async fn mint_live_bound_device_bearer(
    state: &GatewayState,
    principal: &PrincipalId,
    key_id: &str,
    registration: Option<DeviceRegistrationId>,
    uid: Option<PrincipalUid>,
) -> Result<IssuedDeviceBearer, GatewayError> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(2))
        .ok_or(GatewayError::Unauthorized)?;
    let scoped = device_address(principal.as_str(), key_id);
    let admitted_principal_fence = state
        .revoked_at
        .read()
        .map_err(|_| GatewayError::Unauthorized)?
        .get(principal)
        .copied();
    let admitted_device_fence = device_fence(state, key_id, &scoped)?;
    let fence = admitted_device_fence.max(admitted_principal_fence.unwrap_or(0));
    if fence == u64::MAX {
        return Err(GatewayError::Unauthorized);
    }
    loop {
        let principal_fence = state
            .revoked_at
            .read()
            .map_err(|_| GatewayError::Unauthorized)?
            .get(principal)
            .copied();
        if principal_fence != admitted_principal_fence
            || device_fence(state, key_id, &scoped)? > admitted_device_fence
        {
            return Err(GatewayError::Unauthorized);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| GatewayError::Unauthorized)?;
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
            let verified = verify_bearer(state, &bearer)?;
            if state
                .revoked_at
                .read()
                .map_err(|_| GatewayError::Unauthorized)?
                .get(principal)
                .copied()
                != admitted_principal_fence
                || device_fence(state, key_id, &scoped)? > admitted_device_fence
            {
                return Err(GatewayError::Unauthorized);
            }
            return Ok(IssuedDeviceBearer {
                token: bearer,
                expires_at_epoch: verified.expires_at_epoch,
            });
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(GatewayError::Unauthorized)?;
        let until_next_epoch = Duration::from_secs(fence.saturating_add(1)).saturating_sub(now);
        tokio::time::sleep(
            until_next_epoch
                .max(Duration::from_millis(1))
                .min(remaining)
                .min(Duration::from_millis(25)),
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
        let caller = verify_bearer(&state, &new.token).expect("new bearer is immediately usable");
        assert!(caller.issued_at_epoch > revoked_at);
        assert_eq!(caller.expires_at_epoch, new.expires_at_epoch);
    }

    #[tokio::test]
    async fn newer_revoke_during_repair_wait_denies_issuance() {
        let state = super::super::tests::test_state();
        let principal = PrincipalId::new("repaired").unwrap();
        let key_id = "repaired-key";
        let admitted = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs()
            .saturating_add(1);
        let scoped = device_address(principal.as_str(), key_id);
        state
            .revoked_key_ids
            .write()
            .unwrap()
            .insert(scoped.clone(), admitted);
        let issuance = mint_live_bound_device_bearer(&state, &principal, key_id, None, None);
        tokio::pin!(issuance);
        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(issuance.as_mut(), cx).is_pending())
        })
        .await;
        assert!(pending, "the admitted fence must make issuance wait");
        state
            .revoked_key_ids
            .write()
            .unwrap()
            .insert(scoped, admitted + 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), issuance)
                .await
                .expect("new revoke must be seen promptly")
                .is_err()
        );
    }

    #[tokio::test]
    async fn historical_principal_fence_is_stable_but_new_deletion_denies() {
        let state = super::super::tests::test_state();
        let principal = PrincipalId::new("recreated").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs();
        state
            .revoked_at
            .write()
            .unwrap()
            .insert(principal.clone(), now.saturating_sub(60));
        let issued = mint_live_bound_device_bearer(&state, &principal, "key", None, None)
            .await
            .expect("a stable historical fence permits the admitted generation");
        assert!(verify_bearer(&state, &issued.token).is_ok());

        let key_id = "waiting-key";
        let scoped = device_address(principal.as_str(), key_id);
        state
            .revoked_key_ids
            .write()
            .unwrap()
            .insert(scoped, now.saturating_add(1));
        let issuance = mint_live_bound_device_bearer(&state, &principal, key_id, None, None);
        tokio::pin!(issuance);
        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(issuance.as_mut(), cx).is_pending())
        })
        .await;
        assert!(pending);
        state
            .revoked_at
            .write()
            .unwrap()
            .insert(principal.clone(), now);
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), issuance)
                .await
                .expect("new deletion must be seen promptly")
                .is_err()
        );
    }
}
