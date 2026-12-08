//! Issue a device bearer after its whole-second revocation fence.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use astrid_core::PrincipalId;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};

use super::{mint_bearer_scoped, verify_bearer};
use crate::error::GatewayError;
use crate::state::GatewayState;

pub(crate) struct IssuedDeviceBearer {
    pub(crate) token: String,
    pub(crate) expires_at_epoch: u64,
}

fn device_fence(state: &GatewayState, principal: &PrincipalId, key_id: &str) -> u64 {
    let legacy = state
        .revoked_key_ids
        .read()
        .expect("revoked-key-id map poisoned — fail-stop on the auth path")
        .get(key_id)
        .copied()
        .unwrap_or(0);
    let owner = state
        .revoked_owner_devices
        .read()
        .expect("revoked-owner-device map poisoned — fail-stop on the auth path")
        .get(principal)
        .and_then(|devices| devices.get(key_id))
        .copied()
        .unwrap_or(0);
    legacy.max(owner)
}

/// Mint a bearer bound to one persisted device registration.
///
/// The registration segment is the canonical hyphenated UUID, not base64.
#[must_use]
pub(crate) fn mint_bearer_registered(
    signer: &SigningKey,
    principal: &PrincipalId,
    key_id: &str,
    registration: uuid::Uuid,
    lifetime_secs: u64,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let expires = now.saturating_add(lifetime_secs);
    let request_owner = astrid_events::ipc::RequestOwnerId::generate();
    let registration = registration.as_hyphenated().to_string();
    let msg = format!("{principal}:{now}:{expires}:{key_id}:{registration}:{request_owner}");
    let sig: ed25519_dalek::Signature = signer.sign(msg.as_bytes());
    let p_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(principal.as_str());
    let i_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(now.to_string());
    let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expires.to_string());
    let k_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_id);
    let s_hex = hex::encode(sig.to_bytes());
    format!("{p_b64}.{i_b64}.{e_b64}.{k_b64}.{registration}.{request_owner}.{s_hex}")
}

/// Issue a usable bearer after a successful same-key re-pair. Revocation
/// fences have whole-second precision, so a new registration in that same
/// second must wait for the next epoch before its bearer can be issued. The
/// two-second ceiling bounds only this rare wait; a future fence still denies.
pub(crate) async fn mint_live_device_bearer(
    state: &GatewayState,
    principal: &PrincipalId,
    key_id: &str,
    registration: Option<uuid::Uuid>,
) -> Result<IssuedDeviceBearer, GatewayError> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(2))
        .ok_or(GatewayError::Unauthorized)?;
    let admitted_principal_fence = state
        .revoked_at
        .read()
        .expect("revocation map poisoned — fail-stop on the auth path")
        .get(principal)
        .copied();
    if admitted_principal_fence == Some(u64::MAX) {
        return Err(GatewayError::Unauthorized);
    }
    let admitted_device_fence = device_fence(state, principal, key_id);
    let fence = admitted_device_fence.max(admitted_principal_fence.unwrap_or(0));
    if fence == u64::MAX {
        return Err(GatewayError::Unauthorized);
    }
    loop {
        let principal_fence = state
            .revoked_at
            .read()
            .expect("revocation map poisoned — fail-stop on the auth path")
            .get(principal)
            .copied();
        // A stable historical fence permits the generation admitted by the
        // kernel. A newly published deletion cannot be waited out here.
        if principal_fence != admitted_principal_fence {
            return Err(GatewayError::Unauthorized);
        }
        // This issuance belongs to the kernel-admitted registration. A newer
        // revoke must terminate it; waiting through that revoke would mint a
        // bearer for a generation that was already removed.
        if device_fence(state, principal, key_id) > admitted_device_fence {
            return Err(GatewayError::Unauthorized);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| GatewayError::Unauthorized)?;
        if Instant::now() >= deadline {
            return Err(GatewayError::Unauthorized);
        }
        if now.as_secs() > fence {
            let bearer = match registration {
                Some(id) => mint_bearer_registered(
                    &state.signing.signer,
                    principal,
                    key_id,
                    id,
                    state.config.session_lifetime_secs,
                ),
                None => mint_bearer_scoped(
                    &state.signing.signer,
                    principal,
                    key_id,
                    state.config.session_lifetime_secs,
                ),
            };
            let verified = verify_bearer(state, &bearer)?;
            if state
                .revoked_at
                .read()
                .expect("revocation map poisoned — fail-stop on the auth path")
                .get(principal)
                .copied()
                != admitted_principal_fence
            {
                return Err(GatewayError::Unauthorized);
            }
            if device_fence(state, principal, key_id) > admitted_device_fence {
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
            // Recheck concurrent revocation promptly within the bounded wait.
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
    async fn same_second_device_repair_issues_a_live_bearer() {
        let state = super::super::tests::test_state();
        let principal = PrincipalId::new("repaired").unwrap();
        let key_id = "repaired-key";
        let prior_bearer = mint_bearer_scoped(&state.signing.signer, &principal, key_id, 3600);
        let revoked_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs();
        state
            .revoked_owner_devices
            .write()
            .expect("write")
            .entry(principal.clone())
            .or_default()
            .insert(key_id.to_owned(), revoked_at);
        assert!(verify_bearer(&state, &prior_bearer).is_err());

        let issued = mint_live_device_bearer(&state, &principal, key_id, None)
            .await
            .expect("a re-pair after the fence must issue a bearer");
        let caller = verify_bearer(&state, &issued.token)
            .expect("a successful re-pair must return an immediately usable bearer");
        assert!(caller.issued_at_epoch > revoked_at);
        assert_eq!(issued.expires_at_epoch, caller.expires_at_epoch);
    }

    #[test]
    fn registered_bearer_round_trips_the_canonical_registration() {
        let state = super::super::tests::test_state();
        let principal = PrincipalId::new("registered-device").unwrap();
        let registration = uuid::Uuid::from_u128(0x4f1c_0b2a_6d44_4a8e_9c31_7ab0_e5d2_1c44);
        let key_id = "0123456789abcdef";
        let token = mint_bearer_registered(
            &state.signing.signer,
            &principal,
            key_id,
            registration,
            3600,
        );
        let caller = verify_bearer(&state, &token).expect("registered bearer verifies");
        assert_eq!(caller.device_key_id.as_deref(), Some(key_id));
        assert_eq!(caller.device_registration_id, Some(registration));
        let upper = token.replace(
            &registration.as_hyphenated().to_string(),
            &registration
                .as_hyphenated()
                .to_string()
                .to_ascii_uppercase(),
        );
        assert!(verify_bearer(&state, &upper).is_err());
        let mut parts: Vec<&str> = token.split('.').collect();
        parts[4] = "00000000-0000-4000-8000-000000000001";
        assert!(verify_bearer(&state, &parts.join(".")).is_err());
    }

    #[tokio::test]
    async fn device_repair_wait_refuses_a_deleted_principal() {
        let state = super::super::tests::test_state();
        let principal = PrincipalId::new("deleted").unwrap();
        let key_id = "repaired-key";
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs();
        state
            .revoked_owner_devices
            .write()
            .expect("write")
            .entry(principal.clone())
            .or_default()
            .insert(key_id.to_owned(), now.saturating_add(1));

        let issuance = mint_live_device_bearer(&state, &principal, key_id, None);
        tokio::pin!(issuance);
        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(issuance.as_mut(), cx).is_pending())
        })
        .await;
        assert!(pending, "the future device fence must make issuance wait");
        state
            .revoked_at
            .write()
            .expect("write")
            .insert(principal.clone(), now);
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), issuance)
                .await
                .expect("bounded wait")
                .is_err(),
            "a deleted principal cannot be revived by waiting past its fence"
        );
    }

    #[tokio::test]
    async fn historical_principal_fence_allows_repaired_current_generation() {
        let state = super::super::tests::test_state();
        let principal = PrincipalId::new("recreated").unwrap();
        let past = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs()
            .saturating_sub(60);
        state
            .revoked_at
            .write()
            .expect("write")
            .insert(principal.clone(), past);
        let issued = mint_live_device_bearer(&state, &principal, "repaired-key", None)
            .await
            .expect("kernel-admitted generation may outlive its historical fence");
        assert!(verify_bearer(&state, &issued.token).is_ok());
    }

    #[tokio::test]
    async fn device_repair_wait_refuses_a_newer_revoke_in_both_maps() {
        for legacy in [false, true] {
            let state = super::super::tests::test_state();
            let principal = PrincipalId::new("revoked-during-wait").unwrap();
            let key_id = "repaired-key";
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_secs();
            let admitted = now.saturating_add(1);
            state
                .revoked_owner_devices
                .write()
                .expect("write")
                .entry(principal.clone())
                .or_default()
                .insert(key_id.to_owned(), admitted);
            let issuance = mint_live_device_bearer(&state, &principal, key_id, None);
            tokio::pin!(issuance);
            let pending = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(
                    std::future::Future::poll(issuance.as_mut(), cx).is_pending(),
                )
            })
            .await;
            assert!(pending, "the admitted fence must make issuance wait");
            if legacy {
                state
                    .revoked_key_ids
                    .write()
                    .expect("write")
                    .insert(key_id.to_owned(), admitted + 1);
            } else {
                state
                    .revoked_owner_devices
                    .write()
                    .expect("write")
                    .get_mut(&principal)
                    .expect("owner exists")
                    .insert(key_id.to_owned(), admitted + 1);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(1500), issuance)
                    .await
                    .expect("new revocation must be seen promptly")
                    .is_err(),
                "a newer device revoke cannot be waited out"
            );
        }
    }
}
