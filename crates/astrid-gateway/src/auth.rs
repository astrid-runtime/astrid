//! Bearer-token signing, verification, and the principal-extraction
//! middleware.
//!
//! ## Wire format (v3)
//!
//! ```text
//! b64(principal) "." b64(iat) "." b64(exp) "." b64(key_id)-or-`~` "." request_owner_uuid "." hex(sig)
//! ```
//!
//! The signature covers
//! `principal_id:issued_at_epoch:expires_at_epoch:key_id-or-~:request_owner_uuid`.
//! A seven-segment bearer inserts the canonical hyphenated registration UUID
//! between the key id and the request owner, and signs
//! `principal:iat:exp:key_id:registration:request_owner`. Legacy four-, five-,
//! and six-segment bearers stay valid and carry no registration.
//! The random request owner makes independently minted bearers distinct even
//! when they are issued for the same principal during the same second.
//!
//! ## Device-scoped bearers (v2.1)
//!
//! A bearer may OPTIONALLY carry the `key_id` of the registered device key it
//! was minted for, so a paired device's per-device scope can be enforced at
//! the kernel cap-gate. The fourth segment is `~` for full-authority sessions
//! and contains the base64url key id for device-scoped sessions. Legacy
//! 4-segment full-authority and 5-segment device-scoped bearers keep verifying
//! unchanged; their request owner is deterministically derived from the signed
//! bearer because those formats did not carry a session nonce.
//!
//! The `issued_at_epoch` (`iat`) claim was added in v0.7.1 so the
//! gateway can mint cryptographically-scoped revocations: when an
//! admin deletes a principal at time `T`, every bearer for that
//! principal whose `iat <= T` is rejected on verify. Without `iat`
//! the only revocation semantics available are "blanket reject
//! forever" which would surprise an operator who later re-creates a
//! principal with the same id. v1 bearers (3 segments) no longer
//! verify — dashboard sessions issued by the v0.7.0 gateway must
//! re-redeem after upgrade.
//!
//! ## Trust shape
//!
//! Middleware verifies the signature against the gateway's
//! boot-time public key (see [`crate::state::SigningMaterial`]) and
//! returns the embedded `PrincipalId`. Handlers consume the
//! principal via axum's [`Extension`] so there is one obvious place
//! the value is bound — handlers never read it out of the request
//! body.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use astrid_core::PrincipalId;
use astrid_events::ipc::{IpcMessage, MessageOrigin, RequestOwnerId};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};

mod issuance;
pub(crate) use issuance::{mint_bearer_registered, mint_live_device_bearer};

use crate::error::GatewayError;
use crate::state::GatewayState;

/// The authenticated caller, attached to every request after the
/// auth middleware runs.
#[derive(Debug, Clone)]
pub struct CallerContext {
    /// The verified principal id from the bearer token.
    pub principal: PrincipalId,
    /// Wall-clock epoch the bearer was minted (`iat`). Used by
    /// revocation: if the principal was deleted at time `T`, every
    /// bearer with `iat <= T` is rejected.
    pub issued_at_epoch: u64,
    /// Wall-clock epoch the bearer expires.
    pub expires_at_epoch: u64,
    /// The registered device `key_id` this bearer was minted for, when the
    /// token is device-scoped. `None` for a legacy full-authority bearer.
    /// Stamped onto every gateway→kernel
    /// admin request so the cap-gate can apply the device's scope as an
    /// attenuation floor. Cryptographically bound: it is part of the signed
    /// message, so a tampered or stripped `key_id` fails verification.
    pub device_key_id: Option<String>,
    /// Registration bound into a seven-segment bearer. Legacy bearers have none.
    ///
    /// Captured at mint and verified as part of the signature. Admission does
    /// not look a missing value up from the profile.
    pub device_registration_id: Option<uuid::Uuid>,
    /// Opaque owner of this authenticated bearer session.
    ///
    /// Derived from the verified bearer rather than supplied by an HTTP body,
    /// so two independently authenticated sessions for one principal cannot
    /// observe or answer each other's approval prompts. Reusing the same bearer
    /// intentionally means reusing the same authenticated session.
    pub request_owner: RequestOwnerId,
}

impl CallerContext {
    /// Bind a gateway-originated publication to this authenticated bearer.
    /// Downstream capability checks use the device and transport origin, and
    /// interactive replies use the request owner to reach the issuing client.
    pub(crate) fn stamp_ipc(&self, mut message: IpcMessage) -> IpcMessage {
        message.device_key_id.clone_from(&self.device_key_id);
        message.device_registration_id = self.device_registration_id;
        message
            .with_principal(self.principal.to_string())
            .with_request_owner(self.request_owner)
            .with_origin(MessageOrigin::RemoteGateway)
    }
}

/// Stable, non-secret comparison handle for one authenticated bearer.
///
/// UUID v5 is used only as a compact deterministic encoding. The namespace is
/// private to this protocol and the bearer contains an Ed25519 signature, so
/// the resulting handle is not a credential and does not expose the bearer.
fn request_owner_for_bearer(raw: &str) -> RequestOwnerId {
    const NAMESPACE: uuid::Uuid = uuid::uuid!("b5742a04-3466-5af3-a65c-42b062736f86");
    uuid::Uuid::new_v5(&NAMESPACE, raw.as_bytes())
        .to_string()
        .parse()
        .expect("UUID v5 always parses as a request owner")
}

/// Mint a fresh session bearer for `principal`.
#[must_use]
pub fn mint_bearer(signer: &SigningKey, principal: &PrincipalId, lifetime_secs: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let expires = now.saturating_add(lifetime_secs);
    let request_owner = RequestOwnerId::generate();
    let msg = format!("{principal}:{now}:{expires}:~:{request_owner}");
    let sig: Signature = signer.sign(msg.as_bytes());

    let p_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(principal.as_str());
    let i_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(now.to_string());
    let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expires.to_string());
    let s_hex = hex::encode(sig.to_bytes());
    format!("{p_b64}.{i_b64}.{e_b64}.~.{request_owner}.{s_hex}")
}

/// Mint a device-scoped session bearer for `principal` bound to the registered
/// device `key_id`.
///
/// The five-segment form carries `key_id` as a fourth base64url segment and
/// signs `principal:iat:exp:key_id`, so the kernel cap-gate can resolve the
/// device's scope and attenuate the principal's authority. Used for a new
/// device's bearer at pair-device redeem, and to preserve the device dimension
/// across a refresh of an already-scoped bearer.
#[must_use]
pub fn mint_bearer_scoped(
    signer: &SigningKey,
    principal: &PrincipalId,
    key_id: &str,
    lifetime_secs: u64,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let expires = now.saturating_add(lifetime_secs);
    let request_owner = RequestOwnerId::generate();
    let msg = format!("{principal}:{now}:{expires}:{key_id}:{request_owner}");
    let sig: Signature = signer.sign(msg.as_bytes());

    let p_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(principal.as_str());
    let i_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(now.to_string());
    let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expires.to_string());
    let k_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_id);
    let s_hex = hex::encode(sig.to_bytes());
    format!("{p_b64}.{i_b64}.{e_b64}.{k_b64}.{request_owner}.{s_hex}")
}

/// Reject a device bearer covered by a legacy global fence or this
/// principal's own fence.
///
/// The legacy lock is released before the owner map is read. Holding both
/// would couple unrelated writers on the authentication path.
fn device_revocation_rejects(
    state: &GatewayState,
    principal: &PrincipalId,
    key_id: &str,
    issued_at_epoch: u64,
) -> bool {
    let legacy_epoch = state
        .revoked_key_ids
        .read()
        .expect("revoked-key-id map poisoned — fail-stop on the auth path")
        .get(key_id)
        .copied();
    if legacy_epoch.is_some_and(|revoked_at| issued_at_epoch <= revoked_at) {
        return true;
    }
    let owner_epoch = state
        .revoked_owner_devices
        .read()
        .expect("revoked-owner-device map poisoned — fail-stop on the auth path")
        .get(principal)
        .and_then(|devices| devices.get(key_id).copied());
    owner_epoch.is_some_and(|revoked_at| issued_at_epoch <= revoked_at)
}

/// Parse and verify a bearer token. Returns the [`CallerContext`] on
/// success, or `Err` with a generic shape so callers can't tell
/// which check failed (avoids leaking validity oracle).
///
/// # Panics
/// Panics if the revocation map's `RwLock` is poisoned. A poisoned
/// lock means another thread crashed while holding the write lock —
/// continuing to authenticate against an undefined revocation
/// snapshot would be worse than crashing the request handler, so we
/// fail-stop on the auth path.
pub fn verify_bearer(state: &GatewayState, raw: &str) -> Result<CallerContext, GatewayError> {
    // `splitn(8, '.')` caps allocation at eight slices. Eight is one past the
    // largest valid arity (7), so extra dots stay in the final slice and the
    // arity check rejects them.
    let parts: Vec<&str> = raw.splitn(8, '.').collect();
    // Legacy arities stay valid. Six segments carry the key and request owner.
    // Seven also carry the canonical registration UUID.
    let (key_id_seg, registration_seg, owner_seg, sig_seg) = match parts.len() {
        4 => (None, None, None, 3),
        5 => (Some(3usize), None, None, 4),
        6 => (Some(3usize), None, Some(4usize), 5),
        7 => (Some(3usize), Some(4usize), Some(5usize), 6),
        _ => return Err(GatewayError::Unauthorized),
    };

    let p_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| GatewayError::Unauthorized)?;
    let i_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| GatewayError::Unauthorized)?;
    let e_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| GatewayError::Unauthorized)?;
    // The device key_id segment (5-segment form only). Decoded BEFORE the
    // signature so the signed message can be reconstructed exactly.
    let device_key_id = match key_id_seg {
        Some(idx) if owner_seg.is_some() && parts[idx] == "~" => None,
        Some(idx) => {
            let k_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[idx])
                .map_err(|_| GatewayError::Unauthorized)?;
            let k = std::str::from_utf8(&k_bytes)
                .map_err(|_| GatewayError::Unauthorized)?
                .to_string();
            Some(k)
        },
        None => None,
    };
    let device_registration_id = match registration_seg {
        Some(idx) => {
            let text = parts[idx];
            let id = uuid::Uuid::parse_str(text).map_err(|_| GatewayError::Unauthorized)?;
            if id.as_hyphenated().to_string() != text || device_key_id.is_none() {
                return Err(GatewayError::Unauthorized);
            }
            Some(id)
        },
        None => None,
    };
    let request_owner = owner_seg
        .map(|idx| parts[idx].parse::<RequestOwnerId>())
        .transpose()
        .map_err(|_| GatewayError::Unauthorized)?;
    let s_bytes = hex::decode(parts[sig_seg]).map_err(|_| GatewayError::Unauthorized)?;
    if s_bytes.len() != ed25519_dalek::SIGNATURE_LENGTH {
        return Err(GatewayError::Unauthorized);
    }

    let principal_str = std::str::from_utf8(&p_bytes).map_err(|_| GatewayError::Unauthorized)?;
    let issued_str = std::str::from_utf8(&i_bytes).map_err(|_| GatewayError::Unauthorized)?;
    let expires_str = std::str::from_utf8(&e_bytes).map_err(|_| GatewayError::Unauthorized)?;
    let issued_at_epoch: u64 = issued_str.parse().map_err(|_| GatewayError::Unauthorized)?;
    let expires_at_epoch: u64 = expires_str
        .parse()
        .map_err(|_| GatewayError::Unauthorized)?;
    if issued_str != issued_at_epoch.to_string() || expires_str != expires_at_epoch.to_string() {
        return Err(GatewayError::Unauthorized);
    }

    // Reconstruct the signed message for the bearer's generation. Current
    // tokens bind both the optional key id and request-owner nonce. Legacy
    // tokens retain their historical message shape.
    let msg = if let Some(registration) = device_registration_id {
        let owner = request_owner.as_ref().ok_or(GatewayError::Unauthorized)?;
        let key_id = device_key_id.as_deref().ok_or(GatewayError::Unauthorized)?;
        format!(
            "{principal_str}:{issued_at_epoch}:{expires_at_epoch}:{key_id}:{registration}:{owner}"
        )
    } else {
        match (&request_owner, &device_key_id) {
            (Some(owner), key_id) => format!(
                "{principal_str}:{issued_at_epoch}:{expires_at_epoch}:{}:{owner}",
                key_id.as_deref().unwrap_or("~")
            ),
            (None, Some(key_id)) => {
                format!("{principal_str}:{issued_at_epoch}:{expires_at_epoch}:{key_id}")
            },
            (None, None) => format!("{principal_str}:{issued_at_epoch}:{expires_at_epoch}"),
        }
    };
    let mut sig_arr = [0u8; ed25519_dalek::SIGNATURE_LENGTH];
    sig_arr.copy_from_slice(&s_bytes);
    let sig = Signature::from_bytes(&sig_arr);
    state
        .signing
        .verifier
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| GatewayError::Unauthorized)?;

    let principal = PrincipalId::new(principal_str).map_err(|_| GatewayError::Unauthorized)?;
    let caller = CallerContext {
        principal,
        issued_at_epoch,
        expires_at_epoch,
        device_key_id,
        device_registration_id,
        request_owner: request_owner.unwrap_or_else(|| request_owner_for_bearer(raw)),
    };
    caller.check_lifetime(state)?;
    Ok(caller)
}

impl CallerContext {
    fn check_lifetime(&self, state: &GatewayState) -> Result<(), GatewayError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| GatewayError::Unauthorized)?
            .as_secs();
        if self.expires_at_epoch <= now {
            return Err(GatewayError::Unauthorized);
        }
        // Revocation: a bearer minted before its principal was deleted is
        // a dead session. The kernel's `AgentDelete` admin op publishes a
        // success audit event; the gateway subscribes and stores
        // `revoked_at[principal] = ts_epoch`. A bearer with
        // `iat <= revoked_at` cannot be the one minted *after* a possible
        // recreate, so reject it.
        if let Some(&revoked_at) = state
            .revoked_at
            .read()
            .expect("revocation map poisoned — fail-stop on the auth path")
            .get(&self.principal)
            && self.issued_at_epoch <= revoked_at
        {
            return Err(GatewayError::Unauthorized);
        }

        // Check both the owner-specific fence and the legacy global fence
        // at initial authentication and on every stream lifetime check.
        if let Some(key_id) = self.device_key_id.as_deref()
            && device_revocation_rejects(state, &self.principal, key_id, self.issued_at_epoch)
        {
            return Err(GatewayError::Unauthorized);
        }

        Ok(())
    }
}

/// Axum middleware that extracts the bearer token, verifies it, and
/// attaches the resolved [`CallerContext`] to request extensions.
pub async fn require_session(
    State(state): State<Arc<GatewayState>>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, GatewayError> {
    let header_val = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or(GatewayError::Unauthorized)?;
    let raw = header_val
        .strip_prefix("Bearer ")
        .ok_or(GatewayError::Unauthorized)?;
    let caller = verify_bearer(&state, raw)?;
    let wake = req
        .extensions()
        .get::<crate::revocations::StreamWake>()
        .cloned();
    req.extensions_mut().insert(caller.clone());
    let response = next.run(req).await;
    let is_event_stream = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"));
    if !is_event_stream {
        return Ok(response);
    }
    let wake = wake.map(|signal| signal.subscribe());
    Ok(response.map(move |body| guard_event_stream(body, caller, state, wake)))
}

fn guard_event_stream(
    body: Body,
    caller: CallerContext,
    state: Arc<GatewayState>,
    mut wake: Option<tokio::sync::watch::Receiver<()>>,
) -> Body {
    use futures::StreamExt;
    let mut source = body.into_data_stream();
    Body::from_stream(async_stream::stream! {
        while caller.check_lifetime(&state).is_ok() {
            let frame = if let Some(wake) = &mut wake {
                tokio::select! {
                    biased;
                    // Ready data still passes the lifetime check below.
                    frame = source.next() => frame,
                    changed = wake.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        // The signal carries no authority. Re-check this bearer.
                        continue;
                    },
                }
            } else {
                source.next().await
            };
            let Some(frame) = frame else { break };
            if caller.check_lifetime(&state).is_err() {
                break;
            }
            yield frame;
        }
    })
}

/// Extract the caller from request extensions. Panics if the
/// middleware did not run — guarded against by route composition.
pub fn caller_from(req: &Request<Body>) -> Result<&CallerContext, GatewayError> {
    req.extensions()
        .get::<CallerContext>()
        .ok_or(GatewayError::Unauthorized)
}

/// `StatusCode::UNAUTHORIZED` shortcut so route modules don't have
/// to depend on `axum::http` directly.
#[must_use]
pub const fn unauthorized_status() -> StatusCode {
    StatusCode::UNAUTHORIZED
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::SigningMaterial;

    fn mint_legacy_bearer(
        signer: &SigningKey,
        principal: &PrincipalId,
        key_id: Option<&str>,
    ) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let expires = now.saturating_add(3600);
        let msg = key_id.map_or_else(
            || format!("{principal}:{now}:{expires}"),
            |key_id| format!("{principal}:{now}:{expires}:{key_id}"),
        );
        let sig: Signature = signer.sign(msg.as_bytes());
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(principal.as_str());
        let i = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(now.to_string());
        let e = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expires.to_string());
        let sig = hex::encode(sig.to_bytes());
        match key_id {
            Some(key_id) => {
                let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_id);
                format!("{p}.{i}.{e}.{key}.{sig}")
            },
            None => format!("{p}.{i}.{e}.{sig}"),
        }
    }

    pub(super) fn test_state() -> Arc<GatewayState> {
        let cfg = crate::config::GatewayConfig::default();
        Arc::new(GatewayState {
            config: cfg,
            storage_kv: None,
            signing: SigningMaterial::fresh(),
            distribution: Arc::new(crate::routes::distribution::DistributionInfo::single_tenant()),
            onboarding: Arc::new(crate::routes::distribution::OnboardingFields::default()),
            redeem_limiter: tokio::sync::Mutex::default(),
            metrics_handle: crate::metrics::install_recorder().expect("recorder"),
            event_bus: None,
            revoked_at: std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            revoked_key_ids: std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            revoked_owner_devices: std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            audit_log: None,
            session_id: None,
            gateway_route_uuid: uuid::Uuid::new_v4(),
            readiness_probe: None,
            topic_probe: None,
            registry_timeout: None,
        })
    }

    #[tokio::test]
    async fn idle_event_stream_closes_when_its_device_is_revoked() {
        use futures::StreamExt;

        let state = test_state();
        let principal = PrincipalId::new("alice").expect("valid principal");
        let bearer = mint_legacy_bearer(&state.signing.signer, &principal, Some("device-pending"));
        let caller = verify_bearer(&state, &bearer).expect("valid bearer");
        let issued = caller.issued_at_epoch;
        let wake = crate::revocations::StreamWake::new();
        let body = Body::from_stream(futures::stream::pending::<
            Result<axum::body::Bytes, std::convert::Infallible>,
        >());
        let mut guarded =
            guard_event_stream(body, caller, Arc::clone(&state), Some(wake.subscribe()))
                .into_data_stream();
        let mut next = std::pin::pin!(guarded.next());
        assert!(futures::poll!(next.as_mut()).is_pending());

        state
            .revoked_key_ids
            .write()
            .expect("revocation map")
            .insert("other-device".to_owned(), issued);
        wake.published();
        assert!(futures::poll!(next.as_mut()).is_pending());

        state
            .revoked_key_ids
            .write()
            .expect("revocation map")
            .insert("device-pending".to_owned(), issued);
        wake.published();
        let end = tokio::time::timeout(std::time::Duration::from_secs(1), next)
            .await
            .expect("revocation must wake the blocked body");
        assert!(end.is_none());
    }

    #[tokio::test]
    async fn idle_event_stream_closes_when_its_owner_device_is_revoked() {
        use futures::StreamExt;

        let state = test_state();
        let principal = PrincipalId::new("alice").expect("valid principal");
        let bearer = mint_legacy_bearer(&state.signing.signer, &principal, Some("device-pending"));
        let caller = verify_bearer(&state, &bearer).expect("valid bearer");
        let issued = caller.issued_at_epoch;
        let owner = caller.principal.clone();
        let wake = crate::revocations::StreamWake::new();
        let body = Body::from_stream(futures::stream::pending::<
            Result<axum::body::Bytes, std::convert::Infallible>,
        >());
        let mut guarded =
            guard_event_stream(body, caller, Arc::clone(&state), Some(wake.subscribe()))
                .into_data_stream();
        let mut next = std::pin::pin!(guarded.next());
        assert!(futures::poll!(next.as_mut()).is_pending());

        state
            .revoked_owner_devices
            .write()
            .expect("revocation map")
            .entry(owner.clone())
            .or_default()
            .insert("other-device".to_owned(), issued);
        wake.published();
        assert!(futures::poll!(next.as_mut()).is_pending());

        state
            .revoked_owner_devices
            .write()
            .expect("revocation map")
            .entry(owner)
            .or_default()
            .insert("device-pending".to_owned(), issued);
        wake.published();
        let end = tokio::time::timeout(std::time::Duration::from_secs(1), next)
            .await
            .expect("revocation must wake the blocked body");
        assert!(end.is_none());
    }

    #[tokio::test]
    async fn event_stream_delivers_a_ready_frame_after_an_unrelated_revocation() {
        use futures::StreamExt;

        let state = test_state();
        let principal = PrincipalId::new("alice").expect("valid principal");
        let bearer = mint_legacy_bearer(&state.signing.signer, &principal, None);
        let caller = verify_bearer(&state, &bearer).expect("valid bearer");
        let wake = crate::revocations::StreamWake::new();
        let mut stream = guard_event_stream(
            Body::from("data: retained\n\n"),
            caller,
            Arc::clone(&state),
            Some(wake.subscribe()),
        )
        .into_data_stream();

        state
            .revoked_at
            .write()
            .expect("revocation map")
            .insert(PrincipalId::new("bob").expect("valid principal"), u64::MAX);
        wake.published();
        let frame = stream.next().await.expect("retained frame").expect("body");
        assert_eq!(frame, "data: retained\n\n");
        assert!(stream.next().await.is_none());
    }

    #[test]
    fn fresh_bearer_round_trips() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer(&state.signing.signer, &principal, 3600);
        let caller = verify_bearer(&state, &raw).expect("verify");
        assert_eq!(caller.principal, principal);
    }

    #[test]
    fn request_owner_is_stable_per_bearer_and_distinct_across_sessions() {
        let state = test_state();
        let alice = PrincipalId::new("alice").unwrap();
        let alice_raw = mint_bearer(&state.signing.signer, &alice, 3600);
        let other_alice_raw = mint_bearer(&state.signing.signer, &alice, 3600);

        let first = verify_bearer(&state, &alice_raw).expect("first verify");
        let repeated = verify_bearer(&state, &alice_raw).expect("repeated verify");
        let other = verify_bearer(&state, &other_alice_raw).expect("other verify");

        assert_ne!(alice_raw, other_alice_raw);
        assert_eq!(first.request_owner, repeated.request_owner);
        assert_ne!(first.request_owner, other.request_owner);
    }

    #[test]
    fn unscoped_bearer_carries_no_device_key_id() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer(&state.signing.signer, &principal, 3600);
        assert_eq!(raw.split('.').count(), 6);
        let caller = verify_bearer(&state, &raw).expect("verify");
        assert_eq!(caller.device_key_id, None);
    }

    #[test]
    fn stamp_ipc_leaves_unscoped_device_key_unset() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer(&state.signing.signer, &principal, 3600);
        let caller = verify_bearer(&state, &raw).expect("unscoped bearer verifies");
        assert_eq!(caller.device_key_id, None);

        // `with_device_key_id` can only set Some. The preset proves stamp_ipc
        // copies None rather than leaving a previous device key in place.
        let preset = IpcMessage::new(
            astrid_events::ipc::Topic::from_raw("astrid.v1.elicit.response.test"),
            astrid_events::ipc::IpcPayload::RawJson(serde_json::json!({})),
            uuid::Uuid::nil(),
        )
        .with_device_key_id("should-not-survive");

        let stamped = caller.stamp_ipc(preset);
        assert_eq!(stamped.device_key_id, None);
        assert_eq!(stamped.principal.as_deref(), Some("alice"));
        assert_eq!(stamped.request_owner, Some(caller.request_owner));
        assert_eq!(stamped.origin, MessageOrigin::RemoteGateway);
    }

    #[test]
    fn scoped_bearer_round_trips_and_carries_key_id() {
        // A current device-scoped bearer verifies and surfaces the bound
        // key_id, so the cap-gate can apply that device's scope.
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer_scoped(&state.signing.signer, &principal, "dev-abc123", 3600);
        let caller = verify_bearer(&state, &raw).expect("verify");
        assert_eq!(caller.principal, principal);
        assert_eq!(
            caller.device_key_id.as_deref(),
            Some("dev-abc123"),
            "a scoped bearer must surface its device key_id"
        );
    }

    #[test]
    fn legacy_bearers_remain_valid_after_session_owner_upgrade() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let unscoped = mint_legacy_bearer(&state.signing.signer, &principal, None);
        let scoped = mint_legacy_bearer(&state.signing.signer, &principal, Some("dev-legacy"));

        let unscoped_caller = verify_bearer(&state, &unscoped).expect("legacy unscoped verify");
        let scoped_caller = verify_bearer(&state, &scoped).expect("legacy scoped verify");

        assert_eq!(unscoped_caller.device_key_id, None);
        assert_eq!(scoped_caller.device_key_id.as_deref(), Some("dev-legacy"));
        assert_eq!(
            unscoped_caller.request_owner,
            request_owner_for_bearer(&unscoped)
        );
        assert_eq!(
            scoped_caller.request_owner,
            request_owner_for_bearer(&scoped)
        );
    }

    #[test]
    fn legacy_bearer_with_non_canonical_numeric_claim_rejected() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_legacy_bearer(&state.signing.signer, &principal, None);
        let parts: Vec<&str> = raw.split('.').collect();
        let issued = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .expect("issued claim decodes");
        let issued = std::str::from_utf8(&issued).expect("issued claim utf8");
        let tampered_issued =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("0{issued}"));
        let tampered = format!("{}.{tampered_issued}.{}.{}", parts[0], parts[2], parts[3]);

        assert!(
            verify_bearer(&state, &tampered).is_err(),
            "legacy numeric claims must use their canonical signed encoding"
        );
    }

    #[test]
    fn scoped_bearer_tampered_key_id_rejected() {
        // The key_id is part of the signed message, so swapping it for a
        // different (e.g. full-scope) device's id invalidates the signature —
        // a scoped device cannot escalate by re-labelling its bearer.
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer_scoped(&state.signing.signer, &principal, "dev-scoped", 3600);
        let parts: Vec<&str> = raw.split('.').collect();
        assert_eq!(parts.len(), 6, "scoped bearer must be 6 segments");
        // Replace the encoded key_id with a different device id but keep the
        // original signature.
        let forged_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("dev-full-admin");
        let tampered = format!(
            "{}.{}.{}.{forged_key}.{}.{}",
            parts[0], parts[1], parts[2], parts[4], parts[5]
        );
        assert!(
            verify_bearer(&state, &tampered).is_err(),
            "a tampered key_id must fail signature verification"
        );
    }

    #[test]
    fn scoped_bearer_stripped_to_unscoped_rejected() {
        // Emptying the key_id segment to forge a full-authority bearer must
        // fail because the key id is part of the signed message.
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer_scoped(&state.signing.signer, &principal, "dev-scoped", 3600);
        let parts: Vec<&str> = raw.split('.').collect();
        let stripped = format!(
            "{}.{}.{}.~.{}.{}",
            parts[0], parts[1], parts[2], parts[4], parts[5]
        );
        assert!(
            verify_bearer(&state, &stripped).is_err(),
            "stripping the key_id to forge a legacy bearer must fail"
        );
    }

    #[test]
    fn tampered_signature_rejected() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let mut raw = mint_bearer(&state.signing.signer, &principal, 3600);
        // Flip the last hex char — invalidates the signature.
        let last = raw.pop().unwrap();
        raw.push(if last == 'a' { 'b' } else { 'a' });
        assert!(verify_bearer(&state, &raw).is_err());
    }

    #[test]
    fn expired_bearer_rejected() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        // mint with 0s lifetime: epoch-equal "now" → reject as expired.
        let raw = mint_bearer(&state.signing.signer, &principal, 0);
        assert!(verify_bearer(&state, &raw).is_err());
    }

    #[test]
    fn principal_substituted_in_payload_rejected() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer(&state.signing.signer, &principal, 3600);
        // Replace the encoded principal with `eve` but keep the sig:
        // the verifier rebuilds the signed message from the parts, so
        // any swap invalidates the check. Keep all four segments so
        // the rejection comes from the signature check, not the
        // segment-count guard.
        let parts: Vec<&str> = raw.split('.').collect();
        let eve = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("eve");
        let tampered = std::iter::once(eve.as_str())
            .chain(parts[1..].iter().copied())
            .collect::<Vec<_>>()
            .join(".");
        assert!(verify_bearer(&state, &tampered).is_err());
    }

    #[test]
    fn malformed_token_rejected() {
        let state = test_state();
        assert!(verify_bearer(&state, "garbage").is_err());
        assert!(verify_bearer(&state, "a.b.c").is_err());
    }

    #[test]
    fn dot_flood_does_not_allocate_unboundedly() {
        // 10k dots → 10k+1 slices under split, but splitn(7) caps the
        // alloc at 7 slices. We only assert behaviour (rejection +
        // bounded work); the real DoS proof is in the splitn contract.
        let state = test_state();
        let dot_bomb = ".".repeat(10_000);
        assert!(verify_bearer(&state, &dot_bomb).is_err());
    }

    #[test]
    fn bearer_carries_iat_claim() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let raw = mint_bearer(&state.signing.signer, &principal, 3600);
        let caller = verify_bearer(&state, &raw).expect("verify");
        assert!(
            caller.issued_at_epoch >= before,
            "iat must reflect mint time (got {} < {before})",
            caller.issued_at_epoch
        );
        assert!(
            caller.expires_at_epoch > caller.issued_at_epoch,
            "exp must be strictly after iat"
        );
    }

    #[test]
    fn revoked_principal_rejects_pre_revoke_bearer() {
        let state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let raw = mint_bearer(&state.signing.signer, &principal, 3600);
        let caller_pre = verify_bearer(&state, &raw).expect("pre-revoke verify passes");

        // Simulate an AgentDelete event landing at `iat + 1` (i.e.
        // strictly after the bearer was minted but before it would
        // naturally expire).
        state
            .revoked_at
            .write()
            .expect("write")
            .insert(principal.clone(), caller_pre.issued_at_epoch + 1);

        assert!(
            verify_bearer(&state, &raw).is_err(),
            "bearer with iat <= revoked_at must be rejected"
        );
    }

    #[test]
    fn revoked_principal_does_not_affect_other_principals() {
        let state = test_state();
        let alice = PrincipalId::new("alice").unwrap();
        let bob = PrincipalId::new("bob").unwrap();
        let alice_bearer = mint_bearer(&state.signing.signer, &alice, 3600);
        let bob_bearer = mint_bearer(&state.signing.signer, &bob, 3600);

        // Revoke alice well into the future — every alice bearer dies.
        let far_future = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            + 10_000;
        state
            .revoked_at
            .write()
            .expect("write")
            .insert(alice, far_future);

        assert!(verify_bearer(&state, &alice_bearer).is_err());
        assert!(
            verify_bearer(&state, &bob_bearer).is_ok(),
            "revoking alice must not affect bob"
        );
    }

    #[test]
    fn bearer_minted_after_revocation_passes() {
        // Models the principal-recreate case: admin deletes alice
        // (revoked_at = T), then re-creates alice and issues a new
        // bearer. The new bearer's iat > T, so it must verify.
        let state = test_state();
        let alice = PrincipalId::new("alice").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // Set revoked_at *before* minting so the new bearer's iat
        // strictly follows.
        state
            .revoked_at
            .write()
            .expect("write")
            .insert(alice.clone(), now.saturating_sub(60));

        let raw = mint_bearer(&state.signing.signer, &alice, 3600);
        let caller = verify_bearer(&state, &raw)
            .expect("bearer minted after the recorded revocation epoch must still verify");
        assert_eq!(caller.principal, alice);
    }
}
