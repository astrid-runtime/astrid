//! Bearer-token signing, verification, and the principal-extraction
//! middleware.
//!
//! Hosted device bearers include both the registration and the immutable
//! principal UID in an eight-segment v5 transcript. Existing credentials
//! without an owner UID retain their original format across refresh.
//!
//! Device registrations use a seven-segment bearer (v4). The first five segments
//! match v3, followed by the persisted registration UUID and signature. The v4
//! signature covers a protocol tag and the six dot-separated wire segments.
//! The preceding main format placed registration before request owner and
//! signed the decoded claims. Its signature selects that interpretation.
//! Refresh preserves the authenticated generation, including its absence on a legacy key.
//!
//! ## Wire format (v3)
//!
//! ```text
//! b64(principal) "." b64(iat) "." b64(exp) "." b64(key_id)-or-`~` "." request_owner_uuid "." hex(sig)
//! ```
//!
//! The signature covers
//! `principal_id:issued_at_epoch:expires_at_epoch:key_id-or-~:request_owner_uuid`.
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

mod frame_poll;
mod issuance;
mod lifetime;
enum ResponseReleaseError {
    Denied(GatewayError),
    ProfileContended,
}

mod response_body;
pub(crate) use issuance::mint_live_bound_device_bearer;
pub(crate) use response_body::{ScopedFrame, ScopedFrames};
pub(crate) mod revocation_ack;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use astrid_core::PrincipalId;
use astrid_core::identity::PrincipalUid;
use astrid_core::profile::{DeviceKeyId, DeviceRegistrationId};
use astrid_core::session_token::{device_owner_transcript, registration_transcript};
use astrid_events::ipc::{IpcMessage, MessageOrigin, RequestOwnerId};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};

use crate::error::GatewayError;
use crate::state::GatewayState;

/// The authenticated caller, attached to every request after the
/// auth middleware runs.
#[derive(Debug, Clone)]
pub struct CallerContext {
    /// The verified principal id from the bearer token.
    pub principal: PrincipalId,
    /// Immutable principal identity carried by a principal-bound bearer.
    pub principal_uid: Option<PrincipalUid>,
    /// Wall-clock epoch the bearer was minted (`iat`). Used by
    /// revocation: if the principal was deleted at time `T`, every
    /// bearer with `iat <= T` is rejected.
    pub issued_at_epoch: u64,
    /// Wall-clock epoch the bearer expires.
    pub expires_at_epoch: u64,
    /// The registered device `key_id` this bearer was minted for, when the
    /// token is device-scoped (5-segment form). `None` for a legacy
    /// full-authority (4-segment) bearer. Stamped onto every gateway→kernel
    /// admin request so the cap-gate can apply the device's scope as an
    /// attenuation floor. Cryptographically bound: it is part of the signed
    /// message, so a tampered or stripped `key_id` fails verification.
    pub device_key_id: Option<String>,
    /// Registration signed into the bearer when it was paired.
    pub registration_id: Option<DeviceRegistrationId>,
    /// Opaque owner of this authenticated bearer session.
    ///
    /// Derived from the verified bearer rather than supplied by an HTTP body,
    /// so two independently authenticated sessions for one principal cannot
    /// observe or answer each other's approval prompts. Reusing the same bearer
    /// intentionally means reusing the same authenticated session.
    pub request_owner: RequestOwnerId,
}

/// Policy that must still hold when a protected response is handed off.
#[derive(Clone)]
pub(crate) struct OutputCapability {
    name: &'static str,
    standalone: Arc<dyn Fn(&CallerContext) -> bool + Send + Sync>,
}

impl OutputCapability {
    pub(crate) fn new(
        name: &'static str,
        standalone: impl Fn(&CallerContext) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            name,
            standalone: Arc::new(standalone),
        }
    }
}

impl CallerContext {
    /// Return the fingerprint and registration authenticated by this bearer.
    #[must_use]
    pub fn device_stamp(&self) -> astrid_events::ipc::DeviceStamp<'_> {
        astrid_events::ipc::DeviceStamp {
            fingerprint: self.device_key_id.as_deref(),
            registration: self.registration_id.map(Into::into),
        }
    }

    /// Bind a gateway-originated publication to this authenticated bearer.
    /// Downstream capability checks use the device and transport origin, and
    /// interactive replies use the request owner to reach the issuing client.
    pub(crate) fn stamp_ipc(&self, mut message: IpcMessage) -> IpcMessage {
        message.transport_principal_uid = self.principal_uid.map(|uid| *uid.as_bytes());
        message.device_key_id.clone_from(&self.device_key_id);
        message.device_registration_id = self.registration_id.map(Into::into);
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
    mint_principal_bearer(signer, principal, None, lifetime_secs)
}

pub(crate) fn mint_principal_bearer(
    signer: &SigningKey,
    principal: &PrincipalId,
    uid: Option<PrincipalUid>,
    lifetime_secs: u64,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let expires = now.saturating_add(lifetime_secs);
    let request_owner = RequestOwnerId::generate();
    let p_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(principal.as_str());
    let i_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(now.to_string());
    let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expires.to_string());
    let mut unsigned = format!("{p_b64}.{i_b64}.{e_b64}.~.{request_owner}");
    let transcript = if let Some(uid) = uid {
        let uid = uid.to_string();
        let transcript = registration_transcript(&unsigned, &uid);
        unsigned.push('.');
        unsigned.push_str(&uid);
        transcript
    } else {
        format!("{principal}:{now}:{expires}:~:{request_owner}")
    };
    let sig: Signature = signer.sign(transcript.as_bytes());
    format!("{unsigned}.{}", hex::encode(sig.to_bytes()))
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
    mint_device_bearer(signer, principal, key_id, None, lifetime_secs)
}

/// Mint a bearer for the registration selected by pairing or by a verified refresh.
#[must_use]
pub fn mint_device_bearer(
    signer: &SigningKey,
    principal: &PrincipalId,
    key_id: &str,
    registration: Option<DeviceRegistrationId>,
    lifetime_secs: u64,
) -> String {
    mint_bound_device_bearer(signer, principal, key_id, registration, None, lifetime_secs)
}

pub(crate) fn mint_bound_device_bearer(
    signer: &SigningKey,
    principal: &PrincipalId,
    key_id: &str,
    registration: Option<DeviceRegistrationId>,
    uid: Option<PrincipalUid>,
    lifetime_secs: u64,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let expires = now.saturating_add(lifetime_secs);
    let request_owner = RequestOwnerId::generate();
    let p_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(principal.as_str());
    let i_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(now.to_string());
    let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expires.to_string());
    let k_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_id);
    let mut unsigned = format!("{p_b64}.{i_b64}.{e_b64}.{k_b64}.{request_owner}");
    let transcript = if let Some(uid) = uid {
        unsigned.push('.');
        unsigned.push_str(&registration.map_or_else(|| "~".to_owned(), |id| id.to_string()));
        let uid = uid.to_string();
        let transcript = device_owner_transcript(&unsigned, &uid);
        unsigned.push('.');
        unsigned.push_str(&uid);
        transcript
    } else if let Some(id) = registration {
        let registration = id.to_string();
        let transcript = registration_transcript(&unsigned, &registration);
        unsigned.push('.');
        unsigned.push_str(&registration);
        transcript
    } else {
        format!("{principal}:{now}:{expires}:{key_id}:{request_owner}")
    };
    let sig = signer.sign(transcript.as_bytes());
    format!("{unsigned}.{}", hex::encode(sig.to_bytes()))
}

fn decode_device(
    key: Option<&str>,
    has_owner: bool,
    registration: Option<&str>,
    uid_bound: bool,
) -> Result<(Option<String>, Option<DeviceRegistrationId>), GatewayError> {
    let key_id = match key {
        None => None,
        Some("~") if has_owner => None,
        Some(encoded) => {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| GatewayError::Unauthorized)?;
            Some(String::from_utf8(bytes).map_err(|_| GatewayError::Unauthorized)?)
        },
    };
    if uid_bound || registration.is_some() {
        DeviceKeyId::new(key_id.as_deref().ok_or(GatewayError::Unauthorized)?)
            .map_err(|_| GatewayError::Unauthorized)?;
    }
    let generation = if let Some(raw) = registration {
        let id: DeviceRegistrationId = raw.parse().map_err(|_| GatewayError::Unauthorized)?;
        if id.to_string() != raw {
            return Err(GatewayError::Unauthorized);
        }
        Some(id)
    } else {
        None
    };
    Ok((key_id, generation))
}

fn decode_bearer_uid(
    raw: Option<&str>,
    canonical: bool,
) -> Result<Option<PrincipalUid>, GatewayError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let uid: PrincipalUid = raw.parse().map_err(|_| GatewayError::Unauthorized)?;
    if canonical && uid.to_string() != raw {
        return Err(GatewayError::Unauthorized);
    }
    Ok(Some(uid))
}

fn parse_bearer_epoch(bytes: &[u8]) -> Result<u64, GatewayError> {
    let text = std::str::from_utf8(bytes).map_err(|_| GatewayError::Unauthorized)?;
    let epoch: u64 = text.parse().map_err(|_| GatewayError::Unauthorized)?;
    if text != epoch.to_string() {
        return Err(GatewayError::Unauthorized);
    }
    Ok(epoch)
}

/// Verify a signed bearer and resolve its original caller.
pub fn verify_bearer(state: &GatewayState, raw: &str) -> Result<CallerContext, GatewayError> {
    // One slice beyond the largest wire format bounds allocation and rejects extra fields.
    let parts: Vec<&str> = raw.splitn(9, '.').collect();
    let (key_id_seg, owner_seg, registration_seg, uid_seg, sig_seg) = match parts.len() {
        4 => (None, None, None, None, 3),
        5 => (Some(3), None, None, None, 4),
        6 => (Some(3), Some(4), None, None, 5),
        7 => (Some(3), Some(4), Some(5), None, 6),
        8 if parts[3] != "~" => (Some(3), Some(4), Some(5), Some(6), 7),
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
    // The signed no-device marker selects a principal UID in the extended form.
    // With a device key the same field carries the pairing generation.
    let no_device = key_id_seg.is_some_and(|idx| parts[idx] == "~");
    let principal_uid = decode_bearer_uid(
        uid_seg
            .or(registration_seg.filter(|_| no_device))
            .map(|idx| parts[idx]),
        uid_seg.is_some(),
    )?;
    let registration = registration_seg
        .filter(|idx| !(no_device || uid_seg.is_some() && parts[*idx] == "~"))
        .map(|idx| parts[idx]);
    let (device_key_id, registration_id) = decode_device(
        key_id_seg.map(|idx| parts[idx]),
        owner_seg.is_some(),
        registration,
        uid_seg.is_some(),
    )?;
    let request_owner = owner_seg
        .map(|idx| parts[idx].parse::<RequestOwnerId>())
        .transpose()
        .map_err(|_| GatewayError::Unauthorized)?;
    let s_bytes = hex::decode(parts[sig_seg]).map_err(|_| GatewayError::Unauthorized)?;
    if s_bytes.len() != ed25519_dalek::SIGNATURE_LENGTH {
        return Err(GatewayError::Unauthorized);
    }

    let principal_str = std::str::from_utf8(&p_bytes).map_err(|_| GatewayError::Unauthorized)?;
    let issued_at_epoch = parse_bearer_epoch(&i_bytes)?;
    let expires_at_epoch = parse_bearer_epoch(&e_bytes)?;

    // Reconstruct the signed message for the bearer's generation. Current
    // tokens bind both the optional key id and request-owner nonce. Legacy
    // tokens retain their historical message shape.
    let msg = if let Some(idx) = uid_seg {
        device_owner_transcript(&parts[..idx].join("."), parts[idx])
    } else if let Some(idx) = registration_seg {
        registration_transcript(&parts[..idx].join("."), parts[idx])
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
    let verifier = &state.signing.verifier;
    let (request_owner, registration_id) = if verifier.verify(msg.as_bytes(), &sig).is_ok() {
        (request_owner, registration_id)
    } else if let (7, Some(key)) = (parts.len(), &device_key_id) {
        let previous_registration: DeviceRegistrationId =
            parts[4].parse().map_err(|_| GatewayError::Unauthorized)?;
        let previous_owner: RequestOwnerId =
            parts[5].parse().map_err(|_| GatewayError::Unauthorized)?;
        if previous_owner.to_string() != parts[5] || previous_registration.to_string() != parts[4] {
            return Err(GatewayError::Unauthorized);
        }
        let previous = format!(
            "{principal_str}:{issued_at_epoch}:{expires_at_epoch}:{key}:{previous_registration}:{previous_owner}"
        );
        verifier
            .verify(previous.as_bytes(), &sig)
            .map_err(|_| GatewayError::Unauthorized)?;
        (Some(previous_owner), Some(previous_registration))
    } else {
        return Err(GatewayError::Unauthorized);
    };

    let principal = PrincipalId::new(principal_str).map_err(|_| GatewayError::Unauthorized)?;
    let caller = CallerContext {
        principal,
        principal_uid,
        issued_at_epoch,
        expires_at_epoch,
        device_key_id,
        registration_id,
        request_owner: request_owner.unwrap_or_else(|| request_owner_for_bearer(raw)),
    };
    caller.check_lifetime(state)?;
    Ok(caller)
}

impl CallerContext {
    pub(crate) fn check_lifetime(&self, state: &GatewayState) -> Result<(), GatewayError> {
        if !lifetime::principal_is_live(&self.principal, self.principal_uid, |alias, uid| {
            state
                .principal_directory
                .as_ref()
                .is_some_and(|directory| directory.bound_uid(alias, Some(uid)).is_ok())
        }) {
            return Err(GatewayError::Unauthorized);
        }
        let principals = state
            .revoked_at
            .read()
            .map_err(|_| GatewayError::Unauthorized)?;
        let devices = state
            .revoked_key_ids
            .read()
            .map_err(|_| GatewayError::Unauthorized)?;
        let current = self.fences_allow(&principals, &devices)?;
        drop((devices, principals));
        (current && self.registration_is_live(state))
            .then_some(())
            .ok_or(GatewayError::Unauthorized)
    }

    pub(crate) fn require_install_identity(&self) -> Result<(), GatewayError> {
        (self.principal_uid.is_some()
            && self.device_key_id.is_some() == self.registration_id.is_some())
        .then_some(())
        .ok_or(GatewayError::Unauthorized)
    }

    pub(crate) fn install_authority(
        &self,
        state: &Arc<GatewayState>,
        staged_archive: Option<Arc<tempfile::TempDir>>,
    ) -> astrid_events::GatewayInstallAuthority {
        let caller = self.clone();
        let state = Arc::downgrade(state);
        astrid_events::GatewayInstallAuthority::new(move || {
            // The deferred request owns the staging directory even if the
            // HTTP waiter has disconnected after publishing the install.
            let _archive = &staged_archive;
            state.upgrade().is_some_and(|state| {
                // The kernel checks the same UID and exact registration under
                // its live directory and profile guards. Do not re-enter them.
                caller.release_with_fences(&state, || ()).is_ok()
            })
        })
    }

    /// Build the approval envelope and defer its effect under the same bearer.
    pub(crate) fn stamp_grant_reply(
        &self,
        state: &Arc<GatewayState>,
        message: IpcMessage,
    ) -> (IpcMessage, astrid_events::GatewayGrantAuthority) {
        let caller = self.clone();
        let message = caller.stamp_ipc(message);
        let state = Arc::downgrade(state);
        let authority = astrid_events::GatewayGrantAuthority::new(&message, move |release| {
            if let Some(state) = state.upgrade() {
                // The grant result is set only by the callback. A refused
                // bearer never calls it and therefore authorizes no write.
                let _ = caller.release_with_fences(&state, release);
            }
        });
        (message, authority)
    }

    fn fences_allow(
        &self,
        principals: &HashMap<PrincipalId, u64>,
        devices: &HashMap<String, u64>,
    ) -> Result<bool, GatewayError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| GatewayError::Unauthorized)?
            .as_secs();
        // A token minted at the fence epoch predates a possible recreation or re-pair.
        let bearer = lifetime::Lifetime {
            principal: &self.principal,
            device: self.device_key_id.as_deref(),
            issued: self.issued_at_epoch,
            expires: self.expires_at_epoch,
        };
        Ok(bearer.live_in_maps(now, principals, devices, PrincipalId::as_str))
    }

    fn registration_is_live(&self, state: &GatewayState) -> bool {
        state.active_registration.as_ref().is_none_or(|active| {
            lifetime::registration_is_live(
                &self.principal,
                self.device_key_id.as_deref(),
                self.registration_id,
                |principal, fingerprint, registration| active(principal, fingerprint, registration),
            )
        })
    }

    // Select the outgoing item under the actual directory and fence guards.
    // The body producer and profile probe run before this section. Neither
    // the caller nor the HTTP executor keeps a guard across suspension.
    pub(crate) fn release_response<T>(
        &self,
        state: &GatewayState,
        capability: Option<&OutputCapability>,
        release: impl FnOnce() -> T,
    ) -> Result<T, GatewayError> {
        self.try_release_response(state, capability, release)
            .map_err(|error| match error {
                ResponseReleaseError::Denied(error) => error,
                ResponseReleaseError::ProfileContended => GatewayError::Unauthorized,
            })
    }

    fn try_release_response<T>(
        &self,
        state: &GatewayState,
        capability: Option<&OutputCapability>,
        release: impl FnOnce() -> T,
    ) -> Result<T, ResponseReleaseError> {
        if let Some(authority) = state.response_authority.as_ref() {
            let mut release = Some(release);
            let mut result = Err(GatewayError::Unauthorized);
            let outcome = authority(self, capability.map(|required| required.name), &mut || {
                if let Some(release) = lifetime::take_handoff(&mut release) {
                    result = self.release_with_fences(state, release);
                }
            });
            if outcome == crate::state::ResponseAuthorization::ProfileContended && release.is_some()
            {
                return Err(ResponseReleaseError::ProfileContended);
            }
            return result.map_err(ResponseReleaseError::Denied);
        }
        if capability.is_some_and(|required| !(required.standalone)(self))
            || !self.registration_is_live(state)
        {
            return Err(ResponseReleaseError::Denied(GatewayError::Unauthorized));
        }
        let _binding = match self.principal_uid {
            Some(uid) => Some(
                state
                    .principal_directory
                    .as_ref()
                    .and_then(|directory| directory.try_guard_binding(&self.principal, uid))
                    .ok_or(ResponseReleaseError::Denied(GatewayError::Unauthorized))?,
            ),
            None => None,
        };
        self.release_with_fences(state, release)
            .map_err(ResponseReleaseError::Denied)
    }

    fn release_with_fences<T>(
        &self,
        state: &GatewayState,
        release: impl FnOnce() -> T,
    ) -> Result<T, GatewayError> {
        let principals = state
            .revoked_at
            .try_read()
            .map_err(|_| GatewayError::Unauthorized)?;
        let devices = state
            .revoked_key_ids
            .try_read()
            .map_err(|_| GatewayError::Unauthorized)?;
        let result = lifetime::release(self.fences_allow(&principals, &devices)?, release);
        drop((devices, principals));
        result.ok_or(GatewayError::Unauthorized)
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
    let admission = revocation_ack::Admission::attach(&mut req);
    let mut response = next.run(req).await;
    if let Some(acknowledgement) = admission.take_acknowledgement(&mut response) {
        return Ok(acknowledgement);
    }
    protect_response(&state, &caller, response, Some(&admission), wake).await
}

/// Return a newly issued bearer only through its authenticated delivery scope.
pub(crate) async fn protect_issued_bearer(
    state: &Arc<GatewayState>,
    bearer: &str,
    response: Response,
) -> Result<Response, GatewayError> {
    let caller = verify_bearer(state, bearer)?;
    protect_response(state, &caller, response, None, None).await
}

async fn protect_response(
    state: &Arc<GatewayState>,
    caller: &CallerContext,
    mut response: Response,
    admission: Option<&revocation_ack::Admission>,
    wake: Option<crate::revocations::StreamWake>,
) -> Result<Response, GatewayError> {
    let is_event_stream = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"));
    let scoped = response
        .extensions_mut()
        .remove::<ScopedFrames>()
        .map(|source| source.take(admission).ok_or(GatewayError::Unauthorized))
        .transpose()?;
    let capability = response.extensions().get::<OutputCapability>().cloned();
    if scoped.is_some() && capability.is_some() {
        return Err(GatewayError::Unauthorized);
    }
    let mut held = Some((response, scoped));
    let mut release = || {
        held.take().map(|(response, scoped)| {
            response.map(|body| {
                response_body::bind(
                    body,
                    Arc::clone(state),
                    caller.clone(),
                    capability.clone(),
                    scoped,
                    is_event_stream,
                )
            })
        })
    };
    let first = caller.try_release_response(state, capability.as_ref(), &mut release);
    let protected = match first {
        Ok(response) => response,
        Err(ResponseReleaseError::ProfileContended) => {
            // Contention is returned only if the release callback was not
            // consumed. The handler is already finished, so retry delivery
            // of the same response after all authority guards are dropped.
            tokio::time::sleep(Duration::from_millis(1)).await;
            caller.check_lifetime(state)?;
            caller.release_response(state, capability.as_ref(), release)?
        },
        Err(ResponseReleaseError::Denied(error)) => return Err(error),
    }
    .ok_or(GatewayError::Unauthorized)?;
    if !is_event_stream {
        return Ok(protected);
    }
    let receiver = wake.map(|signal| signal.subscribe());
    Ok(protected.map(|body| guard_event_stream(body, caller.clone(), Arc::clone(state), receiver)))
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
pub(crate) use tests::test_state;
#[cfg(test)]
mod tests;
