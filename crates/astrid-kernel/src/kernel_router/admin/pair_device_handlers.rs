//! Layer 6 pair-device handlers (issue #756).
//!
//! Two operations:
//!
//! * `pair_device_issue` — mints a token tied to the verified
//!   caller's principal. The kernel binds the token to `caller`
//!   regardless of any wire-level hint, so the holder of a
//!   pair-token can never claim a key on someone else's principal.
//! * `pair_device_redeem` — the kernel dispatcher bypasses the
//!   cap-gate for this variant (token IS the auth). The handler
//!   verifies the token, appends the supplied ed25519 key to the
//!   bound principal's `AuthConfig.public_keys`, and removes the
//!   token (single-use).
//!
//! The system-owner durable store persists only domain-separated BLAKE3
//! hashes. Audit redaction lives in `admin::mod::sanitize_admin_audit_params`
//! so neither the raw token nor the ed25519 key ever reaches the audit log.

mod deny_patterns;
mod device_fence;

pub(super) use super::pair_issue_result::PairIssueError;
use super::pair_issue_result::{self, Inserted};

use std::sync::Arc;

use astrid_capabilities::{CapabilityCheck, device_scope_within};
use astrid_capsule::profile_cache::{
    DeviceRemoval, PairProfilePublication, PublishedRemoval, RemovalConfirmationError,
};
use astrid_core::PrincipalId;
use astrid_core::groups::GroupConfig;
use astrid_core::kernel_api::{
    AdminResponseBody, DeviceKeyInfo, PairScopeArg, PairTokenIssued, PairTokenRedeemed,
};
use astrid_core::profile::{
    AuthMethod, CapabilityPattern, DeviceKey, DeviceKeyId, DevicePubkey, DeviceRevocationTarget,
    DeviceScope, PrincipalProfile, ProfileError,
};
use tracing::{info, warn};

use crate::kernel_router::{AuthorizedRequest, DeviceRevocation};
use crate::pair_token::{
    self, DurablePairToken, DurablePairTokenStore, MAX_EXPIRY_SECS, PairActivation,
};

/// Default token lifetime when the issuer doesn't specify. Matches
/// the QR-scan window — a few minutes is plenty for the pairing
/// device to be close at hand.
const DEFAULT_EXPIRY_SECS: u64 = 5 * 60;

type PairCallerAuthority = (PrincipalProfile, Arc<GroupConfig>, Option<DeviceScope>);

fn pair_token_store(kernel: &Arc<crate::Kernel>) -> Result<DurablePairTokenStore, String> {
    let unavailable = || "pair-token durable storage is unavailable".to_owned();
    let store = kernel.principal_store.as_ref().ok_or_else(unavailable)?;
    DurablePairTokenStore::new(store.kv()).map_err(|_| unavailable())
}

fn current_pair_caller_authority(
    kernel: &Arc<crate::Kernel>,
    caller: &PrincipalId,
    admitted: Option<&AuthorizedRequest>,
    device_key_id: Option<&str>,
    required_cap: &str,
) -> Result<PairCallerAuthority, PairIssueError> {
    let profile =
        PrincipalProfile::load_required(&kernel.astrid_home, caller).map_err(|error| {
            if matches!(&error, ProfileError::Io(io) if io.kind() == std::io::ErrorKind::NotFound) {
                let message = format!("caller principal {caller} does not exist (no profile.toml)");
                if admitted.is_some() {
                    PairIssueError::Unauthorized(message)
                } else {
                    PairIssueError::BadInput(message)
                }
            } else {
                PairIssueError::Internal(format!(
                    "pairing caller profile resolution failed: {error}"
                ))
            }
        })?;
    if !profile.enabled {
        return Err(PairIssueError::Unauthorized(format!(
            "caller principal {caller} is disabled"
        )));
    }
    let issuer_scope = if let Some(auth) = admitted {
        let device = astrid_events::ipc::DeviceStamp {
            fingerprint: auth
                .device_key_id
                .as_ref()
                .map(astrid_core::profile::DeviceKeyId::as_str),
            registration: auth.device_registration.map(Into::into),
        };
        crate::kernel_router::device_scope::resolve_stamp(&profile, caller, device, required_cap)
            .map(|record| record.map(|record| record.scope.clone()))
    } else {
        crate::kernel_router::resolve_device_scope(&profile, caller, device_key_id, required_cap)
    }
    .map_err(|error| PairIssueError::Unauthorized(error.to_string()))?;
    Ok((profile, kernel.groups.load_full(), issuer_scope))
}

fn pair_issuer_owner(
    kernel: &crate::Kernel,
    caller: &PrincipalId,
    expected_uid: Option<astrid_core::PrincipalUid>,
) -> Result<astrid_core::PrincipalUid, PairIssueError> {
    super::super::caller_uid::resolve(caller, expected_uid, |alias, expected| {
        kernel.principal_directory.bound_uid(alias, expected)
    })
    .map_err(|error| {
        if expected_uid.is_some() {
            PairIssueError::Unauthorized(format!("pair-token issuer identity changed: {error}"))
        } else {
            PairIssueError::Internal(format!("caller has no durable principal identity: {error}"))
        }
    })
}

pub(super) async fn pair_device_issue(
    kernel: &Arc<crate::Kernel>,
    caller: &PrincipalId,
    authorization: Option<&AuthorizedRequest>,
    issuer_device_key_id: Option<&str>,
    expires_secs: Option<u64>,
    label: Option<String>,
    requested: &PairScopeArg,
) -> Result<PairTokenIssued, PairIssueError> {
    let (lifetime, requested_scope) =
        validate_pair_issue(expires_secs, requested).map_err(PairIssueError::BadInput)?;
    // Preserve restrictions from ingress if policy widens while this issue waits.
    let admitted_scope = if let Some(auth) = authorization {
        validate_pair_issue_authority(
            caller,
            &auth.profile,
            &auth.groups,
            auth.device_scope.as_ref(),
            &requested_scope,
        )
        .map_err(PairIssueError::Unauthorized)?
    } else {
        requested_scope
    };

    let _guard = kernel.admin_write_lock.lock().await;
    let expected_uid = authorization.and_then(|request| request.expected_uid);
    if expected_uid.is_some() {
        pair_issuer_owner(kernel, caller, expected_uid)?;
    }
    let (profile, groups, issuer_scope) = current_pair_caller_authority(
        kernel,
        caller,
        authorization,
        issuer_device_key_id,
        "self:auth:pair",
    )?;
    let stored_scope = validate_pair_issue_authority(
        caller,
        &profile,
        &groups,
        issuer_scope.as_ref(),
        &admitted_scope,
    )
    .map_err(PairIssueError::Unauthorized)?;
    let store = pair_token_store(kernel).map_err(PairIssueError::Internal)?;
    if store
        .ensure_legacy_import(&kernel.astrid_home, &kernel.principal_directory)
        .await
        .is_err()
    {
        return Err(PairIssueError::Internal(
            "pair-token durable storage is unavailable".into(),
        ));
    }
    if store.prune().await.is_err() {
        return Err(PairIssueError::Internal(
            "pair-token durable storage could not be pruned".into(),
        ));
    }
    let principal_uid = pair_issuer_owner(kernel, caller, expected_uid)?;
    let now = pair_token::now_epoch();
    let expires_at_epoch = now.saturating_add(lifetime);
    let token = pair_token::generate_token();
    let token_hash = pair_token::hash_token(&token);

    let record = DurablePairToken {
        token_hash: token_hash.clone(),
        principal_uid,
        expires_at_epoch,
        issued_at_epoch: now,
        label: label.clone(),
        scope: stored_scope.clone(),
    };
    let token = match pair_issue_result::finish(&store.issue(&record).await, token) {
        Inserted::Issued(value) => value,
        Inserted::Collision => {
            return Err(PairIssueError::Internal(
                "pair-token identifier collision".into(),
            ));
        },
        Inserted::Unavailable => {
            return Err(PairIssueError::Internal(
                "pair-token durable storage write failed".into(),
            ));
        },
    };

    info!(
        token_fingerprint = %token_hash,
        principal = %caller,
        expires_at_epoch,
        scope = ?stored_scope,
        "Layer 6 auth.pair.issue"
    );

    Ok(PairTokenIssued {
        token,
        principal: caller.clone(),
        expires_at_epoch,
        label,
    })
}

fn validate_pair_issue(
    expires_secs: Option<u64>,
    requested: &PairScopeArg,
) -> Result<(u64, DeviceScope), String> {
    let lifetime = expires_secs.unwrap_or(DEFAULT_EXPIRY_SECS);
    if lifetime == 0 {
        return Err("expires_secs must be greater than 0".into());
    }
    if lifetime > MAX_EXPIRY_SECS {
        return Err(format!(
            "expires_secs {lifetime} exceeds the 1-hour cap ({MAX_EXPIRY_SECS}s) — pair-tokens are intended for immediate use"
        ));
    }

    let scope = resolve_pair_scope(requested)?;
    validate_pair_scope_patterns(&scope)?;
    Ok((lifetime, scope))
}

/// Return whether the requested scope confers unattenuated authority and must
/// therefore pass the pair-admin capability preamble.
pub(super) fn pair_scope_requires_admin(scope: &PairScopeArg) -> bool {
    match scope {
        PairScopeArg::Full => true,
        PairScopeArg::Preset { name } => {
            matches!(DeviceScope::preset(name), Some(DeviceScope::Full))
        },
        PairScopeArg::Explicit { allow, .. } => allow.iter().any(|pattern| pattern == "*"),
    }
}

impl PairIssueError {
    pub(super) fn into_body(self) -> AdminResponseBody {
        match self {
            Self::BadInput(message) => err_bad_input(message),
            Self::Unauthorized(message) => err_unauthorized(message),
            Self::Internal(message) => err_internal(message),
        }
    }
}

fn validate_pair_issue_authority(
    caller: &PrincipalId,
    profile: &PrincipalProfile,
    groups: &GroupConfig,
    issuer_scope: Option<&DeviceScope>,
    requested_scope: &DeviceScope,
) -> Result<DeviceScope, String> {
    let mut issuer_check = CapabilityCheck::new(profile, groups, caller.clone());
    if let Some(scope @ DeviceScope::Scoped { .. }) = issuer_scope {
        issuer_check = issuer_check.with_device_scope(scope);
    }
    if !issuer_check.has("self:auth:pair") {
        return Err(format!(
            "minting a paired device requires self:auth:pair, which {caller} does not effectively hold"
        ));
    }

    match requested_scope {
        DeviceScope::Full => {
            if matches!(issuer_scope, Some(DeviceScope::Scoped { .. })) {
                return Err(format!(
                    "a scoped device cannot mint a full-scope (unattenuated) device; issue a scoped device instead — {caller}"
                ));
            }
            if !issuer_check.has("self:auth:pair:admin") {
                return Err(format!(
                    "minting a full-scope device requires self:auth:pair:admin, which {caller} does not effectively hold"
                ));
            }
        },
        DeviceScope::Scoped { allow, .. } => {
            let requests_universal_scope = allow.iter().any(|pattern| pattern == "*");
            if requests_universal_scope && !issuer_check.has("self:auth:pair:admin") {
                return Err(format!(
                    "minting a device scope with universal `*` requires self:auth:pair:admin, which {caller} does not effectively hold"
                ));
            }
            if let Err(error) = device_scope_within(&issuer_check, requested_scope) {
                return Err(format!(
                    "requested device scope exceeds your authority: {error}"
                ));
            }
        },
    }

    Ok(inherit_issuer_denies(requested_scope.clone(), issuer_scope))
}

fn validate_pair_scope_patterns(scope: &DeviceScope) -> Result<(), String> {
    let DeviceScope::Scoped { allow, deny } = scope else {
        return Ok(());
    };
    for pattern in allow.iter().chain(deny) {
        CapabilityPattern::new(pattern.as_str()).map_err(|error| {
            format!("invalid device scope capability pattern {pattern:?}: {error}")
        })?;
    }
    Ok(())
}

/// Resolve a [`PairScopeArg`] to a concrete [`DeviceScope`]. An unknown preset
/// name is rejected (fail-closed) rather than silently defaulting.
fn resolve_pair_scope(arg: &PairScopeArg) -> Result<DeviceScope, String> {
    match arg {
        PairScopeArg::Full => Ok(DeviceScope::Full),
        PairScopeArg::Preset { name } => {
            DeviceScope::preset(name).ok_or_else(|| format!("unknown device scope preset {name:?}"))
        },
        PairScopeArg::Explicit { allow, deny } => Ok(DeviceScope::Scoped {
            allow: allow.clone(),
            deny: deny.clone(),
        }),
    }
}

/// Fold the issuer's own device-scope denies into the child scope so the child
/// can never exceed the parent (monotonic narrowing). A `Full` child from a
/// scoped issuer would have already been rejected by the full-mint gate, so
/// only the `Scoped` child path inherits; a `Full`/`None` issuer adds nothing.
fn inherit_issuer_denies(child: DeviceScope, issuer_scope: Option<&DeviceScope>) -> DeviceScope {
    let (
        Some(DeviceScope::Scoped {
            deny: issuer_deny, ..
        }),
        DeviceScope::Scoped { allow, deny },
    ) = (issuer_scope, &child)
    else {
        return child;
    };
    let mut merged_deny = deny.clone();
    deny_patterns::inherit(&mut merged_deny, issuer_deny);
    DeviceScope::Scoped {
        allow: allow.clone(),
        deny: merged_deny,
    }
}

pub(crate) async fn pair_device_redeem(
    kernel: &Arc<crate::Kernel>,
    token: String,
    public_key: String,
) -> AdminResponseBody {
    // Validate the key shape first so a malformed key takes the
    // same time as a valid one — no key-shape oracle on the token
    // comparison.
    let normalised_key = match DevicePubkey::normalize(&public_key) {
        Ok(k) => k,
        Err(e) => return err_bad_input(e),
    };

    let _guard = kernel.admin_write_lock.lock().await;
    let store = match pair_token_store(kernel) {
        Ok(store) => store,
        Err(error) => return err_internal(error),
    };
    if store
        .ensure_legacy_import(&kernel.astrid_home, &kernel.principal_directory)
        .await
        .is_err()
    {
        return err_internal("pair-token durable storage is unavailable".into());
    }

    let token_hash = pair_token::hash_token(&token);
    let Some(chosen) = (match store.redeemable(&token_hash).await {
        Ok(value) => value,
        Err(_) => return err_internal("pair-token durable storage read failed".into()),
    }) else {
        return err_unauthorized("pair-device token invalid or expired".into());
    };

    // Claim the exact durable record before touching the profile. Concurrent
    // daemons cannot prepare competing writes, while a failed preparation can
    // restore this exact record rather than blindly reissuing at the same key.
    match store.reserve_if_unchanged(&chosen).await {
        Ok(true) => {},
        Ok(false) => return err_unauthorized("pair-device token invalid or expired".into()),
        Err(_) => return err_internal("pair-token durable storage write failed".into()),
    }

    match pair_device_redeem_reserved(kernel, &store, chosen.clone(), normalised_key).await {
        Ok(response) => response,
        Err(response) => match store.release_reservation(&chosen).await {
            Ok(_) => response,
            Err(_) => err_internal("pair-token reservation rollback failed".into()),
        },
    }
}

async fn pair_device_redeem_reserved(
    kernel: &Arc<crate::Kernel>,
    store: &DurablePairTokenStore,
    chosen: DurablePairToken,
    normalised_key: DevicePubkey,
) -> Result<AdminResponseBody, AdminResponseBody> {
    let original_profile = kernel
        .principal_directory
        .with_live_uid_binding(chosen.principal_uid, |principal| {
            Ok(PrincipalProfile::load_required(
                &kernel.astrid_home,
                principal,
            ))
        })
        .map_err(|error| err_internal(format!("paired profile binding failed: {error}")))?
        .ok_or_else(|| err_internal("paired principal identity is no longer admitted".into()))?
        .map_err(|error| err_internal(format!("paired profile load failed: {error}")))?;
    let mut profile = original_profile.clone();
    let now = pair_token::now_epoch();

    // Dedup by canonical pubkey so re-redeeming the same key is idempotent
    // (the deterministic key_id makes the device handle stable). The redeemed
    // device is registered with the scope the token was issued under (resolved
    // + validated at issue time, with the issuer's denies already folded in),
    // so the paired device is attenuated to exactly that scope on every
    // transport — not hard-coded to Full.
    let registration_id =
        if let Some(registered) = profile.auth.device_by_typed_pubkey(&normalised_key) {
            registered.registration_id
        } else {
            let device = DeviceKey::new(
                normalised_key.as_str().to_string(),
                chosen.scope.clone(),
                chosen.label.clone(),
                i64::try_from(now).unwrap_or(0),
            );
            let registration_id = device.registration_id;
            profile.add_device(device);
            registration_id
        };
    if !profile.auth.methods.contains(&AuthMethod::Keypair) {
        profile.auth.methods.push(AuthMethod::Keypair);
    }

    if let Err(e) = profile.validate() {
        return Err(err_internal(format!(
            "profile rejected after key append: {e}"
        )));
    }

    let uid = chosen.principal_uid;
    let label = chosen.label.clone();
    let key_id = DeviceKeyId::for_pubkey(&normalised_key);
    let activation = PairActivation::new(
        chosen,
        key_id.as_str().to_owned(),
        original_profile,
        profile,
    );
    match store
        .commit_activation(&kernel.profile_cache, &activation)
        .await
    {
        Ok(true) => {},
        Ok(false) => {
            return Ok(err_unauthorized(
                "pair-device token invalid or expired".into(),
            ));
        },
        Err(error) => {
            return Err(err_internal(format!(
                "pair activation commit failed: {error}"
            )));
        },
    }
    let principal = match store
        .finish_activation(
            &activation,
            &kernel.principal_directory,
            &kernel.profile_cache,
            &kernel.capabilities,
        )
        .await
    {
        Ok(principal) => principal,
        Err(error) => return Ok(err_internal(format!("pair activation is pending: {error}"))),
    };

    let fingerprint =
        super::invite_handlers::fingerprint_public_key(&format!("ed25519:{normalised_key}"));
    info!(
        principal = %principal,
        public_key_fingerprint = %fingerprint,
        key_id = %key_id,
        ?label,
        "Layer 6 auth.pair.redeem"
    );

    Ok(AdminResponseBody::PairTokenRedeemed(Box::new(
        PairTokenRedeemed {
            principal,
            principal_uid: Some(uid),
            public_key_fingerprint: fingerprint,
            registration_id,
            key_id: key_id.into_inner(),
        },
    )))
}

/// Use the admitted principal binding for alias-addressed profile access.
fn with_pair_profile<R>(
    kernel: &crate::Kernel,
    authorization: Option<&AuthorizedRequest>,
    requested: &PrincipalId,
    operation: impl FnOnce(&PrincipalId) -> R,
) -> Result<R, String> {
    let Some(authorization) = authorization else {
        return Ok(operation(requested));
    };
    let Some((alias, uid)) = authorization.effect_target.as_ref() else {
        return Err("device request has no authorized target".to_owned());
    };
    let uid = super::super::caller_uid::target(requested, alias, *uid, PartialEq::eq)
        .ok_or_else(|| "device request names a different target".to_owned())?;
    let caller = authorization
        .expected_uid
        .map(|uid| (&authorization.principal, uid));
    kernel
        .principal_directory
        .with_bound_access(caller, (requested, uid), requested, operation)
        .map_err(|_| "device request caller or target changed".to_owned())
}

fn pair_profile_capability(caller: &PrincipalId, target: &PrincipalId) -> &'static str {
    if caller == target {
        "self:auth:pair"
    } else {
        "auth:pair"
    }
}

fn live_profile_authority(
    kernel: &Arc<crate::Kernel>,
    admitted: &AuthorizedRequest,
    target: &PrincipalId,
) -> Result<(), PairIssueError> {
    let caller = &admitted.principal;
    let required_cap = pair_profile_capability(caller, target);
    let (profile, groups, device_scope) =
        current_pair_caller_authority(kernel, caller, Some(admitted), None, required_cap)?;
    let check = CapabilityCheck::new(&profile, &groups, caller.clone());
    let check = match &device_scope {
        Some(scope) => check.with_device_scope(scope),
        None => check,
    };
    check
        .require(required_cap)
        .map_err(|error| PairIssueError::Unauthorized(error.to_string()))
}

/// Recheck caller policy inside the captured principal binding, under the
/// administration lock held by the caller.
fn run_pair_profile_effect<R>(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    principal: &PrincipalId,
    operation: impl FnOnce(&PrincipalId) -> R,
) -> Result<R, PairIssueError> {
    with_pair_profile(kernel, authorization, principal, |target| {
        let Some(admitted) = authorization else {
            return Ok(operation(target));
        };
        super::pair_profile_effect::run(
            target,
            |target| {
                admitted
                    .capability_check()
                    .require(pair_profile_capability(&admitted.principal, target))
                    .map_err(|error| PairIssueError::Unauthorized(error.to_string()))
            },
            |target| live_profile_authority(kernel, admitted, target),
            operation,
        )
    })
    .map_err(PairIssueError::Unauthorized)?
}

/// Revalidate before reading the target device at admission, then retain the
/// selected registration for the later policy and removal checks.
pub(super) async fn capture_revocation(
    kernel: &Arc<crate::Kernel>,
    authorization: &AuthorizedRequest,
    principal: &PrincipalId,
    key_id: &str,
) -> Result<DeviceRevocation, PairIssueError> {
    let key = DeviceKeyId::new(key_id.to_owned()).map_err(PairIssueError::BadInput)?;
    let _guard = kernel.admin_write_lock.lock().await;
    let registered = run_pair_profile_effect(kernel, Some(authorization), principal, |target| {
        let profile = PrincipalProfile::load_required(&kernel.astrid_home, target)
            .map_err(|error| {
                if matches!(&error, ProfileError::Io(io) if io.kind() == std::io::ErrorKind::NotFound) {
                    PairIssueError::BadInput(format!("principal {target} does not exist (no profile.toml)"))
                } else {
                    PairIssueError::Internal(format!("profile load failed: {error}"))
                }
            })?;
        Ok::<_, PairIssueError>(profile.auth.revocation_target(key))
    })??;
    if let Some(registered) = registered {
        return Ok(DeviceRevocation::Registered(registered));
    }
    let uid = authorization
        .effect_target
        .as_ref()
        .map(|(_, uid)| *uid)
        .ok_or_else(|| {
            PairIssueError::Unauthorized("device request has no authorized target".into())
        })?;
    if kernel.principal_store.is_some()
        && let Some(pending) = pair_token_store(kernel)
            .map_err(PairIssueError::Internal)?
            .capture_unpublished_activation(uid, key_id)
            .await
            .map_err(|error| PairIssueError::Internal(error.to_string()))?
    {
        return Ok(DeviceRevocation::Unpublished(pending));
    }
    Err(PairIssueError::BadInput(format!(
        "no paired device with key_id {key_id} on principal {principal}"
    )))
}

/// List the paired devices on `principal`'s profile as fingerprint-level
/// summaries. The raw ed25519 pubkey is never surfaced — only the
/// deterministic `key_id`, label, scope, and pairing timestamp.
///
/// Serialize the read with device and principal lifecycle updates. A missing
/// profile is a not-found error (a phantom principal has no devices to list).
pub(super) async fn pair_device_list(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    principal: &PrincipalId,
    audit: Option<&super::request_authorization::AdminAuthorizationContext<'_>>,
) -> AdminResponseBody {
    let _guard = kernel.admin_write_lock.lock().await;
    let result = run_pair_profile_effect(kernel, authorization, principal, |target| {
        list_profile_devices(kernel, target)
    });
    if let Some(context) = audit {
        super::request_authorization::record_pair_profile_outcome(kernel, context, &result).await;
    }
    result.unwrap_or_else(PairIssueError::into_body)
}

fn list_profile_devices(kernel: &crate::Kernel, principal: &PrincipalId) -> AdminResponseBody {
    let profile_path = kernel.astrid_home.profile_path(principal);
    if !profile_path.exists() {
        return err_bad_input(format!(
            "principal {principal} does not exist (no profile.toml)"
        ));
    }
    let profile = match PrincipalProfile::load_from_path(&profile_path) {
        Ok(p) => p,
        Err(e) => return err_internal(format!("profile load failed: {e}")),
    };
    let devices: Vec<DeviceKeyInfo> = profile
        .auth
        .public_keys
        .iter()
        .map(|k| DeviceKeyInfo {
            key_id: k.key_id.clone(),
            label: k.label.clone(),
            scope: k.scope.clone(),
            created_at: k.created_at,
        })
        .collect();
    info!(
        principal = %principal,
        device_count = devices.len(),
        "Layer 6 auth.pair.list"
    );
    AdminResponseBody::PairDeviceListed(devices)
}

/// Revoke a single paired device by its deterministic `key_id`, removing the
/// matching [`DeviceKey`] from `principal`'s `AuthConfig.public_keys`.
///
/// If the removed key was the last keypair entry, the `AuthMethod::Keypair`
/// method is dropped too (mirrors the add side in redeem). The profile is
/// saved atomically and the profile cache invalidated so the kernel cap-gate
/// fails closed for that key immediately. A `key_id` that matches no device is
/// a not-found error (fail-closed — never a silent success).
pub(super) async fn pair_device_revoke(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    principal: &PrincipalId,
    key_id: &str,
    audit: Option<&super::request_authorization::AdminAuthorizationContext<'_>>,
) -> AdminResponseBody {
    #[cfg(unix)]
    let confirm = confirm_profile_publication;
    #[cfg(not(unix))]
    let confirm = |_: &std::path::Path| Ok(());
    let _guard = kernel.admin_write_lock.lock().await;
    let body =
        revoke_with_publication_barrier(kernel, authorization, principal, key_id, confirm).await;
    if let Some(context) = audit {
        super::request_authorization::record_pair_profile_outcome(kernel, context, &body).await;
    }
    body.unwrap_or_else(PairIssueError::into_body)
}

// The replacement file has already been synced. Unix filesystems also
// require the containing directory to be synced to commit the rename.
#[cfg(unix)]
fn confirm_profile_publication(path: &std::path::Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("profile has no parent"))?;
    std::fs::File::open(parent)?.sync_all()
}

#[cfg(all(test, unix))]
pub(super) async fn revoke_with_failed_directory_sync(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    key_id: &str,
) -> AdminResponseBody {
    let _guard = kernel.admin_write_lock.lock().await;
    revoke_with_publication_barrier(kernel, None, principal, key_id, |path| {
        assert_eq!(path, kernel.astrid_home.profile_path(principal));
        Err(std::io::Error::other("test directory sync failure"))
    })
    .await
    .unwrap_or_else(PairIssueError::into_body)
}

async fn revoke_with_publication_barrier(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    principal: &PrincipalId,
    key_id: &str,
    confirm: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
) -> Result<AdminResponseBody, PairIssueError> {
    let key_id = DeviceKeyId::new(key_id).map_err(PairIssueError::BadInput)?;
    let publication = kernel.profile_cache.lock_pair_publication().await;
    let captured = match authorization {
        Some(authorization) => match authorization.device_revocation.as_ref() {
            Some(DeviceRevocation::Registered(target))
                if target.key().as_str() == key_id.as_str() =>
            {
                Some(target)
            },
            Some(DeviceRevocation::Unpublished(target)) => {
                return cancel_unpublished_pairing(
                    kernel,
                    &publication,
                    authorization,
                    principal,
                    key_id.as_str(),
                    target,
                )
                .await;
            },
            _ => {
                return Err(PairIssueError::Unauthorized(
                    "device request has no matching revocation target".to_owned(),
                ));
            },
        },
        None => None,
    };
    run_pair_profile_effect(kernel, authorization, principal, |_| ())?;
    settle_pair_activation_before_revocation(
        kernel,
        &publication,
        authorization,
        principal,
        key_id.as_str(),
    )
    .await?;
    let fenced = device_fence::before_removal(
        kernel,
        authorization,
        principal,
        &publication,
        &key_id,
        captured,
    )
    .await?;
    let removal = device_fence::remove_after_fences(kernel, authorization, &publication, fenced)?;
    let published = match removal {
        Ok(DeviceRemoval::Removed(removed)) => removed,
        Ok(DeviceRemoval::DeviceMissing) => {
            return Err(PairIssueError::BadInput(format!(
                "no paired device with key_id {key_id} on principal {principal}"
            )));
        },
        Ok(DeviceRemoval::PrincipalMissing) => {
            return Err(PairIssueError::BadInput(format!(
                "principal {principal} does not exist (no profile.toml)"
            )));
        },
        Err(error) => {
            return Err(PairIssueError::Internal(format!(
                "profile update failed: {error}"
            )));
        },
    };
    confirm_device_retirement(kernel, authorization, published, confirm).await
}

async fn confirm_device_retirement(
    kernel: &Arc<crate::Kernel>,
    authorization: Option<&AuthorizedRequest>,
    published: PublishedRemoval<std::path::PathBuf, (PrincipalId, DeviceRevocationTarget)>,
    confirm: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
) -> Result<AdminResponseBody, PairIssueError> {
    let (owner, registration) = published.subject();
    let retired_generation = registration
        .registration()
        .map(|id| uuid::Uuid::from(id).as_u128());
    let receipt = kernel
        .device_sessions
        .retire_registration(owner, registration)
        .await
        .map_err(|error| {
            PairIssueError::Internal(format!(
                "device removed but session retirement failed: {error}"
            ))
        })?;
    let receipt = published
        .confirm_matching(
            receipt,
            |(owner, registration), candidate| {
                candidate.certifies_subject(
                    owner.as_str(),
                    registration.key().as_str(),
                    registration
                        .registration()
                        .map(|id| uuid::Uuid::from(id).as_u128()),
                )
            },
            |path| confirm(path),
        )
        .map_err(|error| match error {
            RemovalConfirmationError::ReceiptMismatch => PairIssueError::Internal(
                "device session retirement returned a different registration".to_owned(),
            ),
            RemovalConfirmationError::Barrier(error) => PairIssueError::Internal(format!(
                "device removed from live profile but persistence is unconfirmed: {error}"
            )),
        })?;

    info!(
        principal = receipt.principal(),
        key_id = receipt.key_id(),
        security_event = true,
        "Layer 6 auth.pair.revoke"
    );

    let retired_calling_device = authorization.is_some_and(|caller| {
        calling_device_matches_revocation(
            caller,
            receipt.principal(),
            receipt.key_id(),
            retired_generation,
        )
    });
    Ok(AdminResponseBody::PairDeviceRevoked {
        key_id: receipt.key_id().to_owned(),
        retired_calling_device,
    })
}

async fn cancel_unpublished_pairing(
    kernel: &Arc<crate::Kernel>,
    publication: &PairProfilePublication<'_>,
    authorization: &AuthorizedRequest,
    principal: &PrincipalId,
    key_id: &str,
    target: &crate::pair_token::PendingPairCancellation,
) -> Result<AdminResponseBody, PairIssueError> {
    if !authorization
        .effect_target
        .as_ref()
        .is_some_and(|(alias, uid)| alias == principal && target.matches(*uid, key_id))
    {
        return Err(PairIssueError::Unauthorized(
            "device request has no matching cancellation target".into(),
        ));
    }
    let registered =
        run_pair_profile_effect(kernel, Some(authorization), principal, |principal| {
            PrincipalProfile::load_required(&kernel.astrid_home, principal)
                .map(|profile| profile.auth.device_by_key_id(key_id).is_some())
        })?
        .map_err(|error| PairIssueError::Internal(error.to_string()))?;
    if registered {
        return Err(PairIssueError::Unauthorized(
            "device was published before cancellation".into(),
        ));
    }
    let cancelled = pair_token_store(kernel)
        .map_err(PairIssueError::Internal)?
        .cancel_unpublished_activation(publication, target)
        .await
        .map_err(|error| PairIssueError::Internal(error.to_string()))?;
    if !cancelled {
        return Err(PairIssueError::BadInput(
            "pending device activation changed before cancellation".into(),
        ));
    }
    Ok(AdminResponseBody::PairDeviceActivationCancelled {
        key_id: key_id.to_owned(),
    })
}

async fn settle_pair_activation_before_revocation(
    kernel: &Arc<crate::Kernel>,
    publication: &PairProfilePublication<'_>,
    authorization: Option<&AuthorizedRequest>,
    principal: &PrincipalId,
    key_id: &str,
) -> Result<(), PairIssueError> {
    // Pairing is available only with a principal store. Without it there
    // cannot be a pending profile publication to settle.
    if kernel.principal_store.is_none() {
        return Ok(());
    }
    let uid = if let Some(authorization) = authorization {
        let Some((target, uid)) = authorization.effect_target.as_ref() else {
            return Err(PairIssueError::Unauthorized(
                "device request has no authorized target".into(),
            ));
        };
        if target != principal {
            return Err(PairIssueError::Unauthorized(
                "device request names a different target".into(),
            ));
        }
        *uid
    } else {
        let Ok(uid) = kernel.principal_directory.bound_uid(principal, None) else {
            return Ok(());
        };
        uid
    };
    pair_token_store(kernel)
        .map_err(PairIssueError::Internal)?
        .reconcile_before_revocation(
            publication,
            uid,
            key_id,
            &kernel.principal_directory,
            &kernel.astrid_home,
        )
        .await
        .map_err(|error| PairIssueError::Internal(error.to_string()))
}

fn calling_device_matches_revocation(
    caller: &AuthorizedRequest,
    retired_principal: &str,
    retired_key: &str,
    retired_generation: Option<u128>,
) -> bool {
    let matches_key = caller
        .device_key_id
        .as_ref()
        .is_some_and(|key| key.as_str() == retired_key);
    super::self_device_revocation::matches_registration(
        caller.principal.as_str() == retired_principal,
        matches_key,
        caller
            .device_registration
            .map(|id| uuid::Uuid::from(id).as_u128()),
        retired_generation,
    )
}

fn err_bad_input(msg: String) -> AdminResponseBody {
    warn!(error = %msg, "pair-device request rejected: bad input");
    AdminResponseBody::Error(msg)
}

fn err_internal(msg: String) -> AdminResponseBody {
    warn!(error = %msg, "pair-device request failed: internal error");
    AdminResponseBody::Error(msg)
}

fn err_unauthorized(msg: String) -> AdminResponseBody {
    warn!(security_event = true, error = %msg, "pair-device request denied");
    AdminResponseBody::Error(msg)
}
