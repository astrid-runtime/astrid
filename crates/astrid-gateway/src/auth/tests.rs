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

pub(crate) fn test_state() -> Arc<GatewayState> {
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
        revoked_at: std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        revoked_key_ids: std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::new(),
        )),
        audit_log: None,
        session_id: None,
        kernel_principal_fences: false,
        kernel_device_fences: false,
        active_registration: None,
        response_authority: None,
        principal_directory: None,
        gateway_route_uuid: uuid::Uuid::new_v4(),
        readiness_probe: None,
        topic_probe: None,
        registry_timeout: None,
    })
}

#[tokio::test]
async fn queued_http_install_rechecks_its_original_verified_bearer() {
    use astrid_core::kernel_api::{CapsuleInstallAuthority, KernelRequest};
    use astrid_events::{AstridEvent, EventBus};

    let mut state = test_state();
    let principal = PrincipalId::new("alice").unwrap();
    let uid = PrincipalUid::from_bytes([19; 32]);
    let directory = astrid_storage::PrincipalDirectory::default();
    directory.register(principal.clone(), uid).unwrap();
    Arc::get_mut(&mut state).unwrap().principal_directory = Some(directory);
    let raw = mint_principal_bearer(&state.signing.signer, &principal, Some(uid), 3600);
    let caller = verify_bearer(&state, &raw).unwrap();
    caller.require_install_identity().unwrap();
    let old = mint_bearer(&state.signing.signer, &principal, 3600);
    assert!(
        verify_bearer(&state, &old)
            .unwrap()
            .require_install_identity()
            .is_err()
    );
    let staged = Arc::new(tempfile::TempDir::new().unwrap());
    let receipt_guard = Arc::downgrade(&staged);
    let staged_path = staged.path().join("fixture.capsule");
    std::fs::write(&staged_path, b"fixture").unwrap();
    let source = staged_path.to_str().unwrap().to_owned();
    let bus = Arc::new(EventBus::new());
    let mut requests = bus.subscribe_topic_as("astrid.v1.request.install_capsule.*", "test");
    let client = crate::bus_kernel::BusKernelClient::new(
        Arc::clone(&bus),
        principal.clone(),
        uuid::Uuid::new_v4(),
    )
    .with_install_authority(&caller, &state, Some(staged));
    let request = tokio::spawn(async move {
        client
            .request(KernelRequest::InstallCapsule {
                source,
                workspace: false,
                target_principal: None,
                provenance: None,
                authority: CapsuleInstallAuthority::default(),
                env: Vec::new(),
                expected_generation: None,
                batch: None,
            })
            .await
    });
    let event = tokio::time::timeout(std::time::Duration::from_secs(3), requests.recv())
        .await
        .unwrap()
        .unwrap();
    let AstridEvent::Ipc { metadata, message } = &*event else {
        panic!("expected an install request")
    };
    assert_eq!(message.request_owner, Some(caller.request_owner));
    let original = metadata.gateway_install_authority(message).unwrap();
    assert!(original.is_live());
    state
        .revoked_at
        .write()
        .unwrap()
        .insert(principal, caller.issued_at_epoch);
    assert!(!original.is_live());

    let fresh = CallerContext {
        issued_at_epoch: caller.issued_at_epoch + 1,
        request_owner: RequestOwnerId::generate(),
        ..caller
    };
    assert!(fresh.install_authority(&state, None).is_live());
    let expired = CallerContext {
        expires_at_epoch: 0,
        ..fresh
    };
    assert!(!expired.install_authority(&state, None).is_live());

    // Keep only the already published event after the HTTP waiter exits.
    drop(original);
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(std::fs::read(&staged_path).unwrap(), b"fixture");
    drop(event);
    drop(requests);
    drop(bus);
    assert!(receipt_guard.upgrade().is_none());
    assert!(!staged_path.exists());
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

#[tokio::test]
async fn refresh_keeps_the_invited_identity_when_an_alias_changes_owners() {
    use tower::ServiceExt;

    let directory = astrid_storage::PrincipalDirectory::default();
    let alias = PrincipalId::new("alice").unwrap();
    let first = PrincipalUid::from_bytes([1; 32]);
    let next = PrincipalUid::from_bytes([2; 32]);
    directory.register(alias.clone(), first).unwrap();
    let mut gateway = test_state();
    let old_token = mint_principal_bearer(&gateway.signing.signer, &alias, Some(first), 600);
    assert!(verify_bearer(&gateway, &old_token).is_err());
    Arc::get_mut(&mut gateway).unwrap().principal_directory = Some(directory.clone());
    assert_eq!(
        verify_bearer(&gateway, &old_token).unwrap().principal_uid,
        Some(first)
    );

    let response = crate::routes::build(Arc::clone(&gateway))
        .oneshot(
            axum::http::Request::post("/api/auth/refresh")
                .header(header::AUTHORIZATION, format!("Bearer {old_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let refreshed = json["session_token"].as_str().unwrap();
    assert_eq!(
        verify_bearer(&gateway, refreshed).unwrap().principal_uid,
        Some(first)
    );

    directory
        .rename(first, &alias, PrincipalId::new("renamed").unwrap())
        .unwrap();
    directory.register(alias.clone(), next).unwrap();
    assert!(verify_bearer(&gateway, &old_token).is_err());
    assert!(verify_bearer(&gateway, refreshed).is_err());
    let new_token = mint_principal_bearer(&gateway.signing.signer, &alias, Some(next), 600);
    assert_eq!(
        verify_bearer(&gateway, &new_token).unwrap().principal_uid,
        Some(next)
    );
}

#[tokio::test]
async fn bearer_rechecks_the_same_device_fence_after_compatibility_rows_reload() {
    use astrid_storage::gateway_fences::{
        device_address, publish_owned_device, record_owned_device_max,
    };

    let state = test_state();
    let store = astrid_storage::MemoryKvStore::new();
    let owner = PrincipalId::new("alice").unwrap();
    let peer = PrincipalId::new("bob").unwrap();
    let fingerprint = "0123456789abcdef";
    let key = DeviceKeyId::new(fingerprint).unwrap();
    let owner_token = mint_legacy_bearer(&state.signing.signer, &owner, Some(fingerprint));
    let peer_token = mint_legacy_bearer(&state.signing.signer, &peer, Some(fingerprint));
    let owner_address = device_address(owner.as_str(), fingerprint);
    let address_token = mint_legacy_bearer(&state.signing.signer, &peer, Some(&owner_address));
    let issued = verify_bearer(&state, &owner_token).unwrap().issued_at_epoch;
    let peer_issued = verify_bearer(&state, &peer_token).unwrap().issued_at_epoch;

    let durable = record_owned_device_max(&store, &owner, &key, issued)
        .await
        .unwrap();
    publish_owned_device(&state.revoked_key_ids, &owner, &key, durable).unwrap();
    publish_owned_device(
        &state.revoked_key_ids,
        &owner,
        &key,
        durable.checked_sub(1).unwrap(),
    )
    .unwrap();
    assert!(verify_bearer(&state, &owner_token).is_err());
    assert!(verify_bearer(&state, &peer_token).is_ok());
    assert!(verify_bearer(&state, &address_token).is_ok());

    let (_, recovered) = crate::revocations::load_from_store(&store).await.unwrap();
    let mut fresh = test_state();
    Arc::get_mut(&mut fresh).unwrap().signing = SigningMaterial {
        signer: state.signing.signer.clone(),
        verifier: state.signing.verifier,
    };
    crate::revocations::fences::publish(&mut fresh.revoked_key_ids.write().unwrap(), recovered);
    assert!(verify_bearer(&fresh, &owner_token).is_err());
    assert!(verify_bearer(&fresh, &peer_token).is_ok());
    assert!(verify_bearer(&fresh, &address_token).is_ok());

    crate::revocations::record_device_max(&store, fingerprint, peer_issued)
        .await
        .unwrap();
    let (_, recovered) = crate::revocations::load_from_store(&store).await.unwrap();
    crate::revocations::fences::publish(&mut fresh.revoked_key_ids.write().unwrap(), recovered);
    assert!(verify_bearer(&fresh, &peer_token).is_err());
    assert!(verify_bearer(&fresh, &address_token).is_ok());
}

#[test]
fn registered_bearer_uses_current_registration_without_audit_events() {
    let mut state = test_state();
    let principal = PrincipalId::new("paired").unwrap();
    let key = "0123456789abcdef";
    let first: DeviceRegistrationId = uuid::Uuid::new_v4().to_string().parse().unwrap();
    let next: DeviceRegistrationId = uuid::Uuid::new_v4().to_string().parse().unwrap();
    let current = Arc::new(std::sync::RwLock::new(first));
    let observed = Arc::clone(&current);
    let owner = principal.clone();
    Arc::get_mut(&mut state).unwrap().active_registration = Some(Arc::new(move |p, k, id| {
        p == &owner && k == key && id == *observed.read().unwrap()
    }));
    let old_token = mint_device_bearer(&state.signing.signer, &principal, key, Some(first), 600);
    let replacement = mint_device_bearer(&state.signing.signer, &principal, key, Some(next), 600);
    let admitted = verify_bearer(&state, &old_token).unwrap();
    assert!(verify_bearer(&state, &replacement).is_err());
    *current.write().unwrap() = next;
    assert!(verify_bearer(&state, &old_token).is_err());
    assert!(admitted.check_lifetime(&state).is_err());
    assert!(verify_bearer(&state, &replacement).is_ok());
}

#[tokio::test]
async fn http_refresh_preserves_the_signed_device_registration() {
    use tower::ServiceExt;
    let state = test_state();
    let principal = PrincipalId::new("paired").unwrap();
    let key = "0123456789abcdef";
    let generation: DeviceRegistrationId = uuid::Uuid::new_v4().to_string().parse().unwrap();
    for registration in [Some(generation), None] {
        let token = mint_device_bearer(&state.signing.signer, &principal, key, registration, 600);
        let original = verify_bearer(&state, &token).unwrap();
        assert_eq!(original.registration_id, registration);
        let response = crate::routes::build(state.clone())
            .oneshot(
                axum::http::Request::post("/api/auth/refresh")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let refreshed = verify_bearer(&state, reply["session_token"].as_str().unwrap()).unwrap();
        assert_eq!(refreshed.registration_id, registration);
        assert_eq!(refreshed.principal, principal);
        assert_eq!(refreshed.device_key_id.as_deref(), Some(key));
        assert_ne!(refreshed.request_owner, original.request_owner);
    }
}

#[test]
fn previous_registered_bearer_preserves_registration_and_request_owner() {
    let mut state = test_state();
    let principal = PrincipalId::new("paired").unwrap();
    let key = "0123456789abcdef";
    let registration: DeviceRegistrationId = uuid::Uuid::new_v4().to_string().parse().unwrap();
    let owner = RequestOwnerId::generate();
    let issued = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires = issued + 600;
    let message = format!("{principal}:{issued}:{expires}:{key}:{registration}:{owner}");
    let signature = hex::encode(state.signing.signer.sign(message.as_bytes()).to_bytes());
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let claims = [
        principal.to_string(),
        issued.to_string(),
        expires.to_string(),
        key.to_owned(),
    ]
    .map(|claim| engine.encode(claim));
    let claims = claims.join(".");
    let token = format!("{claims}.{registration}.{owner}.{signature}");
    let caller = verify_bearer(&state, &token).unwrap();
    assert_eq!(caller.registration_id, Some(registration));
    assert_eq!(caller.request_owner, owner);
    assert!(
        verify_bearer(
            &state,
            &format!("{claims}.{owner}.{registration}.{signature}")
        )
        .is_err()
    );

    Arc::get_mut(&mut state).unwrap().active_registration =
        Some(Arc::new(move |_, _, id| id != registration));
    assert!(verify_bearer(&state, &token).is_err());
}

#[tokio::test]
async fn refreshing_paired_bearer_keeps_uid_and_registration_across_alias_reuse() {
    use tower::ServiceExt;

    let alias = PrincipalId::new("paired-owner").unwrap();
    let uid = PrincipalUid::from_bytes([1; 32]);
    let registration = uuid::Uuid::new_v4().to_string().parse().unwrap();
    let directory = astrid_storage::PrincipalDirectory::default();
    directory.register(alias.clone(), uid).unwrap();
    let mut state = test_state();
    Arc::get_mut(&mut state).unwrap().principal_directory = Some(directory.clone());
    let token = mint_bound_device_bearer(
        &state.signing.signer,
        &alias,
        "0123456789abcdef",
        Some(registration),
        Some(uid),
        600,
    );
    assert_eq!(token.split('.').count(), 8);
    let response = crate::routes::build(Arc::clone(&state))
        .oneshot(
            axum::http::Request::post("/api/auth/refresh")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let refreshed = payload["session_token"].as_str().unwrap();
    let caller = verify_bearer(&state, refreshed).unwrap();
    assert_eq!(caller.principal_uid, Some(uid));
    assert_eq!(caller.registration_id, Some(registration));

    directory
        .rename(uid, &alias, PrincipalId::new("previous-owner").unwrap())
        .unwrap();
    directory
        .register(alias, PrincipalUid::from_bytes([2; 32]))
        .unwrap();
    assert!(verify_bearer(&state, &token).is_err());
    assert!(verify_bearer(&state, refreshed).is_err());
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
    let mut guarded = guard_event_stream(body, caller, Arc::clone(&state), Some(wake.subscribe()))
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
    let mut guarded = guard_event_stream(body, caller, Arc::clone(&state), Some(wake.subscribe()))
        .into_data_stream();
    let mut next = std::pin::pin!(guarded.next());
    assert!(futures::poll!(next.as_mut()).is_pending());

    state
        .revoked_key_ids
        .write()
        .expect("revocation map")
        .insert(
            astrid_storage::gateway_fences::device_address(owner.as_str(), "other-device"),
            issued,
        );
    wake.published();
    assert!(futures::poll!(next.as_mut()).is_pending());

    state
        .revoked_key_ids
        .write()
        .expect("revocation map")
        .insert(
            astrid_storage::gateway_fences::device_address(owner.as_str(), "device-pending"),
            issued,
        );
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
