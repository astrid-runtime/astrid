//! Regression tests for revocation durability.
//!
//! A successful delete must remain an authentication fence after a gateway
//! restart.  These tests inject a KV CAS failure while the audit watcher
//! handles the delete, then hydrate a fresh gateway from the same backend.
//! The durable path falls back to a maximum-epoch tombstone, so the same
//! backend can hydrate a fresh gateway without resurrecting the bearer. A
//! dual write failure is covered separately: the live process is fenced, but
//! an empty healthy backend cannot reconstruct that in-memory-only fence.
//!
//! Device fences are scoped to the owning principal when the revoke names one
//! unambiguous owner. Revoking Alice's key id must leave Bob's bearer for that
//! same key id valid, live and after hydration. A raw legacy `device/{key_id}`
//! row, including one written because the owner could not be determined, still
//! rejects every principal.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use astrid_core::PrincipalId;
use astrid_events::{AstridEvent, EventBus, EventMetadata};
use astrid_gateway::GatewayConfig;
use astrid_gateway::auth::{mint_bearer, mint_bearer_scoped, verify_bearer};
use astrid_gateway::error::GatewayError;
use astrid_gateway::routes;
use astrid_gateway::routes::distribution::{DistributionInfo, OnboardingFields};
use astrid_gateway::state::{GatewayState, SigningMaterial};
use astrid_storage::{KvStore, MemoryKvStore, StorageError, StorageResult};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::IntoResponse;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use tower::ServiceExt;

/// A durable backend whose write and read paths can be failed independently.
/// Revocation writes use CAS/max semantics, so failing only CAS exercises the
/// fallback tombstone path while leaving hydration reads available. Failing
/// both writes exercises the boundary where only the live process can retain
/// a fail-closed fence; failing reads then proves startup aborts closed.
#[derive(Debug, Default)]
struct FailingCasStore {
    inner: MemoryKvStore,
    fail_cas: AtomicBool,
    fail_set: AtomicBool,
    fail_reads: AtomicBool,
    hydration_gate: Option<Arc<StorageGate>>,
    write_gate: Option<Arc<StorageGate>>,
}

#[derive(Debug, Default)]
struct StorageGate {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait]
impl KvStore for FailingCasStore {
    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(StorageError::Connection(
                "injected revocation read failure".to_owned(),
            ));
        }
        self.inner.get(namespace, key).await
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        if self.fail_set.load(Ordering::Acquire) {
            return Err(StorageError::Internal(
                "injected revocation set failure".to_owned(),
            ));
        }
        self.inner.set(namespace, key, value).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.delete(namespace, key).await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.exists(namespace, key).await
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        if let Some(gate) = &self.hydration_gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(StorageError::Connection(
                "injected revocation list failure".to_owned(),
            ));
        }
        self.inner.list_keys(namespace).await
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        if let Some(gate) = &self.write_gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        if self.fail_cas.load(Ordering::Acquire) {
            return Err(StorageError::Internal(
                "injected revocation CAS failure".to_owned(),
            ));
        }
        self.inner
            .compare_and_swap(namespace, key, expected, new)
            .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        self.inner.clear_namespace(namespace).await
    }
}

fn state_with(
    signing: SigningMaterial,
    store: Arc<dyn KvStore>,
    revoked_at: Arc<RwLock<HashMap<PrincipalId, u64>>>,
    revoked_key_ids: Arc<RwLock<HashMap<String, u64>>>,
) -> Arc<GatewayState> {
    Arc::new(GatewayState {
        config: GatewayConfig::default(),
        storage_kv: Some(store),
        signing,
        distribution: Arc::new(DistributionInfo::single_tenant()),
        onboarding: Arc::new(OnboardingFields::default()),
        redeem_limiter: tokio::sync::Mutex::default(),
        metrics_handle: astrid_gateway::metrics::install_recorder().expect("recorder"),
        event_bus: None,
        revoked_at,
        revoked_key_ids,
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

fn clone_signing(signing: &SigningMaterial) -> SigningMaterial {
    SigningMaterial {
        signer: signing.signer.clone(),
        verifier: signing.verifier,
    }
}

fn scoped_bearer_at(
    signer: &SigningKey,
    principal: &PrincipalId,
    key_id: &str,
    issued_at_epoch: u64,
    lifetime_secs: u64,
) -> String {
    let expires_at_epoch = issued_at_epoch.saturating_add(lifetime_secs);
    let message = format!("{principal}:{issued_at_epoch}:{expires_at_epoch}:{key_id}");
    let signature = signer.sign(message.as_bytes());
    let principal_segment =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(principal.as_str());
    let issued_segment =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(issued_at_epoch.to_string());
    let expires_segment =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(expires_at_epoch.to_string());
    let key_segment = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_id);
    format!(
        "{principal_segment}.{issued_segment}.{expires_segment}.{key_segment}.{}",
        hex::encode(signature.to_bytes())
    )
}

fn publish_audit(bus: &EventBus, value: serde_json::Value) {
    let message = astrid_events::ipc::IpcMessage::new(
        astrid_events::ipc::Topic::from_raw(astrid_gateway::routes::events::AUDIT_TOPIC),
        astrid_events::ipc::IpcPayload::RawJson(value),
        uuid::Uuid::nil(),
    )
    .with_principal("admin".to_owned());
    let _ = bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("revocation-red-test"),
        message,
    });
}

async fn assert_refresh_is_unauthorized(state: Arc<GatewayState>, bearer: &str) {
    let router = routes::build(state);
    let request = Request::builder()
        .method("POST")
        .uri("/api/auth/refresh")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .expect("refresh request");
    let response = router.oneshot(request).await.expect("refresh response");
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "a bearer revoked before restart must not refresh after hydration"
    );
}

async fn assert_auth_me_status(state: Arc<GatewayState>, bearer: &str, expected: StatusCode) {
    let router = routes::build(state);
    let request = Request::builder()
        .method("GET")
        .uri("/api/auth/me")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .expect("auth/me request");
    let response = router.oneshot(request).await.expect("auth/me response");
    assert_eq!(
        response.status(),
        expected,
        "GET /api/auth/me should expose the revocation fence"
    );
}

fn fresh_state(signing: &SigningMaterial, store: &Arc<FailingCasStore>) -> Arc<GatewayState> {
    let store: Arc<dyn KvStore> = Arc::<FailingCasStore>::clone(store);
    state_with(
        clone_signing(signing),
        store,
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(HashMap::new())),
    )
}

fn owner_epoch(state: &GatewayState, owner: &PrincipalId, key_id: &str) -> Option<u64> {
    state
        .revoked_key_ids
        .read()
        .expect("device map")
        .get(&astrid_storage::gateway_fences::device_address(
            owner.as_str(),
            key_id,
        ))
        .copied()
}

fn legacy_epoch(state: &GatewayState, key_id: &str) -> Option<u64> {
    state
        .revoked_key_ids
        .read()
        .expect("legacy device map")
        .get(key_id)
        .copied()
}

struct LoadedRevocations {
    principals: HashMap<PrincipalId, u64>,
    legacy_devices: HashMap<String, u64>,
    owner_devices: HashMap<PrincipalId, HashMap<String, u64>>,
}

async fn loaded(store: &FailingCasStore) -> LoadedRevocations {
    let (principals, devices) = astrid_gateway::revocations::load_from_store(store)
        .await
        .expect("read revocation namespace");
    let mut loaded = LoadedRevocations {
        principals,
        legacy_devices: HashMap::new(),
        owner_devices: HashMap::new(),
    };
    for (address, epoch) in devices {
        if let Some((owner, key)) = address
            .strip_prefix(astrid_storage::gateway_fences::DEVICE_OWNER_PREFIX)
            .and_then(|rest| rest.split_once('/'))
        {
            loaded
                .owner_devices
                .entry(PrincipalId::new(owner).unwrap())
                .or_default()
                .insert(key.to_owned(), epoch);
        } else {
            loaded.legacy_devices.insert(address, epoch);
        }
    }
    loaded
}

fn production_pair_revoke_audit(
    caller: &str,
    target_principal: Option<&str>,
    embedded_principal: Option<&str>,
    key_id: &str,
    ts_epoch: u64,
) -> serde_json::Value {
    let mut params = serde_json::to_value(
        astrid_core::kernel_api::AdminRequestKind::PairDeviceRevoke {
            principal: PrincipalId::new("placeholder").expect("placeholder principal"),
            key_id: key_id.to_owned(),
        },
    )
    .expect("serialize PairDeviceRevoke the way sanitize_admin_audit_params does");
    let sanitized = params
        .get_mut("params")
        .and_then(|params| params.as_object_mut())
        .expect("sanitized PairDeviceRevoke is {method, params}");
    match embedded_principal {
        Some(owner) => {
            sanitized.insert(
                "principal".to_owned(),
                serde_json::Value::String(owner.to_owned()),
            );
        },
        None => {
            sanitized.remove("principal");
        },
    }
    serde_json::json!({
        "ts_epoch": ts_epoch,
        "method": "admin.auth.pair.revoke",
        "required_capability": "auth:pair",
        "principal": caller,
        "device_key_id": serde_json::Value::Null,
        "target_principal": target_principal,
        "params": params,
        "outcome": "success",
    })
}

async fn wait_until(mut ready: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if ready() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    ready()
}

fn recent_fence() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs()
        .saturating_sub(10)
}

fn persisted_owner_epoch(
    loaded: &LoadedRevocations,
    owner: &PrincipalId,
    key_id: &str,
) -> Option<u64> {
    loaded
        .owner_devices
        .get(owner)
        .and_then(|devices| devices.get(key_id).copied())
}

struct ScopedTrio {
    fence: u64,
    old_bearer: String,
    refreshed_bearer: String,
    newer_bearer: String,
    other_owner_bearer: String,
}

fn scoped_trio(
    signer: &SigningKey,
    owner: &PrincipalId,
    other: &PrincipalId,
    key_id: &str,
) -> ScopedTrio {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs();
    let fence = now.saturating_sub(1);
    ScopedTrio {
        fence,
        old_bearer: scoped_bearer_at(signer, owner, key_id, fence.saturating_sub(1), 3600),
        refreshed_bearer: scoped_bearer_at(signer, owner, key_id, fence, 3600),
        newer_bearer: scoped_bearer_at(signer, owner, key_id, fence.saturating_add(1), 3600),
        other_owner_bearer: scoped_bearer_at(signer, other, key_id, fence.saturating_sub(1), 3600),
    }
}

#[tokio::test]
async fn principal_delete_cas_failure_does_not_resurrect_bearer_after_restart() {
    let store = Arc::new(FailingCasStore::default());
    store.fail_cas.store(true, Ordering::Release);
    let signing = SigningMaterial::fresh();
    let principal = PrincipalId::new("alice").expect("principal");
    let first = state_with(
        clone_signing(&signing),
        store.clone(),
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(HashMap::new())),
    );
    let bearer = mint_bearer(&signing.signer, &principal, 3600);
    let issued_at = verify_bearer(&first, &bearer)
        .expect("bearer is valid before deletion")
        .issued_at_epoch;

    let bus = Arc::new(EventBus::new());
    astrid_gateway::revocations::spawn_watcher(
        Arc::clone(&bus),
        Arc::clone(&first.revoked_at),
        Some(Arc::clone(&store) as Arc<dyn KvStore>),
    );
    tokio::task::yield_now().await;
    publish_audit(
        &bus,
        serde_json::json!({
            "ts_epoch": issued_at.saturating_add(1),
            "method": "admin.agent.delete",
            "target_principal": principal.as_str(),
            "outcome": "success",
        }),
    );

    for _ in 0..100 {
        if first
            .revoked_at
            .read()
            .expect("revocation map")
            .contains_key(&principal)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        verify_bearer(&first, &bearer).is_err(),
        "live in-memory revocation should reject the old bearer even while KV is failing"
    );
    let persisted = loaded(&store).await;
    assert_eq!(
        persisted.principals.get(&principal),
        Some(&u64::MAX),
        "CAS failure must persist a fail-closed principal tombstone"
    );

    // Simulate a fresh gateway process: no in-memory map is carried across,
    // and hydration is the only source of the revocation fence.
    let restarted = state_with(
        clone_signing(&signing),
        store.clone(),
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(HashMap::new())),
    );
    restarted
        .hydrate_revocations()
        .await
        .expect("restart hydration");
    assert!(
        verify_bearer(&restarted, &bearer).is_err(),
        "principal deletion must remain durable when the watcher CAS fails"
    );
    let peer = PrincipalId::new("alice-2").unwrap();
    let peer_token = mint_bearer(&signing.signer, &peer, 3600);
    assert_auth_me_status(Arc::clone(&restarted), &peer_token, StatusCode::OK).await;

    // A malformed second principal key must abort the entire reload. Keep
    // the serving fence even if its backing value had changed before reload.
    store
        .inner
        .set(
            astrid_gateway::revocations::REVOCATION_NAMESPACE,
            "principal/alice",
            0_u64.to_le_bytes().to_vec(),
        )
        .await
        .unwrap();
    store
        .inner
        .set(
            astrid_gateway::revocations::REVOCATION_NAMESPACE,
            "principal/alice/2",
            u64::MAX.to_le_bytes().to_vec(),
        )
        .await
        .unwrap();
    assert!(restarted.hydrate_revocations().await.is_err());
    assert_eq!(
        restarted.revoked_at.read().unwrap().get(&principal),
        Some(&u64::MAX)
    );
    assert_auth_me_status(Arc::clone(&restarted), &peer_token, StatusCode::OK).await;
    assert_refresh_is_unauthorized(restarted, &bearer).await;
}

#[tokio::test]
async fn http_revoke_204_linearizes_before_watcher() {
    let store = Arc::new(FailingCasStore::default());
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let first = fresh_state(&signing, &store);
    let bearers = scoped_trio(&signing.signer, &alice, &bob, key_id);
    assert!(verify_bearer(&first, &bearers.old_bearer).is_ok());
    assert!(verify_bearer(&first, &bearers.refreshed_bearer).is_ok());
    assert!(verify_bearer(&first, &bearers.other_owner_bearer).is_ok());

    // The HTTP acknowledgement publishes the owner fence before it resolves.
    // No audit event and no watcher are running.
    let published = astrid_gateway::routes::principals::acknowledge_owner_device_revocation(
        first.as_ref(),
        &alice,
        key_id,
        bearers.fence,
    )
    .await
    .expect("device revocation fence persists");
    assert_eq!(published, StatusCode::NO_CONTENT);
    assert_eq!(owner_epoch(&first, &alice, key_id), Some(bearers.fence));
    assert_eq!(owner_epoch(&first, &bob, key_id), None);
    assert_eq!(legacy_epoch(&first, key_id), None);
    assert!(verify_bearer(&first, &bearers.old_bearer).is_err());
    assert!(verify_bearer(&first, &bearers.refreshed_bearer).is_err());
    assert!(verify_bearer(&first, &bearers.newer_bearer).is_ok());
    assert!(verify_bearer(&first, &bearers.other_owner_bearer).is_ok());
    assert_auth_me_status(
        Arc::clone(&first),
        &bearers.old_bearer,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    assert_auth_me_status(
        Arc::clone(&first),
        &bearers.other_owner_bearer,
        StatusCode::OK,
    )
    .await;
    assert_refresh_is_unauthorized(Arc::clone(&first), &bearers.old_bearer).await;

    let persisted = loaded(&store).await;
    assert_eq!(
        persisted_owner_epoch(&persisted, &alice, key_id),
        Some(bearers.fence)
    );
    assert!(!persisted.legacy_devices.contains_key(key_id));
    assert!(!persisted.owner_devices.contains_key(&bob));

    let restarted = fresh_state(&signing, &store);
    restarted
        .hydrate_revocations()
        .await
        .expect("restart hydration");
    assert!(verify_bearer(&restarted, &bearers.old_bearer).is_err());
    assert!(verify_bearer(&restarted, &bearers.refreshed_bearer).is_err());
    assert!(verify_bearer(&restarted, &bearers.newer_bearer).is_ok());
    assert!(verify_bearer(&restarted, &bearers.other_owner_bearer).is_ok());
    assert_eq!(legacy_epoch(&restarted, key_id), None);
    assert_auth_me_status(
        Arc::clone(&restarted),
        &bearers.other_owner_bearer,
        StatusCode::OK,
    )
    .await;
    assert_refresh_is_unauthorized(restarted, &bearers.refreshed_bearer).await;
}

#[tokio::test]
async fn http_revoke_persist_failure_is_not_204_and_stays_fail_closed() {
    let store = Arc::new(FailingCasStore::default());
    store.fail_cas.store(true, Ordering::Release);
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let first = fresh_state(&signing, &store);
    let bearers = scoped_trio(&signing.signer, &alice, &bob, key_id);
    assert!(verify_bearer(&first, &bearers.newer_bearer).is_ok());
    assert!(verify_bearer(&first, &bearers.other_owner_bearer).is_ok());

    let result = astrid_gateway::routes::principals::acknowledge_owner_device_revocation(
        first.as_ref(),
        &alice,
        key_id,
        bearers.fence,
    )
    .await;
    let error = result.expect_err("CAS failure must prevent a 204 acknowledgement");
    assert!(matches!(&error, GatewayError::Internal(_)));
    assert_eq!(
        error.into_response().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(owner_epoch(&first, &alice, key_id), Some(u64::MAX));
    assert_eq!(owner_epoch(&first, &bob, key_id), None);
    assert_eq!(legacy_epoch(&first, key_id), None);
    assert!(verify_bearer(&first, &bearers.newer_bearer).is_err());
    assert!(verify_bearer(&first, &bearers.other_owner_bearer).is_ok());
    assert_auth_me_status(
        Arc::clone(&first),
        &bearers.other_owner_bearer,
        StatusCode::OK,
    )
    .await;

    let persisted = loaded(&store).await;
    assert_eq!(
        persisted_owner_epoch(&persisted, &alice, key_id),
        Some(u64::MAX)
    );
    assert!(!persisted.legacy_devices.contains_key(key_id));
    assert!(!persisted.owner_devices.contains_key(&bob));

    let restarted = fresh_state(&signing, &store);
    restarted
        .hydrate_revocations()
        .await
        .expect("restart hydration");
    assert!(verify_bearer(&restarted, &bearers.newer_bearer).is_err());
    assert!(verify_bearer(&restarted, &bearers.other_owner_bearer).is_ok());
    assert_eq!(legacy_epoch(&restarted, key_id), None);
    assert_auth_me_status(restarted, &bearers.other_owner_bearer, StatusCode::OK).await;
}

#[tokio::test]
async fn http_revoke_double_persist_failure_aborts_restart_hydration() {
    let store = Arc::new(FailingCasStore::default());
    store.fail_cas.store(true, Ordering::Release);
    store.fail_set.store(true, Ordering::Release);
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let first = fresh_state(&signing, &store);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs();
    let alice_bearer =
        scoped_bearer_at(&signing.signer, &alice, key_id, now.saturating_sub(1), 3600);
    let bob_bearer = scoped_bearer_at(&signing.signer, &bob, key_id, now.saturating_sub(1), 3600);
    assert!(verify_bearer(&first, &alice_bearer).is_ok());
    assert!(verify_bearer(&first, &bob_bearer).is_ok());

    let result = astrid_gateway::routes::principals::acknowledge_owner_device_revocation(
        first.as_ref(),
        &alice,
        key_id,
        1_700_000_500,
    )
    .await;
    let error = result.expect_err("dual persistence failure must prevent 204");
    assert!(matches!(&error, GatewayError::Internal(_)));
    assert_eq!(
        error.into_response().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        owner_epoch(&first, &alice, key_id),
        Some(u64::MAX),
        "dual persistence failure must install a live owner-scoped fence"
    );
    assert_eq!(owner_epoch(&first, &bob, key_id), None);
    assert_eq!(legacy_epoch(&first, key_id), None);
    assert!(verify_bearer(&first, &alice_bearer).is_err());
    assert!(
        verify_bearer(&first, &bob_bearer).is_ok(),
        "a live MAX tombstone for Alice must not fence Bob"
    );

    let persisted = loaded(&store).await;
    assert_eq!(persisted_owner_epoch(&persisted, &alice, key_id), None);
    assert!(!persisted.legacy_devices.contains_key(key_id));
    assert!(persisted.owner_devices.is_empty());

    store.fail_reads.store(true, Ordering::Release);
    let restarted = fresh_state(&signing, &store);
    assert!(
        restarted.hydrate_revocations().await.is_err(),
        "restart hydration must abort when revocation KV reads fail"
    );
    assert!(
        restarted
            .revoked_key_ids
            .read()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with(astrid_storage::gateway_fences::DEVICE_OWNER_PREFIX))
    );
    assert!(
        restarted
            .revoked_key_ids
            .read()
            .expect("fresh legacy map")
            .is_empty(),
        "restart evidence must come from hydration, not the first process map"
    );
}

#[tokio::test]
async fn device_delete_cas_failure_does_not_resurrect_scoped_bearer_after_restart() {
    let store = Arc::new(FailingCasStore::default());
    store.fail_cas.store(true, Ordering::Release);
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let first = fresh_state(&signing, &store);
    let bearer = mint_bearer_scoped(&signing.signer, &alice, key_id, 3600);
    let issued_at = verify_bearer(&first, &bearer)
        .expect("scoped bearer is valid before deletion")
        .issued_at_epoch;
    let bob_bearer = scoped_bearer_at(&signing.signer, &bob, key_id, issued_at, 3600);
    let newer_alice = scoped_bearer_at(
        &signing.signer,
        &alice,
        key_id,
        issued_at.saturating_add(10),
        3600,
    );
    assert!(verify_bearer(&first, &bob_bearer).is_ok());
    assert!(verify_bearer(&first, &newer_alice).is_ok());

    let bus = Arc::new(EventBus::new());
    astrid_gateway::revocations::spawn_key_revocation_watcher(
        Arc::clone(&bus),
        Arc::clone(&first.revoked_key_ids),
        Some(Arc::clone(&store) as Arc<dyn KvStore>),
    );
    tokio::task::yield_now().await;
    publish_audit(
        &bus,
        serde_json::json!({
            "ts_epoch": issued_at.saturating_add(1),
            "method": "admin.auth.pair.revoke",
            "outcome": "success",
            "principal": "admin",
            "target_principal": alice.as_str(),
            "params": { "params": { "key_id": key_id } },
        }),
    );

    for _ in 0..100 {
        if owner_epoch(&first, &alice, key_id).is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        owner_epoch(&first, &alice, key_id),
        Some(u64::MAX),
        "CAS failure must publish an owner-scoped live tombstone"
    );
    assert_eq!(legacy_epoch(&first, key_id), None);
    assert!(verify_bearer(&first, &bearer).is_err());
    assert!(
        verify_bearer(&first, &newer_alice).is_err(),
        "a MAX tombstone rejects a newer bearer for the revoked owner"
    );
    assert!(
        verify_bearer(&first, &bob_bearer).is_ok(),
        "Bob's bearer minted at Alice's iat must survive Alice's fence"
    );
    let persisted = loaded(&store).await;
    assert_eq!(
        persisted_owner_epoch(&persisted, &alice, key_id),
        Some(u64::MAX)
    );
    assert!(!persisted.legacy_devices.contains_key(key_id));
    assert!(!persisted.owner_devices.contains_key(&bob));

    let restarted = fresh_state(&signing, &store);
    restarted
        .hydrate_revocations()
        .await
        .expect("restart hydration");
    assert!(verify_bearer(&restarted, &bearer).is_err());
    assert!(verify_bearer(&restarted, &newer_alice).is_err());
    assert!(verify_bearer(&restarted, &bob_bearer).is_ok());
    assert_eq!(legacy_epoch(&restarted, key_id), None);
    assert_refresh_is_unauthorized(restarted, &bearer).await;
}

#[tokio::test]
async fn prebound_startup_keeps_events_received_during_hydration() {
    let gate = Arc::new(StorageGate::default());
    let write = Arc::new(StorageGate::default());
    let store = Arc::new(FailingCasStore {
        hydration_gate: Some(Arc::clone(&gate)),
        write_gate: Some(Arc::clone(&write)),
        ..Default::default()
    });
    let bus = Arc::new(EventBus::new());
    let mut state = state_with(
        SigningMaterial::fresh(),
        store,
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(HashMap::new())),
    );
    Arc::get_mut(&mut state).unwrap().event_bus = Some(Arc::clone(&bus));
    let principal = PrincipalId::new("startup-observed-owner").unwrap();
    let bearer = mint_bearer(&state.signing.signer, &principal, 3600);
    let issued = verify_bearer(&state, &bearer).unwrap().issued_at_epoch;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (shutdown, stopped) = tokio::sync::oneshot::channel();
    let mut startup = std::pin::pin!(astrid_gateway::run_with_registration_probe_on_listener(
        Arc::clone(&state),
        listener,
        async {
            let _ = stopped.await;
        },
        |_, _, _| false,
    ));

    tokio::select! {
        result = &mut startup => panic!("startup finished before hydration: {result:?}"),
        entered = tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.notified()) =>
            entered.expect("startup must reach the snapshot read"),
    }
    publish_audit(
        &bus,
        serde_json::json!({
            "ts_epoch": issued,
            "method": "admin.agent.delete",
            "target_principal": principal.as_str(),
            "outcome": "success",
        }),
    );
    assert!(verify_bearer(&state, &bearer).is_ok());
    gate.release.notify_one();

    tokio::select! {
        result = &mut startup => panic!("serving stopped before observing the buffered event: {result:?}"),
        result = tokio::time::timeout(std::time::Duration::from_secs(5), write.entered.notified()) =>
            result.expect("the original observer must retain the event during hydration"),
    }
    shutdown.send(()).unwrap();
    assert!(
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(startup.as_mut().poll(cx).is_pending())
        })
        .await
    );
    write.release.notify_one();
    startup.await.unwrap();
    assert!(
        verify_bearer(&state, &bearer).is_err(),
        "shutdown must wait for the admitted fence"
    );
    assert_eq!(
        bus.publish(AstridEvent::Custom {
            metadata: EventMetadata::new("listener-stop-test"),
            name: "test.listener-stopped".into(),
            data: serde_json::Value::Null,
        }),
        0,
        "shutdown must release both receiver subscriptions",
    );
}

#[tokio::test]
async fn dropped_hosted_startup_keeps_the_hydration_permit() {
    let gate = Arc::new(StorageGate::default());
    let store = Arc::new(FailingCasStore {
        hydration_gate: Some(Arc::clone(&gate)),
        ..Default::default()
    });
    let principal = PrincipalId::new("hosted-hydration-owner").unwrap();
    let state = state_with(
        SigningMaterial::fresh(),
        store.clone(),
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(HashMap::new())),
    );
    let bearer = mint_bearer(&state.signing.signer, &principal, 3600);
    let issued = verify_bearer(&state, &bearer).unwrap().issued_at_epoch;
    astrid_gateway::revocations::record_principal_max(&*store, &principal, issued)
        .await
        .unwrap();

    let (permit, mut released) = tokio::sync::watch::channel(());
    let permit = std::sync::Mutex::new(Some(permit));
    let admission: astrid_gateway::revocations::RevocationWorkAdmission = Arc::new(move || {
        permit
            .lock()
            .unwrap()
            .take()
            .map(|permit| Box::new(permit) as Box<dyn Send>)
    });
    let mut startup = Box::pin(astrid_gateway::run_with_host_revocation_admission(
        Arc::clone(&state),
        std::future::pending(),
        std::path::PathBuf::new(),
        astrid_core::dirs::WorkspaceLayout::default(),
        |_, _, _| false,
        admission,
    ));
    tokio::select! {
        result = &mut startup => panic!("startup finished before hydration: {result:?}"),
        entered = tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.notified()) =>
            entered.expect("hosted startup must reach the snapshot read"),
    }
    drop(startup);
    assert!(
        released.has_changed().is_ok(),
        "the storage task must still own its permit"
    );
    assert!(verify_bearer(&state, &bearer).is_ok());
    gate.release.notify_one();

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), released.changed())
        .await
        .expect("the hydration permit must be released after publication");
    assert!(result.is_err(), "permit sender must have been dropped");
    assert!(verify_bearer(&state, &bearer).is_err());
}

#[tokio::test]
async fn invalid_recovered_fence_refuses_all_gateway_startup_paths() {
    let store = Arc::new(FailingCasStore::default());
    store
        .inner
        .set(
            astrid_gateway::revocations::REVOCATION_NAMESPACE,
            "principal/alice",
            vec![1],
        )
        .await
        .unwrap();
    let mut state = state_with(
        SigningMaterial::fresh(),
        store,
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(HashMap::new())),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // An early HTTP bind would yield an address-in-use error instead.
    Arc::get_mut(&mut state).unwrap().config.listen = listener.local_addr().unwrap().to_string();
    let error = astrid_gateway::run(Arc::clone(&state), async {})
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("expected 8"));

    let error = astrid_gateway::run_with_registration_probe_on_listener(
        Arc::clone(&state),
        listener,
        async {},
        |_, _, _| false,
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("expected 8"));

    // TLS configuration would fail if startup reached certificate loading.
    let dir = tempfile::tempdir().unwrap();
    Arc::get_mut(&mut state).unwrap().config.tls = Some(astrid_gateway::config::TlsConfig {
        cert_path: dir.path().join("absent-cert.pem"),
        key_path: dir.path().join("absent-key.pem"),
    });
    let error = astrid_gateway::run(state, async {}).await.unwrap_err();
    assert!(format!("{error:#}").contains("expected 8"));
}

#[tokio::test]
async fn principal_and_device_fences_survive_reopening_the_runtime_volume() {
    use astrid_gateway::revocations::{load_from_store, record_device_max, record_principal_max};
    use astrid_storage::{StateOwner, open_runtime_kv};

    let directory = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(directory.path());
    let unlimited = |_: &StateOwner| Ok(None);
    let alice = PrincipalId::new("alice").expect("principal");
    let neighbor = PrincipalId::new("alice-2").expect("principal");

    let store = open_runtime_kv(&home, Arc::new(unlimited))
        .await
        .expect("open volume");
    for (principal, requested, expected) in [(&alice, 20, 20), (&neighbor, 7, 7), (&alice, 3, 20)] {
        assert_eq!(
            record_principal_max(&*store, principal, requested)
                .await
                .expect("record epoch"),
            expected
        );
    }
    record_device_max(&*store, "device-a", 42)
        .await
        .expect("record device epoch");
    // The same logical key in an adjacent physical namespace must be excluded.
    let neighbor_namespace = format!("{}-2", astrid_gateway::revocations::REVOCATION_NAMESPACE);
    store
        .set(&neighbor_namespace, "principal/alice", vec![0])
        .await
        .expect("write neighboring row");
    store.close().await.expect("close volume");
    drop(store);

    let reopened = open_runtime_kv(&home, Arc::new(unlimited))
        .await
        .expect("reopen volume");
    let (principals, devices) = load_from_store(&*reopened)
        .await
        .expect("recover fences from disk");
    assert_eq!(principals, HashMap::from([(alice, 20), (neighbor, 7)]));
    assert_eq!(devices, HashMap::from([("device-a".to_owned(), 42)]));
    reopened.close().await.expect("close recovered volume");
}

#[tokio::test]
async fn hydration_joins_recovered_epochs_with_live_fences() {
    use astrid_gateway::revocations::{record_device_max, record_principal_max};

    let store = Arc::new(FailingCasStore::default());
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();
    let carol = PrincipalId::new("carol").unwrap();
    record_principal_max(&*store, &alice, 5).await.unwrap();
    record_principal_max(&*store, &bob, 20).await.unwrap();
    record_device_max(&*store, "alice-device", 5).await.unwrap();
    record_device_max(&*store, "bob-device", 20).await.unwrap();

    let state = state_with(
        SigningMaterial::fresh(),
        store,
        Arc::new(RwLock::new(HashMap::from([
            (alice.clone(), 10),
            (carol.clone(), 30),
        ]))),
        Arc::new(RwLock::new(HashMap::from([
            ("alice-device".to_owned(), 10),
            ("carol-device".to_owned(), 30),
        ]))),
    );
    state.hydrate_revocations().await.unwrap();
    assert_eq!(
        *state.revoked_at.read().unwrap(),
        HashMap::from([(alice, 10), (bob, 20), (carol, 30)]),
    );
    assert_eq!(
        *state.revoked_key_ids.read().unwrap(),
        HashMap::from([
            ("alice-device".to_owned(), 10),
            ("bob-device".to_owned(), 20),
            ("carol-device".to_owned(), 30),
        ]),
    );
}

#[tokio::test]
async fn restart_hydrates_device_fences_for_the_selected_owner_only() {
    use astrid_core::{dirs::AstridHome, profile::DeviceKeyId};
    use astrid_storage::gateway_fences::record_owned_device_max;
    use astrid_storage::{StateOwner, open_runtime_kv};

    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path());
    let quota = || std::sync::Arc::new(|_: &StateOwner| Ok(None));
    let store = open_runtime_kv(&home, quota()).await.unwrap();
    let signer = SigningKey::from_bytes(&[27; 32]);
    let signing = SigningMaterial {
        verifier: signer.verifying_key(),
        signer,
    };
    let owner = PrincipalId::new("device-owner").unwrap();
    let other = PrincipalId::new("other-owner").unwrap();
    let key = DeviceKeyId::new("0123456789abcdef").unwrap();
    let issued = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let retired = scoped_bearer_at(&signing.signer, &owner, key.as_str(), issued, 3600);
    let unaffected = scoped_bearer_at(&signing.signer, &other, key.as_str(), issued, 3600);
    record_owned_device_max(store.as_ref(), &owner, &key, issued)
        .await
        .unwrap();

    store.close().await.unwrap();
    drop(store);
    let reopened = open_runtime_kv(&home, quota()).await.unwrap();
    let restarted = state_with(signing, reopened.clone(), Arc::default(), Arc::default());
    restarted.hydrate_revocations().await.unwrap();

    assert_auth_me_status(Arc::clone(&restarted), &retired, StatusCode::UNAUTHORIZED).await;
    assert_auth_me_status(Arc::clone(&restarted), &unaffected, StatusCode::OK).await;
    assert_refresh_is_unauthorized(restarted, &retired).await;
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn retired_device_cas_failure_leaves_a_durable_owner_tombstone() {
    use astrid_core::profile::DeviceKeyId;
    use astrid_storage::gateway_fences::{
        REVOCATION_NAMESPACE, decode, device_address, record_retired_device_max,
    };

    let store = FailingCasStore::default();
    store.fail_cas.store(true, Ordering::Release);
    let owner = PrincipalId::new("retired-owner").unwrap();
    let peer = PrincipalId::new("peer-owner").unwrap();
    let device = DeviceKeyId::new("0123456789abcdef").unwrap();

    let result = record_retired_device_max(&store, &owner, &device, 27).await;
    assert!(matches!(result, Err(error) if error.to_string().contains("tombstone installed")));
    let address = device_address(owner.as_str(), device.as_str());
    let row = store
        .get(REVOCATION_NAMESPACE, &address)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decode(&row), Some(u64::MAX));
    let peer_address = device_address(peer.as_str(), device.as_str());
    assert_eq!(
        store
            .get(REVOCATION_NAMESPACE, &peer_address)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn legacy_global_device_row_rejects_every_owner_after_restart() {
    let store = Arc::new(FailingCasStore::default());
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs();
    let fence = now.saturating_sub(10);
    store
        .set(
            astrid_gateway::revocations::REVOCATION_NAMESPACE,
            &format!("device/{key_id}"),
            fence.to_le_bytes().to_vec(),
        )
        .await
        .expect("write legacy device row");

    let restarted = fresh_state(&signing, &store);
    restarted
        .hydrate_revocations()
        .await
        .expect("restart hydration");
    let alice_covered = scoped_bearer_at(&signing.signer, &alice, key_id, fence, 3600);
    let bob_covered =
        scoped_bearer_at(&signing.signer, &bob, key_id, fence.saturating_sub(1), 3600);
    let alice_newer = scoped_bearer_at(
        &signing.signer,
        &alice,
        key_id,
        fence.saturating_add(1),
        3600,
    );
    let bob_newer = scoped_bearer_at(&signing.signer, &bob, key_id, fence.saturating_add(1), 3600);
    assert!(verify_bearer(&restarted, &alice_covered).is_err());
    assert!(verify_bearer(&restarted, &bob_covered).is_err());
    assert!(verify_bearer(&restarted, &alice_newer).is_ok());
    assert!(verify_bearer(&restarted, &bob_newer).is_ok());
    assert_eq!(legacy_epoch(&restarted, key_id), Some(fence));
    assert!(
        restarted
            .revoked_key_ids
            .read()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with(astrid_storage::gateway_fences::DEVICE_OWNER_PREFIX))
    );
}

#[tokio::test]
async fn malformed_owner_revoke_keeps_global_fence_across_restart() {
    let store = Arc::new(FailingCasStore::default());
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let fence = recent_fence();
    let first = fresh_state(&signing, &store);
    let alice_covered = scoped_bearer_at(&signing.signer, &alice, key_id, fence, 3600);
    let bob_covered =
        scoped_bearer_at(&signing.signer, &bob, key_id, fence.saturating_sub(1), 3600);
    let alice_newer = scoped_bearer_at(
        &signing.signer,
        &alice,
        key_id,
        fence.saturating_add(1),
        3600,
    );
    let bob_newer = scoped_bearer_at(&signing.signer, &bob, key_id, fence.saturating_add(1), 3600);
    assert!(verify_bearer(&first, &alice_covered).is_ok());
    assert!(verify_bearer(&first, &bob_covered).is_ok());

    let bus = Arc::new(EventBus::new());
    astrid_gateway::revocations::spawn_key_revocation_watcher(
        Arc::clone(&bus),
        Arc::clone(&first.revoked_key_ids),
        Some(Arc::clone(&store) as Arc<dyn KvStore>),
    );
    tokio::task::yield_now().await;
    // The caller is Alice. She must not become the only fenced owner.
    let audit =
        production_pair_revoke_audit(alice.as_str(), Some("not a principal"), None, key_id, fence);
    assert!(audit["target_principal"].is_string());
    assert!(audit["params"]["params"].get("principal").is_none());
    assert_eq!(audit["params"]["params"]["key_id"], key_id);
    assert_eq!(audit["principal"], alice.as_str());
    publish_audit(&bus, audit);

    assert!(
        wait_until(|| legacy_epoch(&first, key_id) == Some(fence)).await,
        "a malformed owner must retain the legacy global fence"
    );
    assert!(
        first
            .revoked_key_ids
            .read()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with(astrid_storage::gateway_fences::DEVICE_OWNER_PREFIX))
    );
    assert!(verify_bearer(&first, &alice_covered).is_err());
    assert!(verify_bearer(&first, &bob_covered).is_err());
    assert!(verify_bearer(&first, &alice_newer).is_ok());
    assert!(verify_bearer(&first, &bob_newer).is_ok());
    let persisted = loaded(&store).await;
    assert_eq!(persisted.legacy_devices.get(key_id), Some(&fence));
    assert!(persisted.owner_devices.is_empty());

    let restarted = fresh_state(&signing, &store);
    restarted
        .hydrate_revocations()
        .await
        .expect("restart hydration");
    assert_eq!(legacy_epoch(&restarted, key_id), Some(fence));
    assert!(
        restarted
            .revoked_key_ids
            .read()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with(astrid_storage::gateway_fences::DEVICE_OWNER_PREFIX))
    );
    assert!(verify_bearer(&restarted, &alice_covered).is_err());
    assert!(verify_bearer(&restarted, &bob_covered).is_err());
    assert!(verify_bearer(&restarted, &alice_newer).is_ok());
    assert!(verify_bearer(&restarted, &bob_newer).is_ok());
    assert_auth_me_status(
        Arc::clone(&restarted),
        &bob_covered,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    assert_auth_me_status(restarted, &bob_newer, StatusCode::OK).await;
}

#[tokio::test]
async fn production_revoke_recovers_owner_from_sanitized_params() {
    let store = Arc::new(FailingCasStore::default());
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let fence = recent_fence();
    let first = fresh_state(&signing, &store);
    let alice_bearer = scoped_bearer_at(&signing.signer, &alice, key_id, fence, 3600);
    let bob_bearer = scoped_bearer_at(&signing.signer, &bob, key_id, fence, 3600);
    let alice_newer = scoped_bearer_at(
        &signing.signer,
        &alice,
        key_id,
        fence.saturating_add(1),
        3600,
    );
    assert!(verify_bearer(&first, &alice_bearer).is_ok());
    assert!(verify_bearer(&first, &bob_bearer).is_ok());

    let bus = Arc::new(EventBus::new());
    astrid_gateway::revocations::spawn_key_revocation_watcher(
        Arc::clone(&bus),
        Arc::clone(&first.revoked_key_ids),
        Some(Arc::clone(&store) as Arc<dyn KvStore>),
    );
    tokio::task::yield_now().await;
    let audit = production_pair_revoke_audit("bob", None, Some(alice.as_str()), key_id, fence);
    assert!(audit["target_principal"].is_null());
    assert_eq!(audit["principal"], "bob");
    assert_eq!(audit["params"]["params"]["principal"], alice.as_str());
    assert_eq!(audit["params"]["params"]["key_id"], key_id);
    publish_audit(&bus, audit);

    assert!(
        wait_until(|| owner_epoch(&first, &alice, key_id) == Some(fence)).await,
        "sanitized params must supply the device owner when target_principal is absent"
    );
    assert_eq!(legacy_epoch(&first, key_id), None);
    assert_eq!(owner_epoch(&first, &bob, key_id), None);
    assert!(verify_bearer(&first, &alice_bearer).is_err());
    assert!(verify_bearer(&first, &bob_bearer).is_ok());
    assert!(verify_bearer(&first, &alice_newer).is_ok());
    let persisted = loaded(&store).await;
    assert_eq!(
        persisted_owner_epoch(&persisted, &alice, key_id),
        Some(fence)
    );
    assert!(persisted.legacy_devices.is_empty());
    assert!(!persisted.owner_devices.contains_key(&bob));

    let restarted = fresh_state(&signing, &store);
    restarted
        .hydrate_revocations()
        .await
        .expect("restart hydration");
    assert!(verify_bearer(&restarted, &alice_bearer).is_err());
    assert!(verify_bearer(&restarted, &bob_bearer).is_ok());
    assert!(verify_bearer(&restarted, &alice_newer).is_ok());
    assert_eq!(legacy_epoch(&restarted, key_id), None);
}

#[tokio::test]
async fn disagreeing_revoke_owners_fence_every_principal() {
    let store = Arc::new(FailingCasStore::default());
    let signing = SigningMaterial::fresh();
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");
    let key_id = "deadbeefcafe0001";
    let fence = recent_fence();
    let first = fresh_state(&signing, &store);
    let alice_bearer = scoped_bearer_at(&signing.signer, &alice, key_id, fence, 3600);
    let bob_bearer = scoped_bearer_at(&signing.signer, &bob, key_id, fence, 3600);
    let bus = Arc::new(EventBus::new());
    astrid_gateway::revocations::spawn_key_revocation_watcher(
        Arc::clone(&bus),
        Arc::clone(&first.revoked_key_ids),
        Some(Arc::clone(&store) as Arc<dyn KvStore>),
    );
    tokio::task::yield_now().await;
    publish_audit(
        &bus,
        production_pair_revoke_audit(
            "carol",
            Some(bob.as_str()),
            Some(alice.as_str()),
            key_id,
            fence,
        ),
    );
    assert!(wait_until(|| legacy_epoch(&first, key_id) == Some(fence)).await);
    assert!(
        first
            .revoked_key_ids
            .read()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with(astrid_storage::gateway_fences::DEVICE_OWNER_PREFIX))
    );
    assert!(verify_bearer(&first, &alice_bearer).is_err());
    assert!(verify_bearer(&first, &bob_bearer).is_err());
    let persisted = loaded(&store).await;
    assert_eq!(persisted.legacy_devices.get(key_id), Some(&fence));
    assert!(persisted.owner_devices.is_empty());
}
