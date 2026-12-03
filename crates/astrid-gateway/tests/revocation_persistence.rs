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
    store: Arc<FailingCasStore>,
    revoked_at: Arc<RwLock<HashMap<PrincipalId, u64>>>,
    revoked_key_ids: Arc<RwLock<HashMap<String, u64>>>,
) -> Arc<GatewayState> {
    Arc::new(GatewayState {
        config: GatewayConfig::default(),
        storage_kv: Some(store as Arc<dyn KvStore>),
        signing,
        distribution: Arc::new(DistributionInfo::single_tenant()),
        onboarding: Arc::new(OnboardingFields::default()),
        redeem_limiter: tokio::sync::Mutex::default(),
        metrics_handle: astrid_gateway::metrics::install_recorder().expect("recorder"),
        event_bus: None,
        revoked_at,
        revoked_key_ids,
        revoked_owner_devices: Arc::new(RwLock::new(HashMap::new())),
        audit_log: None,
        session_id: None,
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
    state_with(
        clone_signing(signing),
        Arc::clone(store),
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(HashMap::new())),
    )
}

fn owner_epoch(state: &GatewayState, owner: &PrincipalId, key_id: &str) -> Option<u64> {
    state
        .revoked_owner_devices
        .read()
        .expect("owner device map")
        .get(owner)
        .and_then(|devices| devices.get(key_id).copied())
}

fn legacy_epoch(state: &GatewayState, key_id: &str) -> Option<u64> {
    state
        .revoked_key_ids
        .read()
        .expect("legacy device map")
        .get(key_id)
        .copied()
}

async fn loaded(store: &FailingCasStore) -> astrid_gateway::revocations::LoadedRevocations {
    astrid_gateway::revocations::load_from_store(store)
        .await
        .expect("read revocation namespace")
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
    loaded: &astrid_gateway::revocations::LoadedRevocations,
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
        Arc::clone(&store),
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
        Arc::clone(&store),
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
            .revoked_owner_devices
            .read()
            .expect("fresh owner map")
            .is_empty()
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
        Arc::clone(&first.revoked_owner_devices),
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
            .revoked_owner_devices
            .read()
            .expect("owner map")
            .is_empty()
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
        Arc::clone(&first.revoked_owner_devices),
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
            .revoked_owner_devices
            .read()
            .expect("owner map")
            .is_empty()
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
            .revoked_owner_devices
            .read()
            .expect("owner map")
            .is_empty()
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
        Arc::clone(&first.revoked_owner_devices),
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
        Arc::clone(&first.revoked_owner_devices),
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
            .revoked_owner_devices
            .read()
            .expect("owner map")
            .is_empty()
    );
    assert!(verify_bearer(&first, &alice_bearer).is_err());
    assert!(verify_bearer(&first, &bob_bearer).is_err());
    let persisted = loaded(&store).await;
    assert_eq!(persisted.legacy_devices.get(key_id), Some(&fence));
    assert!(persisted.owner_devices.is_empty());
}
