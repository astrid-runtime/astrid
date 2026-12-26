use super::{
    device_audit::{AuditDeviceKey, ParsedPairRevoke},
    *,
};
use std::sync::Arc;

#[test]
fn empty_map_round_trips() {
    let map: HashMap<PrincipalId, u64> = HashMap::new();
    // Round-trip the serialisation only (not the disk path — that
    // depends on $ASTRID_HOME and is exercised in integration).
    let text = serde_json::to_string(
        &map.iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect::<HashMap<String, u64>>(),
    )
    .unwrap();
    assert_eq!(text, "{}");
}

#[test]
fn map_serialises_with_string_keys() {
    let mut map = HashMap::new();
    map.insert(PrincipalId::new("alice").unwrap(), 1_700_000_000_u64);
    let raw: HashMap<String, u64> = map.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    let text = serde_json::to_string(&raw).unwrap();
    assert!(text.contains("\"alice\""));
    assert!(text.contains("1700000000"));
}

#[tokio::test]
async fn durable_epochs_are_monotonic_and_owner_scoped() {
    let store = astrid_storage::MemoryKvStore::new();
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();
    assert_eq!(record_principal_max(&store, &alice, 50).await.unwrap(), 50);
    assert_eq!(record_principal_max(&store, &alice, 20).await.unwrap(), 50);
    assert_eq!(
        revocation_store::record_legacy_owned_device_max(&store, &alice, "device-a", 12)
            .await
            .unwrap(),
        12
    );
    assert_eq!(
        revocation_store::record_legacy_owned_device_max(&store, &bob, "device-a", 4)
            .await
            .unwrap(),
        4
    );
    assert_eq!(
        revocation_store::record_legacy_owned_device_max(&store, &alice, "device-a", 3)
            .await
            .unwrap(),
        12
    );
    assert_eq!(
        revocation_store::record_legacy_owned_device_max(&store, &bob, "device-a", 9)
            .await
            .unwrap(),
        9
    );
    store
        .set(REVOCATION_NAMESPACE, "device/legacy-key", encode_epoch(7))
        .await
        .unwrap();
    assert_eq!(record_device_max(&store, "legacy-new", 8).await.unwrap(), 8);
    assert_eq!(record_device_max(&store, "legacy-new", 2).await.unwrap(), 8);

    let (principals, devices) = load_from_store(&store).await.unwrap();
    assert_eq!(principals.get(&alice), Some(&50));
    assert_eq!(
        devices.get(&revocation_store::device_address(
            alice.as_str(),
            "device-a"
        )),
        Some(&12)
    );
    assert_eq!(
        devices.get(&revocation_store::device_address(bob.as_str(), "device-a")),
        Some(&9)
    );
    assert_eq!(devices.get("legacy-key"), Some(&7));
    assert_eq!(devices.get("legacy-new"), Some(&8));
    assert!(!devices.contains_key("device-a"));
    let keys = store
        .list_keys(REVOCATION_NAMESPACE)
        .await
        .expect("list revocation keys");
    assert!(keys.iter().any(|key| key == "device/alice/device-a"));
    assert!(keys.iter().any(|key| key == "device/bob/device-a"));
    assert!(keys.iter().any(|key| key == "device/legacy-new"));
    assert!(!keys.iter().any(|key| key == "device/device-a"));
}

#[tokio::test]
async fn scoped_storage_spellings_join_without_widening_the_fence() {
    let store = astrid_storage::MemoryKvStore::new();
    let key = "0123456789abcdef";
    for (owner, old_epoch, new_epoch) in [("alice", 13, 5), ("bob", 7, 11)] {
        let legacy = format!("device/{owner}/{key}");
        let canonical = revocation_store::device_address(owner, key);
        store
            .set(REVOCATION_NAMESPACE, &legacy, encode_epoch(old_epoch))
            .await
            .unwrap();
        store
            .set(REVOCATION_NAMESPACE, &canonical, encode_epoch(new_epoch))
            .await
            .unwrap();
    }
    let (_, devices) = load_from_store(&store).await.unwrap();
    assert_eq!(
        devices,
        HashMap::from([
            (revocation_store::device_address("alice", key), 13),
            (revocation_store::device_address("bob", key), 11),
        ])
    );
}

#[tokio::test]
async fn invalid_device_keys_never_enter_control_namespace() {
    let alice = PrincipalId::new("alice").unwrap();
    let store = astrid_storage::MemoryKvStore::new();
    assert!(
        revocation_store::record_legacy_owned_device_max(&store, &alice, "", 1)
            .await
            .is_err()
    );
    assert!(
        revocation_store::record_legacy_owned_device_max(&store, &alice, "device/a", 1)
            .await
            .is_err()
    );
    assert!(record_device_max(&store, "", 1).await.is_err());
    assert!(record_device_max(&store, "device/a", 1).await.is_err());
    let (_, devices) = load_from_store(&store).await.unwrap();
    assert!(devices.is_empty());

    for key in [
        "device/alice/a/b",
        "device/alice/",
        "device/",
        "device/bad principal/device-a",
    ] {
        let store = astrid_storage::MemoryKvStore::new();
        store
            .set(REVOCATION_NAMESPACE, key, encode_epoch(1))
            .await
            .unwrap();
        assert!(
            load_from_store(&store).await.is_err(),
            "malformed device revocation key {key} must fail hydration"
        );
    }
}

#[tokio::test]
async fn watcher_records_agent_delete_event() {
    let bus = Arc::new(astrid_events::EventBus::new());
    let revoked_at: Arc<RwLock<HashMap<PrincipalId, u64>>> = Arc::new(RwLock::new(HashMap::new()));

    // Spawn the watcher BEFORE publishing — broadcast channels
    // don't replay history to late subscribers.
    let storage = Arc::new(astrid_storage::MemoryKvStore::new());
    spawn_watcher(
        Arc::clone(&bus),
        Arc::clone(&revoked_at),
        Some(storage.clone()),
    );

    let event = serde_json::json!({
        "ts_epoch": 1_700_000_500_u64,
        "method": "admin.agent.delete",
        "required_capability": "self:agent:delete",
        "principal": "admin",
        "target_principal": "alice",
        "params": {},
        "outcome": "success",
    });
    let msg = astrid_events::ipc::IpcMessage::new(
        astrid_events::ipc::Topic::from_raw(crate::routes::events::AUDIT_TOPIC),
        astrid_events::ipc::IpcPayload::RawJson(event),
        uuid::Uuid::nil(),
    )
    .with_principal("admin".to_string());
    let _ = bus.publish(astrid_events::AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test"),
        message: msg,
    });

    // Wait for the watcher to process — a short yield loop is
    // enough here; if the event never lands, the assertion fails.
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        if revoked_at
            .read()
            .expect("read")
            .contains_key(&PrincipalId::new("alice").unwrap())
        {
            break;
        }
    }

    let guard = revoked_at.read().expect("read");
    assert_eq!(
        guard.get(&PrincipalId::new("alice").unwrap()).copied(),
        Some(1_700_000_500),
        "AgentDelete should record alice's epoch"
    );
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
    .expect("serialize PairDeviceRevoke");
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

fn pair_revoke_event(value: serde_json::Value) -> astrid_events::AstridEvent {
    let message = astrid_events::ipc::IpcMessage::new(
        astrid_events::ipc::Topic::from_raw(crate::routes::events::AUDIT_TOPIC),
        astrid_events::ipc::IpcPayload::RawJson(value),
        uuid::Uuid::nil(),
    )
    .with_principal("admin".to_string());
    astrid_events::AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test"),
        message,
    }
}

#[test]
fn pair_revoke_owner_resolution_uses_only_trusted_fields() {
    let sample = serde_json::to_value(
        astrid_core::kernel_api::AdminRequestKind::PairDeviceRevoke {
            principal: PrincipalId::new("alice").unwrap(),
            key_id: "device-a".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(sample["params"]["principal"], "alice");
    assert_eq!(sample["params"]["key_id"], "device-a");

    let cases = [
        (Some("alice"), Some("alice"), "k", Some("alice")),
        (None, Some("alice"), "k", Some("alice")),
        (Some("bad id"), Some("alice"), "k", Some("alice")),
        (None, None, "k", None),
        (Some("bad id"), None, "k", None),
        (Some("alice"), Some("bob"), "k", None),
        (None, Some("bad id"), "k", None),
    ];
    for (target, embedded, key_id, expected) in cases {
        let event = pair_revoke_event(production_pair_revoke_audit(
            "carol", target, embedded, key_id, 5,
        ));
        let parsed = parse_pair_revoke_audit(&event).expect("valid key");
        assert_eq!(
            parsed.owner.as_ref().map(PrincipalId::as_str),
            expected,
            "{target:?} {embedded:?}"
        );
        assert_eq!(parsed.key_id.as_str(), key_id);
        assert_eq!(parsed.ts_epoch, 5);
    }
    let caller_only = pair_revoke_event(production_pair_revoke_audit("alice", None, None, "k", 5));
    assert!(
        parse_pair_revoke_audit(&caller_only)
            .expect("key")
            .owner
            .is_none()
    );
    assert!(
        parse_pair_revoke_audit(&pair_revoke_event(production_pair_revoke_audit(
            "carol", None, None, "a/b", 5,
        )))
        .is_none()
    );
    assert!(
        parse_pair_revoke_audit(&pair_revoke_event(production_pair_revoke_audit(
            "carol", None, None, "", 5,
        )))
        .is_none()
    );
    let mut failed = production_pair_revoke_audit("carol", Some("alice"), Some("alice"), "k", 5);
    failed["outcome"] = serde_json::json!("failure");
    assert!(parse_pair_revoke_audit(&pair_revoke_event(failed)).is_none());
}

#[tokio::test]
async fn ownerless_record_without_storage_publishes_global_max() {
    let keys = RwLock::new(HashMap::new());
    let audit = ParsedPairRevoke {
        owner: None,
        key_id: AuditDeviceKey::parse("device-a").unwrap(),
        ts_epoch: 5,
    };
    record_watched_device_revocation(&keys, None, &audit)
        .await
        .unwrap();
    assert_eq!(
        keys.read().expect("legacy").get("device-a"),
        Some(&u64::MAX)
    );
}

#[tokio::test]
async fn ownerless_record_writes_only_the_legacy_row() {
    let store = astrid_storage::MemoryKvStore::new();
    let keys = RwLock::new(HashMap::new());
    let audit = ParsedPairRevoke {
        owner: None,
        key_id: AuditDeviceKey::parse("device-a").unwrap(),
        ts_epoch: 5,
    };
    record_watched_device_revocation(&keys, Some(&store), &audit)
        .await
        .unwrap();
    assert_eq!(keys.read().expect("legacy").get("device-a"), Some(&5));
    let (_, devices) = load_from_store(&store).await.unwrap();
    assert_eq!(devices, HashMap::from([("device-a".to_owned(), 5)]));
    let stored = store.list_keys(REVOCATION_NAMESPACE).await.expect("keys");
    assert!(stored.iter().any(|key| key == "device/device-a"));
    assert!(!stored.iter().any(|key| key.contains("alice")));
}

struct CasFail(astrid_storage::MemoryKvStore);

#[async_trait::async_trait]
impl astrid_storage::KvStore for CasFail {
    async fn get(
        &self,
        namespace: &str,
        key: &str,
    ) -> astrid_storage::StorageResult<Option<Vec<u8>>> {
        self.0.get(namespace, key).await
    }
    async fn set(
        &self,
        namespace: &str,
        key: &str,
        value: Vec<u8>,
    ) -> astrid_storage::StorageResult<()> {
        self.0.set(namespace, key, value).await
    }
    async fn delete(&self, namespace: &str, key: &str) -> astrid_storage::StorageResult<bool> {
        self.0.delete(namespace, key).await
    }
    async fn exists(&self, namespace: &str, key: &str) -> astrid_storage::StorageResult<bool> {
        self.0.exists(namespace, key).await
    }
    async fn list_keys(&self, namespace: &str) -> astrid_storage::StorageResult<Vec<String>> {
        self.0.list_keys(namespace).await
    }
    async fn compare_and_swap(
        &self,
        _namespace: &str,
        _key: &str,
        _expected: Option<&[u8]>,
        _new: Vec<u8>,
    ) -> astrid_storage::StorageResult<bool> {
        Err(astrid_storage::StorageError::Internal(
            "injected CAS failure".into(),
        ))
    }
    async fn clear_namespace(&self, namespace: &str) -> astrid_storage::StorageResult<u64> {
        self.0.clear_namespace(namespace).await
    }
}

#[tokio::test]
async fn legacy_cas_failure_installs_global_max_without_an_owner_row() {
    let store = CasFail(astrid_storage::MemoryKvStore::new());
    let keys = RwLock::new(HashMap::new());
    let error = apply_device_revocation(&keys, Some(&store), "device-a", 5).await;
    assert!(error.is_err());
    assert_eq!(
        keys.read().expect("legacy").get("device-a"),
        Some(&u64::MAX)
    );
    let (_, devices) = load_from_store(&store).await.unwrap();
    assert_eq!(devices, HashMap::from([("device-a".to_owned(), u64::MAX)]));
}

#[tokio::test]
async fn disagreeing_audit_records_a_global_fence_only() {
    let store = astrid_storage::MemoryKvStore::new();
    let keys = RwLock::new(HashMap::new());
    let event = pair_revoke_event(production_pair_revoke_audit(
        "carol",
        Some("bob"),
        Some("alice"),
        "device-a",
        9,
    ));
    let audit = parse_pair_revoke_audit(&event).expect("parsed");
    assert!(audit.owner.is_none());
    record_watched_device_revocation(&keys, Some(&store), &audit)
        .await
        .unwrap();
    assert_eq!(keys.read().expect("legacy").get("device-a"), Some(&9));
    let (_, devices) = load_from_store(&store).await.unwrap();
    assert_eq!(devices, HashMap::from([("device-a".to_owned(), 9)]));
}

#[tokio::test]
async fn kernel_owned_fences_skip_audit_observers_and_apply_to_http() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;

    let (bus, _publisher) = astrid_events::EventBus::new_hosted_kernel();
    let mut state = crate::auth::test_state();
    let principal_fences = astrid_storage::gateway_fences::PrincipalFences::default();
    let devices = astrid_storage::gateway_fences::DeviceFences::default();
    let setup = Arc::get_mut(&mut state).unwrap();
    setup.event_bus = Some(Arc::new(bus));
    assert!(Subscriptions::capture(setup, None).is_some());
    setup.use_kernel_revocation_fences(Arc::clone(&principal_fences), devices);
    assert!(Subscriptions::capture(setup, None).is_none());

    let principal = PrincipalId::new("alice").unwrap();
    let bearer = crate::auth::mint_bearer(&state.signing.signer, &principal, 60);
    let issued = crate::auth::verify_bearer(&state, &bearer)
        .unwrap()
        .issued_at_epoch;
    let request = || {
        Request::get("/api/auth/me")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap()
    };
    let app = crate::routes::build(state);
    let before = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(before.status(), StatusCode::OK);
    astrid_storage::gateway_fences::publish_principal(&principal_fences, principal, issued)
        .unwrap();
    let after = app.oneshot(request()).await.unwrap();
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
}
