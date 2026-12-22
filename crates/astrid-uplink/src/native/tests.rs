use std::time::Duration;

use astrid_core::{PrincipalId, SessionId};
use uuid::Uuid;

use astrid_core::PrincipalUid;
use astrid_events::ipc::DeviceStamp;

use super::*;
use crate::socket_client::{SocketClient, perform_handshake_in_home};

fn egress_event(principal: &str, payload_bytes: usize) -> AstridEvent {
    AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("registry.v1.response.test"),
            IpcPayload::RawJson(serde_json::Value::String("x".repeat(payload_bytes))),
            Uuid::nil(),
        )
        .with_principal(principal),
    }
}

#[test]
fn native_wire_frame_preserves_request_owner() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let owner = astrid_types::ipc::RequestOwnerId::generate();
    let mut receiver = registry.subscribe("alice".into(), DeviceStamp::default(), owner);
    let message = IpcMessage::new(
        Topic::grant_result("request-1"),
        IpcPayload::GrantResult {
            request_id: "request-1".to_owned(),
            request_owner: owner.to_string(),
            principal: "alice".to_owned(),
            capsule_id: "capsule".to_owned(),
            granted: true,
        },
        Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner);

    assert!(bus.publish_native_grant_result(&AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message,
    }));
    let result = receiver
        .try_recv()
        .expect("legacy socket received its grant result");
    let AstridEvent::Ipc { message, .. } = result.as_ref() else {
        panic!("expected a grant result");
    };
    let frame = message_frame(message).expect("serialize native frame");
    assert_eq!(frame["request_owner"], owner.to_string());
    assert_eq!(frame["principal"], "alice");
    assert_eq!(frame["payload"]["request_owner"], owner.to_string());
}

#[test]
fn mount_revoke_wire_object_preserves_raw_payload_and_optional_address() {
    let payload = serde_json::json!({
        "request_id": "revoke-42",
        "status": "success",
        "data": { "mount_id": "mount-42" },
    });
    let owner = astrid_types::ipc::RequestOwnerId::generate();
    let source = Uuid::new_v4();
    let message = IpcMessage::new(
        Topic::admin_response("storage.mount.revoke"),
        IpcPayload::RawJson(payload.clone()),
        source,
    );
    let expected = serde_json::json!({
        "topic": "astrid.v1.admin.response.storage.mount.revoke",
        "payload": payload,
        "source_id": source,
    });
    assert_eq!(message_frame(&message).unwrap(), expected);

    let addressed = message.with_principal("alice").with_request_owner(owner);
    let mut expected = expected;
    expected["principal"] = serde_json::json!("alice");
    expected["request_owner"] = serde_json::json!(owner.to_string());
    assert_eq!(message_frame(&addressed).unwrap(), expected);
}

#[tokio::test]
async fn native_mount_management_queue_requires_its_bus_publisher() {
    let (bus, publisher) = EventBus::new_kernel();
    let (_, foreign_publisher) = EventBus::new_kernel();
    let bus = Arc::new(bus);
    let registry = egress::Registry::install(&bus);
    let owner = astrid_types::ipc::RequestOwnerId::generate();
    let mut receiver =
        registry.subscribe_bound("alice".into(), None, DeviceStamp::default(), owner);
    for suffix in [
        "storage.mount.status",
        "storage.mount.sync",
        "storage.mount.revoke",
    ] {
        let topic = Topic::admin_response(suffix);
        let event = || AstridEvent::Ipc {
            metadata: EventMetadata::new("kernel_router"),
            message: IpcMessage::new(
                topic.clone(),
                IpcPayload::RawJson(serde_json::json!(null)),
                Uuid::new_v4(),
            )
            .with_principal("alice")
            .with_request_owner(owner),
        };
        bus.publish(event());
        assert!(matches!(
            receiver.try_recv(),
            Err(egress::TryRecvError::Empty)
        ));
        let _ = foreign_publisher.publish(&bus, event());
        assert!(matches!(
            receiver.try_recv(),
            Err(egress::TryRecvError::Empty)
        ));
        let _ = publisher.publish(&bus, event());
        let delivered = receiver
            .try_recv()
            .expect("kernel-stamped mount management reply");
        assert!(bus.is_kernel_reply(&delivered));
        bus.publish((*delivered).clone());
        assert!(matches!(
            receiver.try_recv(),
            Err(egress::TryRecvError::Empty)
        ));
    }
}

#[tokio::test]
async fn native_wire_frame_preserves_typed_mount_issuance_reply() {
    use astrid_core::kernel_api::{AdminKernelResponse, AdminResponseBody};
    use astrid_core::storage_filesystem::StorageMountLeaseV1;
    use astrid_core::storage_provider::{
        StorageMountId, StorageProviderAccessV1, StorageProviderViewV1,
    };
    let response = AdminKernelResponse {
        request_id: Some("mount-request".to_owned()),
        body: AdminResponseBody::StorageMountLease(Box::new(StorageMountLeaseV1 {
            mount_id: StorageMountId::new(),
            view: StorageProviderViewV1::Admin,
            access: StorageProviderAccessV1::ReadOnly,
            resource_path: "fixture-mount".into(),
            callback_path: "fixture-callback".into(),
            lease_token: "fixture-token".to_owned(),
            expires_at_epoch_secs: 100,
        })),
    };
    assert_native_mount_wire_reply(
        Topic::admin_response("storage.mount.issue.mount-request"),
        serde_json::to_value(response).unwrap(),
    )
    .await;
}

#[tokio::test]
async fn native_wire_frame_preserves_typed_mount_sync_reply() {
    use astrid_core::kernel_api::{AdminKernelResponse, AdminResponseBody, AdminRetirementReply};
    use astrid_core::storage_provider::StorageMountId;

    let id = StorageMountId::new();
    for body in [
        AdminResponseBody::Success(serde_json::json!({ "mount_id": id })),
        AdminResponseBody::Error(format!("storage mount lease {id} was not found")),
    ] {
        let reply = AdminRetirementReply {
            response: AdminKernelResponse::for_request(Some("sync-request".to_owned()), body),
            self_retirement: None,
        };
        assert_native_mount_wire_reply(
            Topic::admin_response("storage.mount.sync"),
            serde_json::to_value(reply).unwrap(),
        )
        .await;
    }
}

async fn assert_native_mount_wire_reply(topic: Topic, payload: serde_json::Value) {
    use tokio::io::AsyncReadExt;

    let (bus, publisher) = EventBus::new_hosted_kernel();
    let bus = Arc::new(bus);
    let registry = egress::Registry::install(&bus);
    let owner = astrid_types::ipc::RequestOwnerId::generate();
    let uid = PrincipalUid::from_bytes([1; 32]);
    let device = DeviceStamp {
        fingerprint: Some("fixture-device"),
        registration: Some(Uuid::new_v4()),
    };
    let mut exact = registry.subscribe_bound("alice".into(), Some(uid), device, owner);
    let mut unrelated = registry.subscribe_bound(
        "alice".into(),
        Some(uid),
        device,
        astrid_types::ipc::RequestOwnerId::generate(),
    );
    let source = Uuid::new_v4();
    let mut message = IpcMessage::new(topic.clone(), IpcPayload::RawJson(payload.clone()), source)
        .with_principal("alice")
        .with_request_owner(owner);
    message.transport_principal_uid = Some(*uid.as_bytes());
    message.device_key_id = device.fingerprint.map(str::to_owned);
    message.device_registration_id = device.registration;
    let mut ownerless = message.clone();
    ownerless.request_owner = None;
    for message in [ownerless, message] {
        let _ = publisher.publish(
            &bus,
            AstridEvent::Ipc {
                metadata: EventMetadata::new("kernel_router"),
                message,
            },
        );
    }
    let event = exact
        .try_recv()
        .expect("matching connection receives the mount reply");
    assert!(
        exact.try_recv().is_err(),
        "ownerless replies must be refused"
    );
    assert!(
        unrelated.try_recv().is_err(),
        "another connection must not receive the mount reply"
    );
    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("expected an IPC mount reply");
    };
    let (mut writer, mut reader) = tokio::io::duplex(1);
    let send = async {
        write_message(&mut writer, message).await.unwrap();
        drop(writer);
    };
    let receive = async {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).await.unwrap();
        let (header, body) = bytes.split_at(4);
        assert_eq!(
            u32::from_be_bytes(header.try_into().unwrap()) as usize,
            body.len()
        );
        let frame: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(frame["topic"], serde_json::to_value(topic).unwrap());
        assert_eq!(frame["source_id"], source.to_string());
        assert_eq!(frame["request_owner"], owner.to_string());
        assert_eq!(frame["principal"], "alice");
        assert_eq!(frame["payload"], payload);
    };
    tokio::join!(send, receive);
}

#[test]
fn native_grant_results_require_the_exact_request_owner_and_envelope() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let owner = astrid_types::ipc::RequestOwnerId::generate();
    let uid = PrincipalUid::from_bytes([1; 32]);
    let registration = Uuid::new_v4();
    let device = DeviceStamp {
        fingerprint: Some("device"),
        registration: Some(registration),
    };
    let mut exact = registry.subscribe_bound("alice".into(), Some(uid), device, owner);
    let mut wrong_principal = registry.subscribe_bound("bob".into(), Some(uid), device, owner);
    let mut wrong_uid = registry.subscribe_bound(
        "alice".into(),
        Some(PrincipalUid::from_bytes([2; 32])),
        device,
        owner,
    );
    let mut wrong_registration = registry.subscribe_bound(
        "alice".into(),
        Some(uid),
        DeviceStamp {
            registration: Some(Uuid::new_v4()),
            ..device
        },
        owner,
    );
    let mut wrong_key = registry.subscribe_bound(
        "alice".into(),
        Some(uid),
        DeviceStamp {
            fingerprint: Some("other device"),
            ..device
        },
        owner,
    );
    let mut peer = registry.subscribe_bound(
        "alice".into(),
        Some(uid),
        device,
        astrid_types::ipc::RequestOwnerId::generate(),
    );
    let mut message = IpcMessage::new(
        Topic::grant_result("request-1"),
        IpcPayload::GrantResult {
            request_id: "request-1".into(),
            request_owner: owner.to_string(),
            principal: "alice".into(),
            capsule_id: "capsule".into(),
            granted: true,
        },
        Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner)
    .with_origin(MessageOrigin::LocalSocket);
    message.transport_principal_uid = Some(*uid.as_bytes());
    message.device_key_id = device.fingerprint.map(str::to_owned);
    message.device_registration_id = device.registration;
    let publish = |message| {
        bus.publish_native_grant_result(&AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message,
        })
    };
    let mut ownerless = message.clone();
    ownerless.request_owner = None;
    let mut misaddressed = message.clone();
    misaddressed.topic = Topic::grant_result("another-request");
    let mut other_source = message.clone();
    other_source.source_id = Uuid::new_v4();
    let mut wrong_payload = message.clone();
    wrong_payload.payload = IpcPayload::RawJson(serde_json::json!({}));
    let mut wrong_payload_owner = message.clone();
    let IpcPayload::GrantResult { request_owner, .. } = &mut wrong_payload_owner.payload else {
        panic!("expected a grant result");
    };
    *request_owner = astrid_types::ipc::RequestOwnerId::generate().to_string();
    for rejected in [
        ownerless,
        misaddressed,
        other_source,
        wrong_payload,
        wrong_payload_owner,
        message.clone().with_principal("bob"),
    ] {
        assert!(!publish(rejected));
    }
    assert!(exact.try_recv().is_err());
    assert!(peer.try_recv().is_err());
    assert!(wrong_principal.try_recv().is_err());
    assert!(publish(message));
    assert!(exact.try_recv().is_ok());
    assert!(peer.try_recv().is_err());
    assert!(wrong_principal.try_recv().is_err());
    assert!(wrong_uid.try_recv().is_err());
    assert!(wrong_key.try_recv().is_err());
    assert!(wrong_registration.try_recv().is_err());
}

#[test]
fn general_connection_limit_does_not_consume_the_admin_reserve() {
    let established = Arc::new(tokio::sync::Semaphore::new(1));
    let reserved = Arc::new(tokio::sync::Semaphore::new(1));

    let _general = Arc::clone(&established)
        .try_acquire_owned()
        .expect("general connection permit");
    assert!(Arc::clone(&established).try_acquire_owned().is_err());
    assert_eq!(reserved.available_permits(), 1);
}

#[test]
fn reserved_lane_accepts_real_status_and_shutdown_requests() {
    let request = |topic: &str, request: KernelRequest| {
        IpcMessage::new(
            Topic::from_raw(topic),
            IpcPayload::RawJson(serde_json::to_value(request).expect("serialize request")),
            Uuid::nil(),
        )
    };

    let status = reserved_response_for(&request(
        "astrid.v1.request.status.correlation1",
        KernelRequest::GetStatus,
    ))
    .expect("status uses reserved lane");
    assert_eq!(status.topic, "astrid.v1.response.status.correlation1");

    let shutdown = reserved_response_for(&request(
        "astrid.v1.request.shutdown.correlation2",
        KernelRequest::Shutdown { reason: None },
    ))
    .expect("shutdown uses reserved lane");
    assert_eq!(shutdown.topic, "astrid.v1.response.shutdown.correlation2");

    assert!(
        reserved_response_for(&request(
            "astrid.v1.request.status.correlation3",
            KernelRequest::Shutdown { reason: None },
        ))
        .is_none(),
        "topic and payload operation must agree"
    );
    assert!(
        reserved_response_for(&request(
            "astrid.v1.request.list_capsules.correlation4",
            KernelRequest::ListCapsules,
        ))
        .is_none(),
        "the reserve is limited to liveness and shutdown operations"
    );
    assert!(
        reserved_response_for(&IpcMessage::new(
            Topic::from_raw("astrid.v1.admin.status.correlation5"),
            IpcPayload::RawJson(serde_json::json!({"request_id": "correlation5"})),
            Uuid::nil(),
        ))
        .is_none(),
        "legacy admin operations cannot consume the liveness reserve"
    );
}

#[test]
fn kernel_reserved_completion_uses_private_response_topic() {
    let request = IpcMessage::new(
        Topic::from_raw("astrid.v1.request.status.correlation1"),
        IpcPayload::RawJson(
            serde_json::to_value(KernelRequest::GetStatus).expect("serialize request"),
        ),
        Uuid::nil(),
    );
    let expected = reserved_response_for(&request).expect("reserved response target");
    let response = |topic: &str| AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw(topic),
            IpcPayload::RawJson(serde_json::json!({"status": "Success", "data": {}})),
            Uuid::nil(),
        ),
    };

    assert!(!reserved_response_matches(
        &response("astrid.v1.response.status.other"),
        &expected
    ));
    assert!(reserved_response_matches(
        &response("astrid.v1.response.status.correlation1"),
        &expected
    ));

    let working = AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("astrid.v1.response.status.correlation1"),
            IpcPayload::RawJson(
                serde_json::to_value(KernelResponse::Working).expect("serialize keepalive"),
            ),
            Uuid::nil(),
        ),
    };
    assert!(
        !reserved_response_matches(&working, &expected),
        "Working keepalive is not terminal"
    );
}

#[path = "reply_owner_tests.rs"]
mod reply_owner_tests;

fn picker_event(id: &str, topic: &Topic, owner: astrid_types::ipc::RequestOwnerId) -> AstridEvent {
    AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("registry.v1.response.picker"),
            IpcPayload::SelectionRequired {
                request_id: id.into(),
                title: "Model".into(),
                options: vec![],
                callback_topic: topic.clone(),
            },
            Uuid::nil(),
        )
        .with_principal("alice")
        .with_request_owner(owner),
    }
}

#[tokio::test]
async fn cancel_turn_is_forwarded_only_by_the_active_connection() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let owner_id = astrid_types::ipc::RequestOwnerId::generate();
    let other_owner_id = astrid_types::ipc::RequestOwnerId::generate();
    let owner = registry.subscribe_principal("alice".to_owned(), owner_id);
    let other = registry.subscribe_principal("alice".to_owned(), other_owner_id);
    let identity = AuthenticatedIdentity {
        principal_uid: None,
        principal: PrincipalId::new("alice").expect("valid principal"),
        device_key_id: None,
        registration: None,
        request_owner: owner_id,
    };
    let mut inbound = bus.subscribe_topic(routing::CHAT_REQUEST_TOPIC);
    let prompt = |context| {
        IpcMessage::new(
            Topic::from_raw(routing::CHAT_REQUEST_TOPIC),
            IpcPayload::UserInput {
                text: String::new(),
                session_id: "session-1".to_owned(),
                context,
            },
            Uuid::nil(),
        )
    };

    process_inbound(&bus, &identity, "alice", &owner, prompt(None))
        .await
        .expect("start turn");
    process_inbound(
        &bus,
        &identity,
        "alice",
        &owner,
        prompt(Some(serde_json::json!({"action": "cancel_turn"}))),
    )
    .await
    .expect("owner cancellation is forwarded");
    assert!(
        process_inbound(
            &bus,
            &identity,
            "alice",
            &other,
            prompt(Some(serde_json::json!({"action": "cancel_turn"}))),
        )
        .await
        .is_err(),
        "another connection cannot cancel the owner's turn"
    );
    assert!(inbound.try_recv().is_some(), "initial prompt published");
    assert!(inbound.try_recv().is_some(), "cancellation published");
    assert!(
        inbound.try_recv().is_none(),
        "foreign cancellation rejected"
    );
}

#[tokio::test]
async fn egress_registry_preserves_full_payloads_and_isolates_principals() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let mut alice_rx = registry.subscribe_principal(
        "alice".to_owned(),
        astrid_types::ipc::RequestOwnerId::generate(),
    );
    let mut bob_rx = registry.subscribe_principal(
        "bob".to_owned(),
        astrid_types::ipc::RequestOwnerId::generate(),
    );

    // Publishing both events without yielding makes this a deterministic
    // regression for the former shared 1 MiB routed budget: Bob's event
    // evicted Alice's before the hub could drain it. Per-connection queues
    // retain both full frames without exposing one principal's event to
    // the other principal's receiver.
    bus.publish(egress_event("alice", 600 * 1024));
    bus.publish(egress_event("bob", 600 * 1024));

    for (expected, receiver) in [("alice", &mut alice_rx), ("bob", &mut bob_rx)] {
        let item = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .expect("egress timeout")
            .expect("egress channel closed");
        let AstridEvent::Ipc { message, .. } = &*item else {
            panic!("expected IPC event");
        };
        assert_eq!(message.principal.as_deref(), Some(expected));
    }

    // The old routed queue also rejected a valid maximum-size payload
    // because its topic bytes pushed accounting beyond the 1 MiB budget.
    bus.publish(egress_event("alice", MAX_PAYLOAD_BYTES - 2));
    let item = tokio::time::timeout(Duration::from_secs(2), alice_rx.recv())
        .await
        .expect("maximum-size egress timeout")
        .expect("egress channel closed");
    assert!(matches!(&*item, AstridEvent::Ipc { .. }));
    assert!(matches!(
        bob_rx.try_recv(),
        Err(egress::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn unrelated_bus_burst_cannot_lag_client_egress() {
    let bus = Arc::new(EventBus::with_capacity(1));
    let registry = egress::Registry::install(&bus);
    let mut egress_rx = registry.subscribe_principal(
        "alice".to_owned(),
        astrid_types::ipc::RequestOwnerId::generate(),
    );

    for _ in 0..2048 {
        let mut event = egress_event("alice", 1);
        let AstridEvent::Ipc { message, .. } = &mut event else {
            unreachable!("helper always creates IPC events");
        };
        message.topic = Topic::from_raw("internal.v1.audit.noise");
        bus.publish(event);
    }
    bus.publish(egress_event("alice", 1));

    let item = tokio::time::timeout(Duration::from_secs(2), egress_rx.recv())
        .await
        .expect("egress timeout")
        .expect("egress channel closed");
    assert!(matches!(&*item, AstridEvent::Ipc { .. }));
}

#[tokio::test]
async fn one_principal_burst_cannot_lag_another_principal() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let mut bob_rx = registry.subscribe_principal(
        "bob".to_owned(),
        astrid_types::ipc::RequestOwnerId::generate(),
    );

    for _ in 0..=CLIENT_EGRESS_CAPACITY {
        bus.publish(egress_event("alice", 1));
    }
    bus.publish(egress_event("bob", 1));

    let item = tokio::time::timeout(Duration::from_secs(2), bob_rx.recv())
        .await
        .expect("Bob egress timeout")
        .expect("Bob egress queue lagged on Alice traffic");
    let AstridEvent::Ipc { message, .. } = &*item else {
        panic!("expected IPC event");
    };
    assert_eq!(message.principal.as_deref(), Some("bob"));
}

#[tokio::test]
async fn token_only_peer_is_anonymous_and_can_round_trip() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = AstridHome::from_path(temp.path().join("home"));
    home.ensure().expect("create Astrid home");
    std::fs::create_dir_all(home.run_dir()).expect("create ephemeral runtime directory");
    let token = Arc::new(SessionToken::generate());
    token
        .write_to_file(&home.token_path())
        .expect("write session token");
    let listener = Arc::new(tokio::sync::Mutex::new(
        local_transport::bind(&home.socket_path()).expect("bind local listener"),
    ));
    let (bus, client_lifecycle) = test_lifecycle_parts();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let task = NativeUplink {
        listener,
        session_token: token,
        home: home.clone(),
        event_bus: Arc::clone(&bus),
        client_lifecycle,
        shutdown: shutdown_rx,
    }
    .spawn();

    let requested = PrincipalId::new("default").expect("valid principal");
    let mut stream = local_transport::connect(&home.socket_path())
        .await
        .expect("connect");
    assert!(
        !perform_handshake_in_home(&mut stream, &requested, &home)
            .await
            .expect("token-only handshake")
    );
    let mut client =
        SocketClient::from_stream_for_test(stream, SessionId::from_uuid(Uuid::new_v4()), requested);
    // astrid-emit uses this legacy hook family through SocketClient. The
    // native transport must preserve it while hook bridges migrate callers
    // onto the canonical hook.v1 surface.
    let request_topic = "sage.v1.hook.before_tool_call";
    let mut inbound = bus.subscribe_topic(request_topic);
    let mut request = IpcMessage::new(
        Topic::from_raw(request_topic),
        IpcPayload::RawJson(serde_json::json!({"method": "get_status"})),
        Uuid::new_v4(),
    )
    .with_principal("forged")
    .with_device_key_id("forged-device")
    .with_origin(MessageOrigin::RemoteGateway);
    request.seq = u64::MAX;
    client.send_message(request).await.expect("send request");

    let event = tokio::time::timeout(Duration::from_secs(2), inbound.recv())
        .await
        .expect("request timeout")
        .expect("request event");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected IPC event");
    };
    assert_eq!(message.principal.as_deref(), Some("anonymous"));
    assert_eq!(message.device_key_id, None);
    assert_eq!(message.origin, MessageOrigin::System);
    assert_eq!(message.source_id, Uuid::nil());
    assert_eq!(message.signature, None);
    assert_ne!(message.seq, u64::MAX, "bus must assign sequence");
    let request_owner = message
        .request_owner
        .expect("native ingress stamps an owner");

    let response_topic = "astrid.v1.response.status.test";
    let response = IpcMessage::new(
        Topic::from_raw(response_topic),
        IpcPayload::RawJson(serde_json::json!({"ok": true})),
        Uuid::nil(),
    )
    .with_principal("anonymous")
    .with_request_owner(request_owner);
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: response,
    });
    // The kernel publishes its shutdown acknowledgement immediately
    // before signaling daemon shutdown. Model that exact ordering and
    // require the buffered terminal frame to survive connection teardown.
    shutdown_tx.send(true).expect("request shutdown");
    let response = tokio::time::timeout(Duration::from_secs(2), client.read_raw_frame())
        .await
        .expect("response timeout")
        .expect("read response")
        .expect("response frame");
    let response: serde_json::Value =
        serde_json::from_slice(&response).expect("JSON response frame");
    assert_eq!(response["topic"], response_topic);
    assert_eq!(response["payload"], serde_json::json!({"ok": true}));
    assert_eq!(response["principal"], "anonymous");

    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("server shutdown timeout")
        .expect("server task");
}

#[tokio::test]
async fn stalled_handshake_does_not_block_later_clients() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = AstridHome::from_path(temp.path().join("home"));
    home.ensure().expect("create Astrid home");
    std::fs::create_dir_all(home.run_dir()).expect("create ephemeral runtime directory");
    let token = Arc::new(SessionToken::generate());
    token
        .write_to_file(&home.token_path())
        .expect("write session token");
    let listener = Arc::new(tokio::sync::Mutex::new(
        local_transport::bind(&home.socket_path()).expect("bind local listener"),
    ));
    let (bus, client_lifecycle) = test_lifecycle_parts();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let task = NativeUplink {
        listener,
        session_token: token,
        home: home.clone(),
        event_bus: bus,
        client_lifecycle,
        shutdown: shutdown_rx,
    }
    .spawn();

    let stalled = local_transport::connect(&home.socket_path())
        .await
        .expect("connect stalled peer");
    let requested = PrincipalId::new("default").expect("valid principal");
    let mut healthy = local_transport::connect(&home.socket_path())
        .await
        .expect("connect healthy peer");
    let authenticated = tokio::time::timeout(
        Duration::from_secs(2),
        perform_handshake_in_home(&mut healthy, &requested, &home),
    )
    .await
    .expect("healthy handshake was blocked")
    .expect("healthy handshake failed");
    assert!(!authenticated);

    drop(stalled);
    drop(healthy);
    shutdown_tx.send(true).expect("request shutdown");

    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("server shutdown timeout")
        .expect("server task");
}

#[tokio::test]
async fn established_connections_release_handshake_capacity() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = AstridHome::from_path(temp.path().join("home"));
    home.ensure().expect("create Astrid home");
    std::fs::create_dir_all(home.run_dir()).expect("create ephemeral runtime directory");
    let token = Arc::new(SessionToken::generate());
    token
        .write_to_file(&home.token_path())
        .expect("write session token");
    let listener = Arc::new(tokio::sync::Mutex::new(
        local_transport::bind(&home.socket_path()).expect("bind local listener"),
    ));
    let (bus, client_lifecycle) = test_lifecycle_parts();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let task = NativeUplink {
        listener,
        session_token: token,
        home: home.clone(),
        event_bus: bus,
        client_lifecycle,
        shutdown: shutdown_rx,
    }
    .spawn();

    let requested = PrincipalId::new("default").expect("valid principal");
    let mut established = Vec::new();
    for _ in 0..=MAX_PENDING_HANDSHAKES {
        let mut stream = local_transport::connect(&home.socket_path())
            .await
            .expect("connect peer");
        tokio::time::timeout(
            Duration::from_secs(2),
            perform_handshake_in_home(&mut stream, &requested, &home),
        )
        .await
        .expect("established connection consumed handshake capacity")
        .expect("handshake failed");
        established.push(stream);
    }

    drop(established);
    shutdown_tx.send(true).expect("request shutdown");
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("server shutdown timeout")
        .expect("server task");
}

#[tokio::test]
async fn native_socket_write_requires_the_live_captured_principal_uid() {
    use std::sync::atomic::{AtomicU8, Ordering};

    let captured = PrincipalUid::from_bytes([1; 32]);
    let identity = AuthenticatedIdentity {
        principal: PrincipalId::new("alice").expect("principal"),
        principal_uid: Some(captured),
        device_key_id: Some("verified-device".to_owned()),
        registration: None,
        request_owner: astrid_types::ipc::RequestOwnerId::generate(),
    };
    let current = Arc::new(AtomicU8::new(1));
    let observed = Arc::clone(&current);
    let lookup: PrincipalBindingProbe = Arc::new(move |_| {
        Some(PrincipalUid::from_bytes(
            [observed.load(Ordering::SeqCst); 32],
        ))
    });
    let binding = NativeDeliveryBinding {
        identity: &identity,
        lookup: Some(&lookup),
    };
    let (local, mut peer) = LocalStream::pair().expect("socket pair");
    let (_reader, mut writer) = local_transport::split(local);
    let mut accumulators = HashMap::new();
    let make_event = |uid| {
        let mut event = egress_event("alice", 1);
        if let AstridEvent::Ipc { message, .. } = &mut event {
            message.transport_principal_uid = Some(uid);
        }
        event
    };
    let mismatched = forward_outbound(
        &mut writer,
        &make_event([2; 32]),
        &binding,
        &mut accumulators,
    )
    .await
    .expect_err("reply for a different principal incarnation");
    assert_eq!(mismatched.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        peer.try_read(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    forward_outbound(
        &mut writer,
        &make_event([1; 32]),
        &binding,
        &mut accumulators,
    )
    .await
    .expect("matching live connection receives its frame");
    let frame = tokio::time::timeout(Duration::from_secs(2), async {
        use tokio::io::AsyncReadExt;

        let bytes = peer.read_u32().await.expect("frame length");
        let mut frame = vec![0; bytes as usize];
        peer.read_exact(&mut frame).await.expect("frame bytes");
        serde_json::from_slice::<serde_json::Value>(&frame).expect("frame JSON")
    })
    .await
    .expect("matching reply arrives");
    assert_eq!(frame["payload"], serde_json::json!("x"));
    assert!(frame.get("transport_principal_uid").is_none());

    current.store(2, Ordering::SeqCst);
    let stale = forward_outbound(
        &mut writer,
        &make_event([1; 32]),
        &binding,
        &mut accumulators,
    )
    .await
    .expect_err("the connection predates the current principal");
    assert_eq!(stale.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        peer.try_read(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn native_ingress_uses_the_uid_captured_by_the_signed_connection() {
    let bus = EventBus::new();
    let mut events = bus.subscribe_topic("astrid.v1.request.status.identity");
    let captured = PrincipalUid::from_bytes([1; 32]);
    let principal = PrincipalId::new("alice").expect("principal");
    let key = astrid_core::profile::DeviceKeyId::new("a".repeat(16)).expect("device key");
    let sessions = DeviceSessions::default();
    let session = sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let identity = AuthenticatedIdentity {
        principal,
        principal_uid: Some(captured),
        device_key_id: Some(key.as_str().to_owned()),
        registration: None,
        request_owner: astrid_types::ipc::RequestOwnerId::generate(),
    };
    let mut input = IpcMessage::new(
        Topic::from_raw("astrid.v1.request.status.identity"),
        IpcPayload::RawJson(serde_json::json!({"method": "get_status"})),
        Uuid::new_v4(),
    );
    input.transport_principal_uid = Some([2; 32]);
    let wrong_key = astrid_core::profile::DeviceKeyId::new("b".repeat(16)).unwrap();
    let wrong_session = sessions
        .challenge(identity.principal.clone())
        .unwrap()
        .bind(wrong_key, None)
        .unwrap();
    for candidate in [None, Some(&wrong_session)] {
        assert_eq!(
            publish_trusted_ingress(
                &bus,
                &identity,
                identity.request_owner,
                input.clone(),
                candidate
            )
            .await,
            Err("runtime input delivery is unavailable"),
        );
        assert!(events.try_recv().is_none());
    }
    publish_trusted_ingress(
        &bus,
        &identity,
        identity.request_owner,
        input,
        Some(&session),
    )
    .await
    .expect("publish trusted ingress");
    let event = events.try_recv().expect("authenticated IPC event");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected IPC message");
    };
    assert_eq!(message.origin, MessageOrigin::LocalSocket);
    assert_eq!(message.principal.as_deref(), Some("alice"));
    assert_eq!(message.transport_principal_uid, Some(*captured.as_bytes()));
}

#[tokio::test]
async fn native_ingress_rechecks_the_device_after_waiting_for_capacity() {
    use astrid_core::profile::DeviceKeyId;
    use std::task::{Context, Waker};

    let bus = EventBus::new();
    let topic = "astrid.v1.request.status.retirement";
    let mut observed = bus.subscribe_topic(topic);
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let sessions = DeviceSessions::default();
    let session = sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let identity = AuthenticatedIdentity {
        principal,
        principal_uid: Some(PrincipalUid::from_bytes([1; 32])),
        device_key_id: Some(key.as_str().to_owned()),
        registration: None,
        request_owner: astrid_types::ipc::RequestOwnerId::generate(),
    };
    let capacity = Arc::new(tokio::sync::Semaphore::new(0));
    let admitter: Arc<dyn astrid_events::EventDeliveryAdmitter> =
        Arc::new(super::recovery_tests::BlockedDelivery(capacity.clone()));
    assert!(bus.register_delivery_admitter(&admitter));
    let input = IpcMessage::new(
        Topic::from_raw(topic),
        IpcPayload::RawJson(serde_json::json!({"method": "get_status"})),
        Uuid::new_v4(),
    );
    let mut retiring = std::pin::pin!(sessions.retire(&identity.principal, &key));
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut publication = std::pin::pin!(publish_trusted_ingress(
            &bus,
            &identity,
            identity.request_owner,
            input,
            Some(&session),
        ));
        assert!(publication.as_mut().poll(&mut cx).is_pending());
        assert!(retiring.as_mut().poll(&mut cx).is_pending());
        assert!(session.is_retired());
        capacity.add_permits(1);
        assert_eq!(
            publication.await,
            Err("runtime input delivery is unavailable")
        );
    }
    assert!(observed.try_recv().is_none());
    assert_eq!(capacity.available_permits(), 1);
    drop(session);
    retiring.await.unwrap();
}

#[tokio::test]
async fn queued_install_retains_only_its_original_native_authority() {
    let bus = EventBus::new();
    let topic = "astrid.v1.request.install.native_authority";
    let mut observed = bus.subscribe_topic(topic);
    let principal = PrincipalId::new("alice").unwrap();
    let key = astrid_core::profile::DeviceKeyId::new("a".repeat(16)).unwrap();
    let sessions = DeviceSessions::default();
    let session = sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let identity = AuthenticatedIdentity {
        principal,
        principal_uid: Some(PrincipalUid::from_bytes([1; 32])),
        device_key_id: Some(key.as_str().to_owned()),
        registration: None,
        request_owner: astrid_types::ipc::RequestOwnerId::generate(),
    };
    let input = IpcMessage::new(
        Topic::from_raw(topic),
        IpcPayload::RawJson(serde_json::json!({
            "method": "InstallCapsule",
            "params": {"source": "/one.capsule", "workspace": false}
        })),
        Uuid::new_v4(),
    );
    publish_trusted_ingress(
        &bus,
        &identity,
        identity.request_owner,
        input,
        Some(&session),
    )
    .await
    .unwrap();

    let queued = observed.try_recv().unwrap();
    let AstridEvent::Ipc { metadata, message } = &*queued else {
        panic!("expected native install event");
    };
    let deferred = metadata.native_install_session(message).unwrap();
    assert!(deferred.admit().is_some());
    let mut substituted = message.clone();
    substituted.payload = IpcPayload::RawJson(serde_json::json!({
        "method": "InstallCapsule",
        "params": {"source": "/two.capsule", "workspace": false}
    }));
    assert!(metadata.native_install_session(&substituted).is_none());
    let round_trip: EventMetadata =
        serde_json::from_slice(&serde_json::to_vec(metadata).unwrap()).unwrap();
    assert!(round_trip.native_install_session(message).is_none());

    drop(session);
    let replacement = sessions
        .challenge(identity.principal.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    assert!(!replacement.is_retired());
    assert!(deferred.admit().is_none());
}
