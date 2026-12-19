use super::*;
use crate::native::{egress, input::PendingInput};
use astrid_core::{
    PrincipalId,
    profile::{
        DeviceKeyId,
        device_sessions::{DeviceSession, DeviceSessions},
    },
};
use astrid_events::{AstridEvent, EventBus};
use astrid_types::{
    Topic,
    ipc::{IpcPayload, RequestOwnerId},
};
use std::time::Duration;
use uuid::Uuid;

fn authenticated_session() -> (AuthenticatedIdentity, DeviceSession, DeviceSessions) {
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let registration = Uuid::new_v4().to_string().parse().unwrap();
    let sessions = DeviceSessions::default();
    let session = sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), Some(registration))
        .unwrap();
    let identity = AuthenticatedIdentity {
        principal_uid: None,
        principal,
        device_key_id: Some(key.as_str().to_owned()),
        registration: Some(registration),
        request_owner: RequestOwnerId::generate(),
    };
    (identity, session, sessions)
}

#[tokio::test]
async fn cold_capsule_request_waits_before_publication_and_uses_authenticated_principal() {
    assert_cold_request_gated("cli.v1.command.run.fixture").await;
}

#[tokio::test]
async fn cold_mcp_broker_requests_wait_before_publication() {
    for topic in [
        "astrid.v1.request.mcp.tools.list",
        "astrid.v1.request.mcp.tool.call",
    ] {
        assert_cold_request_gated(topic).await;
    }
}

async fn assert_cold_request_gated(topic: &'static str) {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let (identity, device_session, _sessions) = authenticated_session();
    let receiver = registry.subscribe(
        "alice".into(),
        identity.device_stamp(),
        identity.request_owner,
    );
    let mut deliveries = bus.subscribe_topic(topic);
    let ready = Arc::new(tokio::sync::Semaphore::new(0));
    let release = Arc::clone(&ready);
    let probe = CapsuleTopicProbe::new_with_ensure(
        |_| Box::pin(async { false }),
        move |key| {
            let ready = Arc::clone(&ready);
            Box::pin(async move {
                assert_eq!(key, format!("\0astrid.scoped-topic\0alice\0{topic}"));
                let permit = ready.acquire().await.unwrap();
                permit.forget();
                true
            })
        },
    );
    let message = IpcMessage::new(
        Topic::from_raw(topic),
        IpcPayload::RawJson(serde_json::json!({"req_id":"first"})),
        Uuid::nil(),
    )
    .with_principal("spoofed");
    let mut pending = PendingInput::with_device_session(
        &bus,
        &identity,
        &receiver,
        message,
        Some(&probe),
        Some(&device_session),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), pending.future.as_mut())
            .await
            .is_err()
    );
    assert!(
        deliveries.try_recv().is_none(),
        "cold input must not be silently lost before subscription"
    );
    release.add_permits(1);
    pending.future.await.unwrap();
    let event = deliveries.try_recv().expect("ready input delivered");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("IPC expected")
    };
    assert_eq!(message.principal.as_deref(), Some("alice"));
    assert_eq!(message.device_key_id, identity.device_key_id);
    assert_eq!(
        message.device_registration_id,
        identity.registration.map(Into::into)
    );
}

#[tokio::test]
async fn unavailable_provider_refuses_without_publishing() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let (identity, device_session, _sessions) = authenticated_session();
    let receiver = registry.subscribe(
        "alice".into(),
        identity.device_stamp(),
        identity.request_owner,
    );
    let mut deliveries = bus.subscribe_topic("cli.v1.command.run.fixture");
    let probe = CapsuleTopicProbe::new(|_| Box::pin(async { false }));
    let message = IpcMessage::new(
        Topic::from_raw("cli.v1.command.run.fixture"),
        IpcPayload::RawJson(serde_json::json!({})),
        Uuid::nil(),
    );
    let pending = PendingInput::with_device_session(
        &bus,
        &identity,
        &receiver,
        message,
        Some(&probe),
        Some(&device_session),
    );
    assert!(pending.future.await.is_err());
    assert!(deliveries.try_recv().is_none());
}

#[tokio::test]
async fn management_human_reply_and_cancellation_do_not_wait_for_capsules() {
    let (identity, _device_session, _sessions) = authenticated_session();
    let probe = CapsuleTopicProbe::new(|_| panic!("control must not invoke capsule readiness"));
    for topic in [
        "astrid.v1.request.status.req",
        "astrid.v1.admin.agent.list.req",
        "astrid.v1.elicit.response.req",
        "astrid.v1.approval.response.req",
        "astrid.v1.request.mcp.approval.respond",
        "astrid.v1.request.mcp.grant.respond",
        "astrid.v1.request.mcp.ingress.respond",
    ] {
        let message = IpcMessage::new(
            Topic::from_raw(topic),
            IpcPayload::RawJson(serde_json::json!({})),
            Uuid::nil(),
        );
        ensure(Some(&probe), &identity, &message).await.unwrap();
    }
    let cancel = IpcMessage::new(
        Topic::user_prompt(),
        IpcPayload::UserInput {
            text: String::new(),
            session_id: "session".into(),
            context: Some(serde_json::json!({"action":"cancel_turn"})),
        },
        Uuid::nil(),
    );
    ensure(Some(&probe), &identity, &cancel).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn cancellation_drops_pending_readiness_without_publishing_the_prompt() {
    use super::super::{
        FramedReader, LocalStream, input::handle_connection_input, local_transport,
    };
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let (identity, device_session, _sessions) = authenticated_session();
    let receiver = registry.subscribe(
        "alice".into(),
        identity.device_stamp(),
        identity.request_owner,
    );
    let mut deliveries = bus.subscribe_topic(routing::CHAT_REQUEST_TOPIC);
    let probe = CapsuleTopicProbe::new_with_ensure(
        |_| Box::pin(async { false }),
        |_| Box::pin(std::future::pending()),
    );
    let prompt = |context| {
        IpcMessage::new(
            Topic::user_prompt(),
            IpcPayload::UserInput {
                text: "prompt".into(),
                session_id: "conversation".into(),
                context,
            },
            Uuid::nil(),
        )
    };
    let mut pending = Some(PendingInput::with_device_session(
        &bus,
        &identity,
        &receiver,
        prompt(None),
        Some(&probe),
        Some(&device_session),
    ));
    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            pending.as_mut().unwrap().future.as_mut()
        )
        .await
        .is_err()
    );
    assert_eq!(receiver.turn_owner(), None);
    let (server, client) = LocalStream::pair().unwrap();
    let (_, mut writer) = local_transport::split(server);
    let mut read = FramedReader::new(client);
    handle_connection_input(
        &mut writer,
        &bus,
        &identity,
        &receiver,
        None,
        prompt(Some(serde_json::json!({"action":"cancel_turn"}))),
        (&mut pending, &mut None, &mut None),
    )
    .await
    .unwrap();
    let terminal = read.read_message().await.unwrap().unwrap();
    assert!(matches!(
        terminal.payload,
        IpcPayload::AgentResponse { is_final: true, .. }
    ));
    assert!(pending.is_none());
    assert!(deliveries.try_recv().is_none());
    assert_eq!(receiver.turn_owner(), None);
}

#[tokio::test]
async fn pending_input_validates_ingress_payload_once_before_readiness() {
    use super::super::{reset_validate_ingress_serializations, validate_ingress_serializations};

    reset_validate_ingress_serializations();
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let (identity, device_session, _sessions) = authenticated_session();
    let receiver = registry.subscribe(
        "alice".into(),
        identity.device_stamp(),
        identity.request_owner,
    );
    let mut deliveries = bus.subscribe_topic("cli.v1.command.run.fixture");
    let probe = CapsuleTopicProbe::new_with_ensure(
        |_| Box::pin(async { false }),
        |_| Box::pin(async { true }),
    );
    let message = IpcMessage::new(
        Topic::from_raw("cli.v1.command.run.fixture"),
        IpcPayload::RawJson(serde_json::json!({"req_id":"once"})),
        Uuid::nil(),
    );
    let pending = PendingInput::with_device_session(
        &bus,
        &identity,
        &receiver,
        message,
        Some(&probe),
        Some(&device_session),
    );
    pending.future.await.unwrap();
    assert_eq!(
        validate_ingress_serializations(),
        1,
        "PendingInput must serialize/validate the payload exactly once before readiness+publish"
    );
    assert!(deliveries.try_recv().is_some());
}

#[tokio::test]
async fn oversize_ingress_is_refused_before_readiness_or_publication() {
    use super::super::{
        MAX_PAYLOAD_BYTES, reset_validate_ingress_serializations, validate_ingress_serializations,
    };

    reset_validate_ingress_serializations();
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let (identity, device_session, _sessions) = authenticated_session();
    let receiver = registry.subscribe(
        "alice".into(),
        identity.device_stamp(),
        identity.request_owner,
    );
    let mut deliveries = bus.subscribe_topic("cli.v1.command.run.fixture");
    let probe = CapsuleTopicProbe::new(|_| panic!("readiness must not run for oversize ingress"));
    let oversized = "x".repeat(MAX_PAYLOAD_BYTES + 1);
    let message = IpcMessage::new(
        Topic::from_raw("cli.v1.command.run.fixture"),
        IpcPayload::RawJson(serde_json::json!({ "blob": oversized })),
        Uuid::nil(),
    );
    let pending = PendingInput::with_device_session(
        &bus,
        &identity,
        &receiver,
        message,
        Some(&probe),
        Some(&device_session),
    );
    let err = pending.future.await.expect_err("oversize must fail");
    assert_eq!(err, "payload exceeds IPC limit");
    assert_eq!(
        validate_ingress_serializations(),
        1,
        "oversize still performs one serialization after topic allowance"
    );
    assert!(deliveries.try_recv().is_none());
}

#[tokio::test]
async fn malformed_topic_is_refused_before_readiness_without_serialization() {
    use super::super::{reset_validate_ingress_serializations, validate_ingress_serializations};

    reset_validate_ingress_serializations();
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let (identity, device_session, _sessions) = authenticated_session();
    let receiver = registry.subscribe(
        "alice".into(),
        identity.device_stamp(),
        identity.request_owner,
    );
    let probe = CapsuleTopicProbe::new(|_| panic!("readiness must not run for malformed topic"));
    let message = IpcMessage::new(
        Topic::from_raw(""),
        IpcPayload::RawJson(serde_json::json!({})),
        Uuid::nil(),
    );
    let pending = PendingInput::with_device_session(
        &bus,
        &identity,
        &receiver,
        message,
        Some(&probe),
        Some(&device_session),
    );
    let err = pending.future.await.expect_err("empty topic must fail");
    assert_eq!(err, "invalid topic shape");
    assert_eq!(
        validate_ingress_serializations(),
        0,
        "invalid topic must not reach payload serialization"
    );
}

#[tokio::test]
async fn raw_process_inbound_wrapper_still_refuses_oversize() {
    use super::super::{
        MAX_PAYLOAD_BYTES, process_inbound, reset_validate_ingress_serializations,
        validate_ingress_serializations,
    };

    reset_validate_ingress_serializations();
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let (identity, _device_session, _sessions) = authenticated_session();
    let receiver = registry.subscribe(
        "alice".into(),
        identity.device_stamp(),
        identity.request_owner,
    );
    let oversized = "x".repeat(MAX_PAYLOAD_BYTES + 1);
    let message = IpcMessage::new(
        Topic::from_raw("cli.v1.command.run.fixture"),
        IpcPayload::RawJson(serde_json::json!({ "blob": oversized })),
        Uuid::nil(),
    );
    let err = process_inbound(
        &bus,
        &identity,
        identity.principal.as_str(),
        &receiver,
        message,
    )
    .await
    .expect_err("raw checked wrapper must still validate");
    assert_eq!(err, "payload exceeds IPC limit");
    assert_eq!(validate_ingress_serializations(), 1);
}
