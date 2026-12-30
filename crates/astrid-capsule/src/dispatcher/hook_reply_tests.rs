//! Drive the real dispatcher selection and guest IPC publish host across hops.
use super::*;
use crate::engine::wasm::bindings::astrid::ipc::host::{ErrorCode, Host as IpcHost};
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::minimal_host_state;
use astrid_events::ipc::{IpcMessage, MessageOrigin, RequestOwnerId};

const REQUEST: &str = "astrid.v1.request.mcp.hook.claude";
const VALIDATED: &str = "oracle.v1.hook.validated.claude";
const RELAY: &str = "oracle.v1.hook.response.route-delivery";
const RESPONSE: &str = "astrid.v1.response.route-delivery";

fn request() -> IpcMessage {
    IpcMessage::new(
        Topic::from_raw(REQUEST),
        IpcPayload::RawJson(serde_json::json!({
            "principal_id":"alice", "host":"claude", "delivery_id":"route-delivery"
        })),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(RequestOwnerId::generate())
    .with_origin(MessageOrigin::LocalSocket)
}

fn responder(name: &'static str, topic: &str, generation: u64) -> InterceptorMatches {
    let (capsule, _) = MockCapsule::new(name, topic);
    vec![(
        RuntimeId::for_test(capsule.id().clone(), generation),
        Arc::new(capsule),
        "handle".into(),
        100,
    )]
}

fn state(matches: &InterceptorMatches) -> HostState {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let runtime = &matches[0].0;
    state.capsule_uuid =
        crate::registry::capsule_source_uuid(runtime.key().capsule_id(), runtime.key().artifact());
    state.runtime_generation = Some(runtime.generation());
    state.ipc_publish_patterns = vec![
        VALIDATED.into(),
        RELAY.into(),
        "astrid.v1.response.*".into(),
    ];
    state
}

fn admit(matches: &mut InterceptorMatches, mut message: IpcMessage) -> IpcMessage {
    reply::select_delivery(matches, Some(&message))
        .expect("admitted hook leg")
        .attach(&mut message);
    message
}

async fn publish(
    state: &mut HostState,
    caller: IpcMessage,
    topic: &str,
) -> Result<IpcMessage, ErrorCode> {
    state.caller_context = Some(caller);
    let mut receiver = state.event_bus.subscribe_topic(topic);
    IpcHost::publish(state, topic.into(), "{}".into()).await?;
    let event = receiver
        .try_recv()
        .expect("production host published an event");
    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("IPC publication")
    };
    Ok(message.clone())
}

struct Chain {
    broker: InterceptorMatches,
    adapter: InterceptorMatches,
    broker_state: HostState,
    adapter_state: HostState,
}

impl Chain {
    fn new() -> Self {
        let broker = responder("broker", REQUEST, 7);
        let adapter = responder("adapter", VALIDATED, 11);
        Self {
            broker_state: state(&broker),
            adapter_state: state(&adapter),
            broker,
            adapter,
        }
    }

    async fn validated(&mut self) -> IpcMessage {
        let request = admit(&mut self.broker, request());
        assert!(
            request.response_ticket.is_none(),
            "no early-response authority"
        );
        publish(&mut self.broker_state, request, VALIDATED)
            .await
            .unwrap()
    }

    async fn relayed(&mut self) -> IpcMessage {
        let validated = self.validated().await;
        let adapter = admit(&mut self.adapter, validated);
        assert!(
            adapter.response_ticket.is_none(),
            "adapter cannot publish native response"
        );
        publish(&mut self.adapter_state, adapter, RELAY)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn native_hook_reply_three_invocations_retain_exact_host_authority() {
    let mut chain = Chain::new();
    let relayed = chain.relayed().await;
    let owner = relayed.request_owner;
    let broker = admit(&mut chain.broker, relayed);
    assert!(broker.hook_reply_route.is_none());
    let response = publish(&mut chain.broker_state, broker, RESPONSE)
        .await
        .unwrap();
    assert_eq!(response.request_owner, owner);
    assert_eq!(response.principal.as_deref(), Some("alice"));
    assert!(response.response_ticket.as_ref().unwrap().matches_frame(
        &response.topic,
        "alice",
        owner,
        response.source_id
    ));
    assert!(response.hook_reply_route.is_none());
}

#[tokio::test]
async fn native_hook_reply_rejects_untrusted_or_retargeted_admission() {
    let matches = responder("broker", REQUEST, 7);
    let original = request();
    let mut invalid = Vec::new();
    for origin in [MessageOrigin::System, MessageOrigin::RemoteGateway] {
        let mut message = original.clone();
        message.origin = origin;
        invalid.push(message);
    }
    let mut message = original.clone();
    message.source_id = uuid::Uuid::new_v4();
    invalid.push(message);
    let mut message = original.clone();
    message.request_owner = None;
    invalid.push(message);
    let mut message = original.clone();
    message.principal = Some("bob".into());
    invalid.push(message);
    for (key, value) in [
        ("host", "codex"),
        ("delivery_id", "other.segment"),
        ("delivery_id", ""),
    ] {
        let mut message = original.clone();
        let IpcPayload::RawJson(payload) = &mut message.payload else {
            unreachable!()
        };
        payload[key] = value.into();
        invalid.push(message);
    }
    for message in invalid {
        assert!(reply::select_delivery(&mut matches.clone(), Some(&message)).is_err());
    }
    let mut ambiguous = matches.clone();
    ambiguous.extend(responder("other-broker", REQUEST, 9));
    assert!(reply::select_delivery(&mut ambiguous, Some(&original)).is_err());
}

#[tokio::test]
async fn native_hook_reply_cannot_be_forged_on_wire_or_cross_request() {
    let mut chain = Chain::new();
    let relayed = chain.relayed().await;
    let mut wire = serde_json::to_value(&relayed).unwrap();
    assert!(wire.get("hook_reply_route").is_none());
    wire["hook_reply_route"] = serde_json::json!({"phase":"Broker", "topic": RESPONSE});
    wire["response_ticket"] = serde_json::json!({"topic": RESPONSE});
    let decoded: IpcMessage = serde_json::from_value(wire).unwrap();
    assert!(decoded.hook_reply_route.is_none());
    assert!(decoded.response_ticket.is_none());
    // Without a host route, dispatch cannot grant a wildcard relay ticket.
    let decoded = admit(&mut chain.broker, decoded);
    assert!(matches!(
        publish(&mut chain.broker_state, decoded, RESPONSE).await,
        Err(ErrorCode::CapabilityDenied)
    ));

    let mut invalid = Vec::new();
    let mut changed = relayed.clone();
    changed.topic = Topic::from_raw("oracle.v1.hook.response.other");
    invalid.push(changed);
    let mut changed = relayed.clone();
    changed.principal = Some("bob".into());
    invalid.push(changed);
    let mut changed = relayed.clone();
    changed.request_owner = Some(RequestOwnerId::generate());
    invalid.push(changed);
    let mut changed = relayed.clone();
    changed.source_id = uuid::Uuid::new_v4();
    invalid.push(changed);
    for changed in invalid {
        assert!(reply::select_delivery(&mut chain.broker.clone(), Some(&changed)).is_err());
    }
    let mut restarted = chain.broker.clone();
    restarted[0].0 = RuntimeId::for_test(restarted[0].1.id().clone(), 8);
    assert!(reply::select_delivery(&mut restarted, Some(&relayed)).is_err());
}

#[tokio::test]
async fn native_hook_reply_fences_both_generations_between_hops() {
    let mut chain = Chain::new();
    let validated = chain.validated().await;
    let adapter = admit(&mut chain.adapter, validated);
    chain.adapter_state.runtime_generation = Some(12);
    assert!(matches!(
        publish(&mut chain.adapter_state, adapter.clone(), RELAY).await,
        Err(ErrorCode::CapabilityDenied)
    ));
    chain.adapter_state.runtime_generation = Some(11);
    let adapter_gate = chain.adapter[0].1.delivery_admission_gate().unwrap();
    adapter_gate.retire();
    assert!(matches!(
        publish(&mut chain.adapter_state, adapter, RELAY).await,
        Err(ErrorCode::CapabilityDenied)
    ));

    for retired_broker in [false, true] {
        let mut chain = Chain::new();
        let relayed = chain.relayed().await;
        let gate = if retired_broker {
            chain.broker[0].1.delivery_admission_gate().unwrap()
        } else {
            chain.adapter[0].1.delivery_admission_gate().unwrap()
        };
        gate.retire();
        assert!(reply::select_delivery(&mut chain.broker, Some(&relayed)).is_err());
    }
}

#[tokio::test]
async fn native_hook_reply_publish_as_cannot_inherit_route_and_wrong_suffix_is_denied() {
    let mut chain = Chain::new();
    let request = admit(&mut chain.broker, request());
    chain.broker_state.caller_context = Some(request);
    chain.broker_state.has_uplink_capability = true;
    chain.broker_state.ingress_principal = Some(astrid_core::PrincipalId::new("alice").unwrap());
    let frame = serde_json::json!({"topic":VALIDATED, "payload":{}}).to_string();
    chain.broker_state.ingress_publication =
        crate::engine::wasm::host_state::IngressPublication::from_frame(frame.as_bytes());
    let mut receiver = chain.broker_state.event_bus.subscribe_topic(VALIDATED);
    IpcHost::publish_as(
        &mut chain.broker_state,
        VALIDATED.into(),
        "{}".into(),
        "alice".into(),
    )
    .await
    .unwrap();
    let event = receiver.try_recv().unwrap();
    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("IPC")
    };
    assert!(message.hook_reply_route.is_none());

    let mut chain = Chain::new();
    let relay = chain.relayed().await;
    let broker = admit(&mut chain.broker, relay);
    assert!(matches!(
        publish(&mut chain.broker_state, broker, "astrid.v1.response.other").await,
        Err(ErrorCode::CapabilityDenied)
    ));
}

/// Runs the real guest publish host while the actual dispatcher consumer owns
/// the invocation. Only the guest business payload is a minimal test fixture.
pub(super) struct Forwarder {
    state: tokio::sync::Mutex<HostState>,
    topics: HashMap<String, String>,
}

impl Forwarder {
    pub(super) async fn forward(&self, caller: &IpcMessage) {
        let mut state = self.state.lock().await;
        state.caller_context = Some(caller.clone());
        let topic = self
            .topics
            .get(caller.topic.as_str())
            .expect("configured relay topic");
        IpcHost::publish(&mut *state, topic.clone(), "{}".into())
            .await
            .expect("real guest-host publish");
    }
}

#[tokio::test]
async fn native_hook_reply_roundtrip_uses_real_reserved_dispatch_queues() {
    let bus = Arc::new(EventBus::with_capacity(64));
    let mut registry = CapsuleRegistry::new();
    let principal = astrid_core::PrincipalId::default();
    for (name, topics) in [
        ("broker", vec![(REQUEST, VALIDATED), (RELAY, RESPONSE)]),
        ("adapter", vec![(VALIDATED, RELAY)]),
    ] {
        let mut host = minimal_host_state(tokio::runtime::Handle::current());
        host.event_bus = bus.as_ref().clone();
        host.ipc_publish_patterns = topics.iter().map(|(_, output)| (*output).into()).collect();
        let forwarder = Arc::new(Forwarder {
            state: tokio::sync::Mutex::new(host),
            topics: topics
                .iter()
                .map(|(input, output)| ((*input).into(), (*output).into()))
                .collect(),
        });
        let (mut capsule, _) = MockCapsule::new(name, topics[0].0);
        let definition = capsule
            .manifest
            .subscribes
            .get(topics[0].0)
            .unwrap()
            .clone();
        for (topic, _) in topics.iter().skip(1) {
            capsule
                .manifest
                .subscribes
                .insert((*topic).into(), definition.clone());
        }
        capsule.hook_forwarder = Some(Arc::clone(&forwarder));
        let id = capsule.id().clone();
        let hash = crate::registry::WasmHash::synthetic(name, "test");
        let runtime = registry
            .register_system_runtime(Box::new(capsule), hash, &principal)
            .unwrap();
        let mut state = forwarder.state.lock().await;
        state.capsule_uuid = crate::registry::capsule_source_uuid(&id, runtime.key().artifact());
        state.runtime_generation = Some(runtime.generation());
    }
    let dispatcher = EventDispatcher::new(Arc::new(RwLock::new(registry)), Arc::clone(&bus));
    let task = tokio::spawn(dispatcher.run());
    tokio::task::yield_now().await;
    let mut response = bus.subscribe_topic(RESPONSE);
    let mut request = request();
    request.principal = Some(principal.to_string());
    let IpcPayload::RawJson(payload) = &mut request.payload else {
        unreachable!()
    };
    payload["principal_id"] = principal.to_string().into();
    let owner = request.request_owner;
    bus.reserve_publication(AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("native_local"),
        message: request,
    })
    .await
    .unwrap()
    .publish()
    .unwrap();
    let event = tokio::time::timeout(Duration::from_secs(5), response.recv())
        .await
        .unwrap()
        .unwrap();
    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("IPC response")
    };
    assert_eq!(message.request_owner, owner);
    assert!(message.response_ticket.as_ref().unwrap().matches_frame(
        &message.topic,
        principal.as_str(),
        owner,
        message.source_id
    ));
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn native_hook_reply_retired_adapter_cannot_complete_an_admitted_relay() {
    let mut chain = Chain::new();
    let relay = chain.relayed().await;
    let caller = admit(&mut chain.broker, relay);
    let ticket = caller.response_ticket.as_ref().unwrap().clone();
    chain.adapter[0]
        .1
        .delivery_admission_gate()
        .unwrap()
        .retire();
    assert!(
        !ticket.is_live(),
        "queued native egress checks this same composite ticket"
    );
    assert!(matches!(
        publish(&mut chain.broker_state, caller, RESPONSE).await,
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[tokio::test]
async fn native_hook_reply_rejects_changed_validated_envelopes_and_broker_generation() {
    let mut chain = Chain::new();
    let validated = chain.validated().await;
    let mut invalid = Vec::new();
    let mut message = validated.clone();
    message.source_id = uuid::Uuid::new_v4();
    invalid.push(message);
    let mut message = validated.clone();
    message.principal = Some("bob".into());
    invalid.push(message);
    let mut message = validated.clone();
    message.request_owner = Some(RequestOwnerId::generate());
    invalid.push(message);
    let mut message = validated.clone();
    message.topic = Topic::from_raw("oracle.v1.hook.validated.codex");
    invalid.push(message);
    let mut message = validated;
    message.origin = MessageOrigin::System;
    invalid.push(message);
    for message in invalid {
        assert!(reply::select_delivery(&mut chain.adapter.clone(), Some(&message)).is_err());
    }
    let caller = admit(&mut chain.broker, request());
    chain.broker_state.runtime_generation = Some(8);
    assert!(matches!(
        publish(&mut chain.broker_state, caller, VALIDATED).await,
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[test]
fn native_hook_reply_empty_selection_preserves_shared_unhandled_and_ordinary_payloads() {
    for handled in [false, true] {
        let mut matches = if handled {
            responder("observer", "ordinary.event", 7)
        } else {
            Vec::new()
        };
        let original = Arc::new(IpcMessage::new(
            Topic::from_raw("ordinary.event"),
            IpcPayload::RawJson(serde_json::json!({"data":"payload".repeat(1024)})),
            uuid::Uuid::nil(),
        ));
        let selected = reply::attach_selected_ticket(&mut matches, Some(Arc::clone(&original)))
            .expect("ordinary selection succeeds")
            .expect("original message");
        assert!(
            Arc::ptr_eq(&original, &selected),
            "no authority change must retain the Arc, handled={handled}"
        );
    }
}

#[test]
fn native_hook_reply_empty_selection_clears_stale_ticket_without_reusing_arc() {
    let owner = RequestOwnerId::generate();
    let gate = astrid_events::RouteAdmissionGate::published();
    for handled in [false, true] {
        let mut matches = if handled {
            responder("observer", "ordinary.event", 7)
        } else {
            Vec::new()
        };
        let mut original = IpcMessage::new(
            Topic::from_raw("ordinary.event"),
            IpcPayload::RawJson(serde_json::json!({"data":"preserved"})),
            uuid::Uuid::nil(),
        );
        original.response_ticket = gate.response_ticket(
            Topic::kernel_response("old-request"),
            "alice".into(),
            owner,
            uuid::Uuid::new_v4(),
            7,
        );
        let original = Arc::new(original);
        let selected = reply::attach_selected_ticket(&mut matches, Some(Arc::clone(&original)))
            .unwrap()
            .unwrap();
        assert!(!Arc::ptr_eq(&original, &selected));
        assert!(original.response_ticket.is_some());
        assert!(selected.response_ticket.is_none());
        assert!(selected.hook_reply_route.is_none());
        assert_eq!(original.payload, selected.payload);
    }
}

#[tokio::test]
async fn native_hook_reply_selected_broker_clears_relay_route_without_reusing_arc() {
    let mut chain = Chain::new();
    let original = Arc::new(chain.relayed().await);
    let selected = reply::attach_selected_ticket(&mut chain.broker, Some(Arc::clone(&original)))
        .unwrap()
        .unwrap();
    assert!(!Arc::ptr_eq(&original, &selected));
    assert!(original.hook_reply_route.is_some());
    assert!(original.response_ticket.is_none());
    assert!(selected.hook_reply_route.is_none());
    assert!(selected.response_ticket.is_some());
    assert_eq!(original.payload, selected.payload);
}
