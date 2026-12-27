use std::sync::Arc;
use std::time::Duration;

use astrid_core::kernel_api::MissingImport;
use astrid_events::ipc::IpcPayload as BusIpcPayload;
use astrid_events::ipc::{IpcMessage, IpcPayload, RequestOwnerId, Topic};
use astrid_events::{AstridEvent, EventMetadata};
use futures::StreamExt;
use uuid::Uuid;

use super::*;

fn device_caller() -> CallerContext {
    CallerContext {
        principal: astrid_core::PrincipalId::new("agent-alice").unwrap(),
        principal_uid: None,
        issued_at_epoch: 1,
        expires_at_epoch: 60,
        registration_id: None,
        device_key_id: Some("0123456789abcdef".to_owned()),
        request_owner: RequestOwnerId::generate(),
    }
}

fn control_caller(owner: RequestOwnerId) -> CallerContext {
    CallerContext {
        principal_uid: Some(PrincipalUid::from_bytes([3; 32])),
        registration_id: Some(Uuid::new_v4().to_string().parse().unwrap()),
        request_owner: owner,
        ..device_caller()
    }
}

/// The fail-fast `error` payload must name exactly which piece of the
/// loop is missing, so the client gets an actionable signal instead of a
/// 5-minute silent wait.
#[test]
fn unready_payload_names_missing_pieces() {
    let report = AgentLoopReadiness {
        ready: false,
        prompt_subscribers: vec![],
        response_publishers: vec!["loop".to_string()],
        unsatisfied_required_imports: vec![MissingImport {
            capsule: "loop".to_string(),
            namespace: "astrid".to_string(),
            interface: "llm".to_string(),
            requirement: "^1.0".to_string(),
        }],
        loaded_capsules: vec!["loop".to_string()],
    };
    let payload = unready_payload(&report);
    assert_eq!(payload["error"], "agent loop not ready");
    assert_eq!(payload["missing"]["prompt_subscriber"], true);
    assert_eq!(payload["missing"]["response_publisher"], false);
    let imports = payload["missing"]["unsatisfied_imports"]
        .as_array()
        .expect("unsatisfied_imports is an array");
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0], "astrid:llm (^1.0)");
}

/// A ready report still serializes. `unready_payload` is only called on the
/// not-ready path, but it must not panic on a ready one.
#[test]
fn unready_payload_ready_report_reports_no_missing() {
    let report = AgentLoopReadiness {
        ready: true,
        prompt_subscribers: vec!["loop".to_string()],
        response_publishers: vec!["loop".to_string()],
        unsatisfied_required_imports: vec![],
        loaded_capsules: vec!["loop".to_string()],
    };
    let payload = unready_payload(&report);
    assert_eq!(payload["missing"]["prompt_subscriber"], false);
    assert_eq!(payload["missing"]["response_publisher"], false);
    assert_eq!(
        payload["missing"]["unsatisfied_imports"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

fn ipc_event_for_forwarding(
    topic: &'static str,
    principal: &str,
    payload: serde_json::Value,
) -> Arc<AstridEvent> {
    Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::new("test::agent-forward"),
        message: IpcMessage::new(
            Topic::from_raw(topic),
            IpcPayload::RawJson(payload),
            Uuid::nil(),
        )
        .with_principal(principal.to_string()),
    })
}

#[test]
fn forward_event_rejects_same_session_wrong_principal() {
    let event = ipc_event_for_forwarding(
        "agent.v1.response",
        "bob",
        serde_json::json!({
            "session_id": "session-1",
            "text": "not alice's response",
        }),
    );

    assert!(
        forward_event(&event, "alice", "session-1", "response").is_none(),
        "same-session events from a different principal must not be streamed"
    );
}

#[test]
fn forward_event_rejects_wrong_principal_elicit_without_session_filter() {
    let event = ipc_event_for_forwarding(
        "astrid.v1.elicit",
        "bob",
        serde_json::json!({
            "request_id": "rid-1",
            "prompt": "secret question",
        }),
    );

    assert!(
        forward_event(&event, "alice", "", "elicit").is_none(),
        "elicit events without a session id still need principal isolation"
    );
}

#[test]
fn forward_event_accepts_matching_principal_and_session() {
    let event = ipc_event_for_forwarding(
        "agent.v1.stream.delta",
        "alice",
        serde_json::json!({
            "session_id": "session-1",
            "delta": "hello",
        }),
    );

    assert!(
        forward_event(&event, "alice", "session-1", "delta").is_some(),
        "matching principal and session events should still stream"
    );
}

/// `publish_elicit_response` must publish an `ElicitResponse` onto the
/// per-request reply topic carrying the `request_id`, the value/values, and
/// the caller's principal.
#[tokio::test]
async fn elicit_response_publishes_stamped_reply_on_topic() {
    let bus = astrid_events::EventBus::with_capacity(64);
    let request_id = Uuid::new_v4();
    let topic = Topic::elicit_response(request_id);
    let mut rx = bus.subscribe_topic(topic.as_str());

    let caller = device_caller();
    bus.publish(elicit_reply_event(
        &caller,
        ElicitResponseRequest {
            request_id,
            value: Some("hello".to_string()),
            values: None,
        },
    ));

    let event = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("reply observed within timeout")
        .expect("bus open");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected an IPC event");
    };
    assert_eq!(
        message.principal.as_deref(),
        Some("agent-alice"),
        "reply must carry the caller's verified principal"
    );
    assert_eq!(message.device_key_id, caller.device_key_id);
    assert_eq!(message.request_owner, Some(caller.request_owner));
    assert_eq!(
        message.origin,
        astrid_events::ipc::MessageOrigin::RemoteGateway
    );
    match &message.payload {
        BusIpcPayload::ElicitResponse {
            request_id: got_id,
            value,
            values,
        } => {
            assert_eq!(*got_id, request_id, "request_id must round-trip");
            assert_eq!(value.as_deref(), Some("hello"));
            assert!(values.is_none());
        },
        other => panic!("expected ElicitResponse, got {other:?}"),
    }
}

#[test]
fn elicit_stream_binds_the_prompt_to_its_host_and_durable_owner() {
    use astrid_events::ipc::{OnboardingField, OnboardingFieldType};

    let a = PrincipalUid::from_bytes([1; 32]);
    let b = PrincipalUid::from_bytes([2; 32]);
    let mut message = IpcMessage::new(
        Topic::elicit_request(),
        IpcPayload::ElicitRequest {
            request_id: Uuid::new_v4(),
            capsule_id: "test".into(),
            field: OnboardingField {
                key: "answer".into(),
                prompt: "Answer".into(),
                description: None,
                field_type: OnboardingFieldType::Text,
                default: None,
                placeholder: None,
            },
        },
        Uuid::nil(),
    )
    .with_principal("agent-alice");
    let event = |message| AstridEvent::Ipc {
        metadata: EventMetadata::new("fixture"),
        message,
    };

    assert!(forward_elicit_request(&event(message.clone()), "agent-alice", None).is_some());
    assert!(forward_elicit_request(&event(message.clone()), "agent-alice", Some(a)).is_none());
    message.transport_principal_uid = Some(*a.as_bytes());
    assert!(forward_elicit_request(&event(message.clone()), "agent-alice", Some(a)).is_some());
    assert!(forward_elicit_request(&event(message.clone()), "agent-alice", Some(b)).is_none());
    assert!(forward_elicit_request(&event(message.clone()), "agent-alice", None).is_none());
    message.source_id = Uuid::new_v4();
    assert!(forward_elicit_request(&event(message), "agent-alice", Some(a)).is_none());
}

/// A cancellation (both `value` and `values` `None`) round-trips as the
/// host's cancel sentinel; the endpoint must be able to express it.
#[tokio::test]
async fn elicit_response_cancellation_round_trips() {
    let bus = astrid_events::EventBus::with_capacity(64);
    let request_id = Uuid::new_v4();
    let mut rx = bus.subscribe_topic(Topic::elicit_response(request_id).as_str());

    let caller = device_caller();
    bus.publish(elicit_reply_event(
        &caller,
        ElicitResponseRequest {
            request_id,
            value: None,
            values: None,
        },
    ));

    let event = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("reply observed")
        .expect("bus open");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected IPC event");
    };
    match &message.payload {
        BusIpcPayload::ElicitResponse { value, values, .. } => {
            assert!(
                value.is_none() && values.is_none(),
                "cancellation = both None (host cancel sentinel)"
            );
        },
        other => panic!("expected ElicitResponse, got {other:?}"),
    }
}

/// REGRESSION: `value` and `values` are mutually exclusive. A body carrying
/// both must be rejected before it reaches the bus.
#[test]
fn elicit_response_rejects_both_value_and_values() {
    let request_id = Uuid::new_v4();
    let both = ElicitResponseRequest {
        request_id,
        value: Some("scalar".to_string()),
        values: Some(vec!["array".to_string()]),
    };
    assert!(both.validate().is_err(), "both set must be rejected");

    assert!(
        ElicitResponseRequest {
            request_id,
            value: Some("v".into()),
            values: None
        }
        .validate()
        .is_ok(),
        "scalar answer is valid"
    );
    assert!(
        ElicitResponseRequest {
            request_id,
            value: None,
            values: Some(vec!["a".into()])
        }
        .validate()
        .is_ok(),
        "array answer is valid"
    );
    assert!(
        ElicitResponseRequest {
            request_id,
            value: None,
            values: None
        }
        .validate()
        .is_ok(),
        "cancel sentinel (both None) is valid"
    );
}

#[tokio::test]
async fn approval_response_publishes_stamped_reply_on_topic() {
    let bus = astrid_events::EventBus::with_capacity(64);
    let request_id = Uuid::new_v4().to_string();
    let caller = device_caller();
    let mut rx = bus.subscribe_topic(Topic::approval_response(&request_id).as_str());

    publish_approval_response(
        &bus,
        &caller,
        ApprovalResponseRequest {
            request_id: request_id.clone(),
            decision: "approve_session".to_string(),
            reason: Some("ok for this run".to_string()),
        },
        &crate::auth::test_state(),
    );

    let event = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("reply observed")
        .expect("bus open");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected IPC event");
    };
    assert_eq!(message.principal.as_deref(), Some("agent-alice"));
    assert_eq!(message.request_owner, Some(caller.request_owner));
    assert_eq!(message.device_key_id, caller.device_key_id);
    assert_eq!(
        message.origin,
        astrid_events::ipc::MessageOrigin::RemoteGateway
    );
    match &message.payload {
        BusIpcPayload::ApprovalResponse {
            request_id: got_id,
            decision,
            reason,
        } => {
            assert_eq!(got_id, &request_id);
            assert_eq!(decision, "approve_session");
            assert_eq!(reason.as_deref(), Some("ok for this run"));
        },
        other => panic!("expected ApprovalResponse, got {other:?}"),
    }
}

#[test]
fn approval_response_rejects_unsupported_decisions() {
    let valid = ApprovalResponseRequest {
        request_id: "req-1".to_string(),
        decision: "deny".to_string(),
        reason: None,
    };
    assert!(valid.validate().is_ok());

    let empty_id = ApprovalResponseRequest {
        request_id: String::new(),
        decision: "approve".to_string(),
        reason: None,
    };
    assert!(empty_id.validate().is_err());

    let invalid_decision = ApprovalResponseRequest {
        request_id: "req-1".to_string(),
        decision: "maybe".to_string(),
        reason: None,
    };
    assert!(invalid_decision.validate().is_err());
}

#[test]
fn control_request_stream_filters_to_caller_principal() {
    let owner = RequestOwnerId::generate();
    let peer_owner = RequestOwnerId::generate();
    let caller = control_caller(owner);
    let own_request = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::ApprovalRequired {
                request_id: "req-1".to_string(),
                request_owner: owner.to_string(),
                action: "run".to_string(),
                resource: "command".to_string(),
                reason: "needs consent".to_string(),
            },
            Uuid::nil(),
        )
        .with_principal("agent-alice")
        .with_request_owner(owner),
    });
    let peer_request = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::ApprovalRequired {
                request_id: "req-2".to_string(),
                request_owner: peer_owner.to_string(),
                action: "run".to_string(),
                resource: "other command".to_string(),
                reason: "needs consent".to_string(),
            },
            Uuid::nil(),
        )
        .with_principal("agent-bob")
        .with_request_owner(peer_owner),
    });
    let grant_request = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: caller.stamp_ipc(IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::GrantRequired {
                request_id: "grant-1".to_string(),
                request_owner: owner.to_string(),
                principal: "agent-alice".to_string(),
                capsule_id: "astrid-capsule-extra".to_string(),
            },
            Uuid::nil(),
        )),
    });
    let forged_grant_request = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: caller.stamp_ipc(IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::GrantRequired {
                request_id: "grant-2".to_string(),
                request_owner: peer_owner.to_string(),
                principal: "agent-alice".to_string(),
                capsule_id: "astrid-capsule-extra".to_string(),
            },
            Uuid::new_v4(),
        )),
    });
    let mismatched_grant_request = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: caller.stamp_ipc(IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::GrantRequired {
                request_id: "grant-3".to_string(),
                request_owner: owner.to_string(),
                principal: "agent-bob".to_string(),
                capsule_id: "astrid-capsule-extra".to_string(),
            },
            Uuid::nil(),
        )),
    });

    assert!(forward_control_request(&own_request, &caller, "approval").is_some());
    assert!(forward_control_request(&peer_request, &caller, "approval").is_none());
    assert!(forward_control_request(&grant_request, &caller, "approval").is_some());
    assert!(forward_control_request(&forged_grant_request, &caller, "approval").is_none());
    assert!(forward_control_request(&mismatched_grant_request, &caller, "approval").is_none());
}

#[tokio::test]
async fn gateway_grant_stream_and_reply_use_the_same_bearer_generation() {
    let mut state = crate::auth::test_state();
    let claims = control_caller(RequestOwnerId::generate());
    let directory = astrid_storage::PrincipalDirectory::default();
    directory
        .register(claims.principal.clone(), claims.principal_uid.unwrap())
        .unwrap();
    let bus = Arc::new(astrid_events::EventBus::new());
    let gateway = Arc::get_mut(&mut state).unwrap();
    gateway.principal_directory = Some(directory);
    gateway.event_bus = Some(Arc::clone(&bus));
    let bearer = crate::auth::mint_bound_device_bearer(
        &state.signing.signer,
        &claims.principal,
        claims.device_key_id.as_deref().unwrap(),
        claims.registration_id,
        claims.principal_uid,
        600,
    );
    let caller = crate::auth::verify_bearer(&state, &bearer).unwrap();
    let request_id = Uuid::new_v4().to_string();
    let offer = caller.stamp_ipc(IpcMessage::new(
        Topic::approval_request(),
        IpcPayload::GrantRequired {
            request_id: request_id.clone(),
            request_owner: caller.request_owner.to_string(),
            principal: caller.principal.to_string(),
            capsule_id: "tools".into(),
        },
        Uuid::nil(),
    ));
    let event = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: offer.clone(),
    });
    assert!(forward_control_request(&event, &caller, "approval").is_some());
    let replacement = CallerContext {
        registration_id: Some(Uuid::new_v4().to_string().parse().unwrap()),
        ..caller.clone()
    };
    assert!(forward_control_request(&event, &replacement, "approval").is_none());

    let mut responses = bus.subscribe_topic(Topic::approval_response(&request_id).as_str());
    let request = Request::post("/api/agent/approval-response")
        .header("content-type", "application/json")
        .extension(caller.clone())
        .body(axum::body::Body::from(
            serde_json::json!({
                "request_id": request_id,
                "decision": "approve"
            })
            .to_string(),
        ))
        .unwrap();
    let acknowledgment = post_approval_response(State(Arc::clone(&state)), request)
        .await
        .unwrap()
        .into_response();
    assert_eq!(acknowledgment.status(), StatusCode::ACCEPTED);
    let response = responses.try_recv().expect("published response");
    let AstridEvent::Ipc { message, metadata } = response.as_ref() else {
        panic!("expected the gateway reply event");
    };
    assert_eq!(message.request_owner, offer.request_owner);
    assert_eq!(message.origin, offer.origin);
    assert_eq!(
        message.transport_principal_uid,
        offer.transport_principal_uid
    );
    assert_eq!(message.device_stamp(), offer.device_stamp());
    let authority = metadata
        .grant_reply_authority(message)
        .expect("host-bound response");
    assert_eq!(authority.with_live(|| 7), Some(7));
    assert_grant_reply_rejects_rebinding(&state, &caller, &replacement, message, metadata);

    state
        .revoked_key_ids
        .write()
        .unwrap()
        .insert(caller.device_key_id.unwrap(), u64::MAX);
    assert_eq!(authority.with_live(|| 8), None);
}

fn assert_grant_reply_rejects_rebinding(
    state: &Arc<GatewayState>,
    caller: &CallerContext,
    replacement: &CallerContext,
    message: &IpcMessage,
    metadata: &EventMetadata,
) {
    let (stamped, receipt) = caller.stamp_grant_reply(state, message.clone());
    assert!(
        EventMetadata::default()
            .with_gateway_grant_reply(&stamped, receipt.clone())
            .grant_reply_authority(&stamped)
            .is_some()
    );
    let mut other_uid = message.clone();
    other_uid.transport_principal_uid = Some([4; 32]);
    let mut other_key = message.clone();
    other_key.device_key_id = Some("fedcba9876543210".into());
    let altered = [
        replacement.stamp_ipc(message.clone()),
        message
            .clone()
            .with_request_owner(RequestOwnerId::generate()),
        message.clone().with_principal("agent-bob"),
        other_uid,
        other_key,
    ];
    for altered in altered {
        assert!(metadata.grant_reply_authority(&altered).is_none());
        assert!(
            EventMetadata::default()
                .with_gateway_grant_reply(&altered, receipt.clone())
                .grant_reply_authority(&altered)
                .is_none()
        );
    }
}

#[test]
fn control_request_stream_never_forwards_approval_responses() {
    let owner = RequestOwnerId::generate();
    let response = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: IpcMessage::new(
            Topic::approval_response("req-1"),
            IpcPayload::ApprovalResponse {
                request_id: "req-1".to_string(),
                decision: "approve".to_string(),
                reason: None,
            },
            Uuid::nil(),
        )
        .with_principal("agent-alice")
        .with_request_owner(owner),
    });

    assert!(forward_control_request(&response, &control_caller(owner), "approval").is_none());
}

#[test]
fn control_request_stream_rejects_another_bearer_session_for_the_same_principal() {
    let expected_owner = RequestOwnerId::generate();
    let peer_owner = RequestOwnerId::generate();
    let peer_request = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::ApprovalRequired {
                request_id: "req-peer".to_string(),
                request_owner: peer_owner.to_string(),
                action: "run".to_string(),
                resource: "peer command".to_string(),
                reason: "needs consent".to_string(),
            },
            Uuid::nil(),
        )
        .with_principal("agent-alice")
        .with_request_owner(peer_owner),
    });

    assert!(
        forward_control_request(&peer_request, &control_caller(expected_owner), "approval")
            .is_none()
    );
}

#[test]
fn control_request_stream_rejects_wrong_principal_even_with_matching_owner() {
    let owner = RequestOwnerId::generate();
    let request = Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::default(),
        message: IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::ApprovalRequired {
                request_id: "req-peer".to_string(),
                request_owner: owner.to_string(),
                action: "run".to_string(),
                resource: "peer command".to_string(),
                reason: "needs consent".to_string(),
            },
            Uuid::nil(),
        )
        .with_principal("agent-bob")
        .with_request_owner(owner),
    });

    assert!(forward_control_request(&request, &control_caller(owner), "approval").is_none());
}

/// The fail-fast stream emits exactly one `error` event and then closes.
#[tokio::test]
async fn unready_stream_emits_single_event_then_closes() {
    let report = AgentLoopReadiness {
        ready: false,
        prompt_subscribers: vec![],
        response_publishers: vec![],
        unsatisfied_required_imports: vec![],
        loaded_capsules: vec![],
    };
    let mut stream = unready_event_stream(&report);
    let _first = stream.next().await.expect("one event").expect("infallible");
    assert!(
        stream.next().await.is_none(),
        "fail-fast stream must close after one event, not wait the timeout"
    );
}
