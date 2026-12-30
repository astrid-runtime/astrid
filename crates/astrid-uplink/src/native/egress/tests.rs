use astrid_events::EventMetadata;
use astrid_types::Topic;
use astrid_types::ipc::{IpcMessage, IpcPayload};

use super::*;

#[test]
fn forged_and_retired_broker_replies_never_reach_native_socket() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let mut socket = registry.subscribe("alice".to_owned(), None, owner);
    let topic = Topic::kernel_response("request-id");
    let source = uuid::Uuid::new_v4();
    let reply = || {
        IpcMessage::new(
            topic.clone(),
            IpcPayload::RawJson(serde_json::json!({"kind":"tool.call"})),
            source,
        )
        .with_principal("alice")
        .with_request_owner(owner)
    };
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("wasm_guest"),
        message: reply(),
    });
    assert!(matches!(socket.try_recv(), Err(TryRecvError::Empty)));

    let gate = astrid_events::RouteAdmissionGate::published();
    let mut selected = reply();
    selected.response_ticket =
        gate.response_ticket(topic.clone(), "alice".to_owned(), owner, source, 7);
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("wasm_guest"),
        message: selected,
    });
    gate.retire();
    assert!(matches!(socket.try_recv(), Err(TryRecvError::Empty)));

    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("kernel_router"),
        message: reply(),
    });
    assert!(
        socket.try_recv().is_ok(),
        "native kernel producer remains valid"
    );
}

#[test]
fn terminal_failure_is_delivered_only_to_its_captured_owner() {
    let owner = RequestOwnerId::generate();
    let foreign = RequestOwnerId::generate();
    let request = IpcMessage::new(
        Topic::from_raw("astrid.v1.request.example"),
        IpcPayload::RawJson(serde_json::json!({"req_id":"1234567890abcdef1234567890abcdef"})),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner)
    .with_origin(astrid_types::ipc::MessageOrigin::LocalSocket);
    let reply = astrid_types::ipc::request_failure::RequestFailureBinding::capture(&request)
        .unwrap()
        .message("deadline exceeded");
    assert!(request_owner_allows(&reply, owner));
    assert!(!request_owner_allows(&reply, foreign));
}

#[test]
fn same_device_management_reply_reaches_only_the_requesting_socket() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let peer_owner = RequestOwnerId::generate();
    let mut requesting = registry.subscribe("alice".to_owned(), Some("device-a".to_owned()), owner);
    let mut peer = registry.subscribe("alice".to_owned(), Some("device-a".to_owned()), peer_owner);
    let mut message = IpcMessage::new(
        Topic::from_raw("astrid.v1.response.status.request-a"),
        IpcPayload::RawJson(serde_json::json!({"status":"Success"})),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner);
    message.device_key_id = Some("device-a".to_owned());
    let _ = bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("kernel_router"),
        message,
    });
    assert!(requesting.try_recv().is_ok());
    assert!(matches!(peer.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn unowned_management_replies_never_enter_native_socket_queues() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let mut socket = registry.subscribe("alice".to_owned(), None, owner);
    let mut sibling = registry.subscribe("alice".to_owned(), None, RequestOwnerId::generate());
    for topic in [
        "astrid.v1.response.status.request-a",
        "astrid.v1.admin.response.agent.list",
    ] {
        let message = IpcMessage::new(
            Topic::from_raw(topic),
            IpcPayload::RawJson(serde_json::json!({"status":"Success"})),
            uuid::Uuid::nil(),
        )
        .with_principal("alice");
        let _ = bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message,
        });
        assert!(
            matches!(socket.try_recv(), Err(TryRecvError::Empty)),
            "{topic}"
        );
        assert!(
            matches!(sibling.try_recv(), Err(TryRecvError::Empty)),
            "{topic}"
        );
    }
}

#[test]
fn unanswered_human_requests_have_a_bounded_lifetime_on_the_connection() {
    let queue = EgressQueue::new();
    let owner = RequestOwnerId::generate();
    for index in 0..=CLIENT_EGRESS_CAPACITY {
        queue.enqueue(
            Arc::new(AstridEvent::Ipc {
                metadata: EventMetadata::new("test"),
                message: IpcMessage::new(
                    Topic::approval_request(),
                    IpcPayload::GrantRequired {
                        request_id: index.to_string(),
                        request_owner: owner.to_string(),
                        principal: "alice".to_owned(),
                        capsule_id: "test".to_owned(),
                    },
                    uuid::Uuid::nil(),
                )
                .with_principal("alice")
                .with_request_owner(owner),
            }),
            1,
        );
        if index < CLIENT_EGRESS_CAPACITY {
            assert!(queue.try_recv().is_ok());
        }
    }
    assert_eq!(queue.try_recv().err(), Some(TryRecvError::Lagged));
    let state = queue.state.lock().expect("state");
    assert!(state.human_replies.is_empty());
    assert_eq!(state.human_reply_bytes, 0);
}

fn event() -> Arc<AstridEvent> {
    Arc::new(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("astrid.v1.response.test"),
            IpcPayload::RawJson(serde_json::json!({"ok": true})),
            uuid::Uuid::nil(),
        )
        .with_principal("alice"),
    })
}

#[tokio::test]
async fn byte_budget_fail_closes_and_releases_retained_events() {
    let queue = EgressQueue::new();
    queue.enqueue(event(), CLIENT_EGRESS_BYTE_BUDGET);
    queue.enqueue(event(), 1);

    assert!(matches!(queue.recv().await, Err(RecvError::Lagged)));
    let state = queue
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(state.events.is_empty());
    assert_eq!(state.bytes, 0);
}

#[tokio::test]
async fn request_owned_event_reaches_only_the_originating_connection() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let other_owner = RequestOwnerId::generate();
    let mut origin = registry.subscribe("alice".to_owned(), None, owner);
    let mut peer = registry.subscribe("alice".to_owned(), None, other_owner);

    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("astrid.v1.approval"),
            IpcPayload::ApprovalRequired {
                request_id: "request-1".to_owned(),
                request_owner: owner.to_string(),
                action: "run".to_owned(),
                resource: "command".to_owned(),
                reason: "test".to_owned(),
            },
            uuid::Uuid::nil(),
        )
        .with_principal("alice")
        .with_request_owner(owner),
    });

    let delivered = tokio::time::timeout(std::time::Duration::from_secs(1), origin.recv())
        .await
        .expect("originating connection receives its approval")
        .expect("egress remains open");
    let message = event_message(&delivered).expect("approval IPC");
    assert_eq!(message.request_owner, Some(owner));
    assert!(matches!(peer.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn ownerless_approval_reaches_no_native_connection() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let mut client = registry.subscribe("alice".to_owned(), None, owner);

    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("astrid.v1.approval"),
            IpcPayload::ApprovalRequired {
                request_id: "request-1".to_owned(),
                request_owner: owner.to_string(),
                action: "run".to_owned(),
                resource: "command".to_owned(),
                reason: "test".to_owned(),
            },
            uuid::Uuid::nil(),
        )
        .with_principal("alice"),
    });

    assert!(matches!(client.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn forged_or_internally_inconsistent_approval_reaches_no_native_connection() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let mut client = registry.subscribe("alice".to_owned(), None, owner);

    for (source_id, payload_owner) in [
        (uuid::Uuid::new_v4(), owner.to_string()),
        (uuid::Uuid::nil(), RequestOwnerId::generate().to_string()),
    ] {
        bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message: IpcMessage::new(
                Topic::from_raw("astrid.v1.approval"),
                IpcPayload::ApprovalRequired {
                    request_id: "request-1".to_owned(),
                    request_owner: payload_owner,
                    action: "run".to_owned(),
                    resource: "command".to_owned(),
                    reason: "test".to_owned(),
                },
                source_id,
            )
            .with_principal("alice")
            .with_request_owner(owner),
        });
    }

    assert!(matches!(client.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn malformed_typed_approval_reaches_no_native_connection() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let mut client = registry.subscribe("alice".to_owned(), None, owner);

    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::approval_request(),
            IpcPayload::Custom {
                data: serde_json::json!({
                    "type": "approval_required",
                    "request_id": "request-1",
                    "action": "run",
                    "resource": "command",
                    "reason": "missing payload owner"
                }),
            },
            uuid::Uuid::nil(),
        )
        .with_principal("alice")
        .with_request_owner(owner),
    });

    assert!(matches!(client.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn one_turn_per_principal_session_until_terminal_publication() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let mut first = registry.subscribe("alice".to_owned(), None, RequestOwnerId::generate());
    let mut second = registry.subscribe("alice".to_owned(), None, RequestOwnerId::generate());

    assert!(first.begin_turn("session-1"));
    assert!(!second.begin_turn("session-1"));
    assert!(second.begin_turn("session-2"));

    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("agent.v1.response"),
            IpcPayload::AgentResponse {
                text: "done".to_owned(),
                is_final: true,
                session_id: "session-1".to_owned(),
            },
            uuid::Uuid::nil(),
        )
        .with_principal("alice")
        .with_request_owner(first.turn_owner().expect("first turn owner")),
    });

    assert_eq!(first.session(), None);
    assert!(!second.begin_turn("session-1"));
    assert!(first.try_recv().is_ok(), "owner receives its terminal");

    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("agent.v1.response"),
            IpcPayload::AgentResponse {
                text: "done".to_owned(),
                is_final: true,
                session_id: "session-2".to_owned(),
            },
            uuid::Uuid::nil(),
        )
        .with_principal("alice")
        .with_request_owner(second.turn_owner().expect("second turn owner")),
    });
    assert_eq!(second.session(), None);
    assert!(
        second.try_recv().is_ok(),
        "second owner receives its terminal"
    );
    assert!(second.begin_turn("session-1"));

    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::from_raw("agent.v1.stream.delta"),
            IpcPayload::RawJson(serde_json::json!({
                "session_id": "session-1",
                "delta": "new"
            })),
            uuid::Uuid::nil(),
        )
        .with_principal("alice")
        .with_request_owner(second.turn_owner().expect("new turn owner")),
    });
    assert!(matches!(first.try_recv(), Err(TryRecvError::Empty)));
    assert!(
        second.try_recv().is_ok(),
        "only the new owner receives deltas"
    );
}

#[test]
fn dropping_turn_owner_releases_only_its_admission() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let first = registry.subscribe("alice".to_owned(), None, RequestOwnerId::generate());
    let second = registry.subscribe("alice".to_owned(), None, RequestOwnerId::generate());

    assert!(first.begin_turn("session-1"));
    drop(first);
    assert!(second.begin_turn("session-1"));
}

fn hook_relay_ticket(
    broker: &astrid_events::RouteAdmissionGate,
    adapter: &astrid_events::RouteAdmissionGate,
    owner: RequestOwnerId,
    broker_source: uuid::Uuid,
) -> astrid_types::ipc::ResponseTicket {
    use astrid_types::ipc::{HookReplyRoute, MessageOrigin};
    let response = Topic::kernel_response("hook-delivery");
    let validated = Topic::from_raw("oracle.v1.hook.validated.claude");
    let relay = Topic::from_raw("oracle.v1.hook.response.hook-delivery");
    let broker_ticket = broker
        .response_ticket(response.clone(), "alice".into(), owner, broker_source, 7)
        .unwrap();
    let route =
        HookReplyRoute::from_host_selection(broker_ticket, validated.clone(), relay.clone())
            .forward(&validated, "alice", Some(owner), broker_source, Some(7))
            .unwrap();
    let message = |topic, source| {
        IpcMessage::new(topic, IpcPayload::RawJson(serde_json::json!({})), source)
            .with_principal("alice")
            .with_request_owner(owner)
            .with_origin(MessageOrigin::LocalSocket)
    };
    let adapter_source = uuid::Uuid::new_v4();
    let adapter_ticket = adapter
        .response_ticket(response, "alice".into(), owner, adapter_source, 11)
        .unwrap();
    let route = route
        .select_adapter(&message(validated, broker_source), adapter_ticket)
        .unwrap()
        .forward(&relay, "alice", Some(owner), adapter_source, Some(11))
        .unwrap();
    route
        .select_broker(&message(relay, adapter_source), broker_source, 7)
        .unwrap()
}

#[tokio::test]
async fn hook_reply_adapter_retirement_after_publication_fences_native_dequeue() {
    for asynchronous in [false, true] {
        let bus = Arc::new(EventBus::new());
        let registry = Registry::install(&bus);
        let owner = RequestOwnerId::generate();
        let mut socket = registry.subscribe("alice".into(), None, owner);
        let broker = astrid_events::RouteAdmissionGate::published();
        let adapter = astrid_events::RouteAdmissionGate::published();
        let source = uuid::Uuid::new_v4();
        let ticket = hook_relay_ticket(&broker, &adapter, owner, source);
        let message = || {
            let mut reply = IpcMessage::new(
                Topic::kernel_response("hook-delivery"),
                IpcPayload::RawJson(serde_json::json!({"decision":"allow"})),
                source,
            )
            .with_principal("alice")
            .with_request_owner(owner);
            reply.response_ticket = Some(ticket.clone());
            AstridEvent::Ipc {
                metadata: EventMetadata::new("wasm_guest"),
                message: reply,
            }
        };
        bus.publish(message());
        assert!(
            socket.try_recv().is_ok(),
            "live selected relay reaches native egress"
        );
        bus.publish(message());
        assert_eq!(
            socket.queue.state.lock().unwrap().events.len(),
            1,
            "real native egress enqueued the already-published reply"
        );
        adapter.retire();
        assert!(broker.is_published(), "only the adapter has retired");
        if asynchronous {
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(50), socket.recv())
                    .await
                    .is_err()
            );
        } else {
            assert!(matches!(socket.try_recv(), Err(TryRecvError::Empty)));
        }
    }
}
