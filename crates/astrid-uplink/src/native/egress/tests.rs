use astrid_events::EventMetadata;
use astrid_events::ipc::DeviceStamp;
use astrid_types::Topic;
use astrid_types::ipc::{IpcMessage, IpcPayload};

use super::*;

#[test]
fn forged_and_retired_broker_replies_never_reach_native_socket() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let mut socket = registry.subscribe("alice".to_owned(), DeviceStamp::default(), owner);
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
fn unowned_management_reply_is_not_a_native_broadcast() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let mut first = registry.subscribe_principal("alice".to_owned(), RequestOwnerId::generate());
    let mut second = registry.subscribe_principal("alice".to_owned(), RequestOwnerId::generate());
    for topic in [
        "astrid.v1.response.status.request-a",
        "astrid.v1.admin.response.agent.list",
    ] {
        bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message: IpcMessage::new(
                Topic::from_raw(topic),
                IpcPayload::RawJson(serde_json::json!({"status":"Success"})),
                uuid::Uuid::nil(),
            )
            .with_principal("alice"),
        });
        assert!(
            matches!(first.try_recv(), Err(TryRecvError::Empty)),
            "{topic}"
        );
        assert!(
            matches!(second.try_recv(), Err(TryRecvError::Empty)),
            "{topic}"
        );
    }
}

#[test]
fn unanswered_human_requests_have_a_bounded_lifetime_on_the_connection() {
    let queue = EgressQueue::new(
        "alice".into(),
        None,
        DeviceStamp::default(),
        RequestOwnerId::generate(),
    );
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
    let queue = EgressQueue::new(
        "alice".into(),
        None,
        DeviceStamp::default(),
        RequestOwnerId::generate(),
    );
    queue.enqueue(event(), CLIENT_EGRESS_BYTE_BUDGET);
    queue.enqueue(event(), 1);

    assert!(matches!(queue.recv().await, Err(RecvError::Lagged)));
    let state = queue
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(state.events.retained_size(), (0, 0));
}

#[tokio::test]
async fn waiting_native_writer_observes_queue_admission_and_overflow() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let queue = EgressQueue::new(
        "alice".into(),
        None,
        DeviceStamp::default(),
        RequestOwnerId::generate(),
    );
    let first = event();
    let mut recv = std::pin::pin!(queue.recv());
    poll_fn(|cx| {
        assert!(recv.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    queue.enqueue(first.clone(), 1);
    let received = tokio::time::timeout(std::time::Duration::from_secs(2), recv)
        .await
        .expect("admission wakes the waiting writer")
        .unwrap();
    assert!(Arc::ptr_eq(received.event(), &first));

    let mut recv = std::pin::pin!(queue.recv());
    poll_fn(|cx| {
        assert!(recv.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    queue.enqueue(event(), CLIENT_EGRESS_BYTE_BUDGET.saturating_add(1));
    let received = tokio::time::timeout(std::time::Duration::from_secs(2), recv)
        .await
        .expect("overflow wakes the waiting writer");
    assert!(matches!(received, Err(RecvError::Lagged)));
    assert_eq!(queue.state.lock().unwrap().events.retained_size(), (0, 0));
}

#[tokio::test]
async fn cancelled_native_dequeue_leaves_notified_frame_for_its_replacement() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let queue = EgressQueue::new(
        "alice".into(),
        None,
        DeviceStamp::default(),
        RequestOwnerId::generate(),
    );
    let first = event();
    let second = event();
    {
        let mut cancelled = std::pin::pin!(queue.recv());
        poll_fn(|cx| {
            assert!(cancelled.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        // Notify the suspended receive, then drop it before it can dequeue.
        queue.enqueue(first.clone(), 17);
    }
    queue.enqueue(second.clone(), 29);
    assert_eq!(queue.state.lock().unwrap().events.retained_size(), (2, 46));

    let received = tokio::time::timeout(std::time::Duration::from_secs(2), queue.recv())
        .await
        .expect("replacement receive finds the original frame")
        .unwrap();
    assert!(Arc::ptr_eq(received.event(), &first));
    assert_eq!(queue.state.lock().unwrap().events.retained_size(), (1, 29));
    let received = queue.try_recv().unwrap();
    assert!(Arc::ptr_eq(received.event(), &second));
    assert!(matches!(queue.try_recv(), Err(TryRecvError::Empty)));
    assert_eq!(queue.state.lock().unwrap().events.retained_size(), (0, 0));
}

#[tokio::test]
async fn request_owned_event_reaches_only_the_originating_connection() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let other_owner = RequestOwnerId::generate();
    let mut origin = registry.subscribe_principal("alice".to_owned(), owner);
    let mut peer = registry.subscribe_principal("alice".to_owned(), other_owner);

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
    let mut client = registry.subscribe_principal("alice".to_owned(), owner);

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
    let mut client = registry.subscribe_principal("alice".to_owned(), owner);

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
    let mut client = registry.subscribe_principal("alice".to_owned(), owner);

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
    let mut first = registry.subscribe_principal("alice".to_owned(), RequestOwnerId::generate());
    let mut second = registry.subscribe_principal("alice".to_owned(), RequestOwnerId::generate());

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
    let first = registry.subscribe_principal("alice".to_owned(), RequestOwnerId::generate());
    let second = registry.subscribe_principal("alice".to_owned(), RequestOwnerId::generate());

    assert!(first.begin_turn("session-1"));
    drop(first);
    assert!(second.begin_turn("session-1"));
}

#[test]
fn socket_writer_requires_the_registered_connection_owner() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let other = RequestOwnerId::generate();
    let first = registry.subscribe_principal("alice".into(), owner);
    let second = registry.subscribe_principal("alice".into(), other);
    assert!(
        first
            .egress_queue(other, "alice", None, DeviceStamp::default())
            .is_none()
    );
    assert!(
        second
            .egress_queue(owner, "alice", None, DeviceStamp::default())
            .is_none()
    );
    assert!(!Arc::ptr_eq(
        &first
            .egress_queue(owner, "alice", None, DeviceStamp::default())
            .unwrap(),
        &second
            .egress_queue(other, "alice", None, DeviceStamp::default())
            .unwrap()
    ));
}

#[test]
fn queued_management_reply_selects_the_authenticated_registration() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let device = |registration| DeviceStamp {
        fingerprint: Some("paired-key"),
        registration,
    };
    let first = device(Some(uuid::Uuid::new_v4()));
    let replacement = device(Some(uuid::Uuid::new_v4()));
    let legacy = device(None);
    let owners = [
        RequestOwnerId::generate(),
        RequestOwnerId::generate(),
        RequestOwnerId::generate(),
    ];
    let mut sockets = [
        registry.subscribe("alice".into(), first, owners[0]),
        registry.subscribe("alice".into(), replacement, owners[1]),
        registry.subscribe("alice".into(), legacy, owners[2]),
    ];
    for (recipient, stamp) in [first, replacement, legacy].into_iter().enumerate() {
        let mut reply = IpcMessage::new(
            Topic::admin_response("status"),
            IpcPayload::RawJson(serde_json::json!({"status":"ready"})),
            uuid::Uuid::nil(),
        )
        .with_principal("alice");
        reply.device_key_id = stamp.fingerprint.map(str::to_owned);
        reply.device_registration_id = stamp.registration;
        reply.request_owner = Some(owners[recipient]);
        bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("kernel_router"),
            message: reply,
        });
        for (index, socket) in sockets.iter_mut().enumerate() {
            if index == recipient {
                assert!(socket.try_recv().is_ok());
            } else {
                assert!(matches!(socket.try_recv(), Err(TryRecvError::Empty)));
            }
        }
    }
}

#[test]
fn writer_binds_principal_and_registration_even_if_owner_is_reused() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let stamp = DeviceStamp {
        fingerprint: Some("paired"),
        registration: Some(uuid::Uuid::new_v4()),
    };
    let queue = registry.subscribe("alice".into(), stamp, owner);
    assert!(queue.egress_queue(owner, "bob", None, stamp).is_none());
    for other in [
        DeviceStamp {
            registration: None,
            ..stamp
        },
        DeviceStamp {
            registration: Some(uuid::Uuid::new_v4()),
            ..stamp
        },
        DeviceStamp {
            fingerprint: Some("other"),
            ..stamp
        },
        DeviceStamp {
            fingerprint: None,
            ..stamp
        },
    ] {
        assert!(queue.egress_queue(owner, "alice", None, other).is_none());
    }
    assert!(queue.egress_queue(owner, "alice", None, stamp).is_some());
}

#[test]
fn private_prompt_queue_is_bound_to_owner_and_device() {
    let bus = Arc::new(EventBus::new());
    let registry = Registry::install(&bus);
    let uid = PrincipalUid::from_bytes([1; 32]);
    let replacement = PrincipalUid::from_bytes([2; 32]);
    let registration = uuid::Uuid::new_v4();
    let stamp = DeviceStamp {
        fingerprint: Some("operator-device"),
        registration: Some(registration),
    };
    let owner = RequestOwnerId::generate();
    let mut selected = registry.subscribe_bound("alice".into(), Some(uid), stamp, owner);
    let mut recreated = registry.subscribe_bound("alice".into(), Some(replacement), stamp, owner);
    let mut different_registration = registry.subscribe_bound(
        "alice".into(),
        Some(uid),
        DeviceStamp {
            registration: Some(uuid::Uuid::new_v4()),
            ..stamp
        },
        owner,
    );
    assert!(
        selected
            .egress_queue(owner, "alice", Some(replacement), stamp)
            .is_none()
    );
    assert!(
        selected
            .egress_queue(owner, "alice", Some(uid), stamp)
            .is_some()
    );
    let publish = |target: Option<PrincipalUid>, fingerprint: Option<&str>| {
        let request_id = uuid::Uuid::new_v4();
        let lifetime = astrid_events::NativePromptLifetime::new(request_id);
        let mut message = IpcMessage::new(
            Topic::private_elicit_request(),
            IpcPayload::ElicitRequest {
                request_id,
                capsule_id: "test".into(),
                field: astrid_types::ipc::OnboardingField {
                    key: "token".into(),
                    prompt: "Token".into(),
                    description: None,
                    field_type: astrid_types::ipc::OnboardingFieldType::Secret,
                    default: None,
                    placeholder: None,
                },
            },
            uuid::Uuid::nil(),
        )
        .with_principal("alice");
        message.transport_principal_uid = target.map(|binding| *binding.as_bytes());
        message.device_key_id = fingerprint.map(str::to_owned);
        message.device_registration_id = fingerprint.and(stamp.registration);
        let delivered = bus.publish_native_prompt(
            &AstridEvent::Ipc {
                metadata: EventMetadata::new("test"),
                message,
            },
            &lifetime.lease(),
        );
        assert_eq!(delivered, fingerprint.is_some());
    };

    publish(None, stamp.fingerprint);
    publish(Some(uid), None);
    for socket in [&mut selected, &mut recreated, &mut different_registration] {
        assert!(matches!(socket.try_recv(), Err(TryRecvError::Empty)));
    }
    let mut standalone = registry.subscribe("alice".into(), stamp, owner);
    publish(Some(uid), stamp.fingerprint);
    assert!(selected.try_recv().is_ok());
    for socket in [&mut recreated, &mut different_registration, &mut standalone] {
        assert!(matches!(socket.try_recv(), Err(TryRecvError::Empty)));
    }
    publish(Some(replacement), stamp.fingerprint);
    assert!(recreated.try_recv().is_ok());
}

#[test]
fn hosted_audit_egress_requires_a_kernel_reply_and_the_request_owner() {
    let (bus, publisher) = EventBus::new_hosted_kernel();
    let bus = Arc::new(bus);
    let registry = Registry::install(&bus);
    let uid = PrincipalUid::from_bytes([1; 32]);
    let owner = RequestOwnerId::generate();
    let device = DeviceStamp::default();
    let selected = registry.subscribe_bound("alice".into(), Some(uid), device, owner);
    let other = RequestOwnerId::generate();
    let peer = registry.subscribe_bound("alice".into(), Some(uid), device, other);
    let selected_queue = selected
        .egress_queue(owner, "alice", Some(uid), device)
        .unwrap();
    let peer_queue = peer
        .egress_queue(other, "alice", Some(uid), device)
        .unwrap();
    let mut message = IpcMessage::new(
        Topic::admin_response("audit.export"),
        IpcPayload::RawJson(serde_json::json!({ "status": "AuditExport", "data": [] })),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner);
    message.transport_principal_uid = Some(*uid.as_bytes());
    let event = AstridEvent::Ipc {
        metadata: EventMetadata::new("audit fixture"),
        message,
    };

    let _ = bus.publish(event.clone());
    assert!(matches!(
        selected_queue.try_recv(),
        Err(TryRecvError::Empty)
    ));
    assert!(matches!(peer_queue.try_recv(), Err(TryRecvError::Empty)));
    let _ = publisher.publish(&bus, event);
    assert!(selected_queue.try_recv().is_ok());
    assert!(matches!(peer_queue.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn native_mount_refusal_keeps_payload_and_charge_through_a_busy_queue() {
    use astrid_core::kernel_api::{AdminKernelResponse, AdminResponseBody, AdminRetirementReply};
    use tokio::io::AsyncReadExt;

    let (bus, publisher) = EventBus::new_hosted_kernel();
    let bus = Arc::new(bus);
    let registry = Registry::install(&bus);
    let owner = RequestOwnerId::generate();
    let uid = PrincipalUid::from_bytes([1; 32]);
    let device = DeviceStamp::default();
    let subscription = registry.subscribe_bound("alice".into(), Some(uid), device, owner);
    let queue = subscription
        .egress_queue(owner, "alice", Some(uid), device)
        .unwrap();
    assert!(subscription.begin_turn("chat"));
    let turn_owner = subscription.turn_owner().unwrap();
    assert_ne!(turn_owner, owner);
    let prior = event();
    queue.enqueue(prior.clone(), 17);

    let topic = Topic::admin_response("storage.mount.revoke");
    let response = AdminRetirementReply {
        response: AdminKernelResponse::for_request(
            Some("retired-mount".into()),
            AdminResponseBody::Error("mount lease was not found".into()),
        ),
        self_retirement: None,
    };
    let payload = serde_json::to_value(response).unwrap();
    let mut message = IpcMessage::new(
        topic.clone(),
        IpcPayload::RawJson(payload.clone()),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner);
    message.transport_principal_uid = Some(*uid.as_bytes());
    let publish = |message| {
        let _ = publisher.publish(
            &bus,
            AstridEvent::Ipc {
                metadata: EventMetadata::new("kernel_router"),
                message,
            },
        );
    };
    publish(message.clone().with_request_owner(turn_owner));
    assert_eq!(queue.state.lock().unwrap().events.retained_size(), (1, 17));
    publish(message);

    let charge = serde_json::to_vec(&payload).unwrap().len() + topic.as_str().len() + 5 + 1024;
    assert_eq!(
        queue.state.lock().unwrap().events.retained_size(),
        (2, 17 + charge)
    );
    let first = queue.try_recv().unwrap();
    assert!(Arc::ptr_eq(first.event(), &prior));
    assert_eq!(
        queue.state.lock().unwrap().events.retained_size(),
        (1, charge)
    );
    let later = event();
    queue.enqueue(later.clone(), 29);
    assert_eq!(
        queue.state.lock().unwrap().events.retained_size(),
        (2, charge + 29)
    );
    let reply = queue.try_recv().unwrap();
    assert_eq!(queue.state.lock().unwrap().events.retained_size(), (1, 29));
    let last = queue.try_recv().unwrap();
    assert!(Arc::ptr_eq(last.event(), &later));
    assert_eq!(queue.state.lock().unwrap().events.retained_size(), (0, 0));
    let AstridEvent::Ipc { message, .. } = reply.event().as_ref() else {
        panic!("expected mount reply");
    };

    let (mut writer, mut reader) = tokio::io::duplex(1024);
    crate::native::write_message(&mut writer, message)
        .await
        .unwrap();
    drop(writer);
    let size = reader.read_u32().await.unwrap() as usize;
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes.len(), size);
    let frame: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(frame["payload"], payload);
    assert_eq!(frame["topic"], topic.as_str());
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
        let mut socket = registry.subscribe("alice".into(), DeviceStamp::default(), owner);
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
            socket.queue.state.lock().unwrap().events.retained_size().0,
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
