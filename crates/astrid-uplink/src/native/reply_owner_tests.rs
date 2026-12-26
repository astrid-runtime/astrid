use super::*;

#[tokio::test]
async fn elicitation_reply_retains_completed_turn_owner() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let connection_owner = astrid_types::ipc::RequestOwnerId::generate();
    let receiver = registry.subscribe_principal("alice".to_owned(), connection_owner);
    let identity = AuthenticatedIdentity {
        principal_uid: None,
        principal: PrincipalId::new("alice").expect("principal"),
        device_key_id: None,
        registration: None,
        request_owner: connection_owner,
    };
    assert!(receiver.begin_turn("old-chat"));
    let owner = receiver.turn_owner().expect("turn owner");
    let id = Uuid::new_v4();
    let payload = IpcPayload::ElicitRequest {
        request_id: id,
        capsule_id: "test".to_owned(),
        field: astrid_types::OnboardingField {
            key: "name".to_owned(),
            prompt: "Name".to_owned(),
            field_type: astrid_types::OnboardingFieldType::Text,
            description: None,
            default: None,
            placeholder: None,
        },
    };
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(Topic::elicit_request(), payload, Uuid::nil())
            .with_principal("alice")
            .with_request_owner(owner),
    });
    receiver.abandon_unpublished_turn(owner);
    assert!(receiver.begin_turn("new-chat"));
    let topic = Topic::elicit_response(id);
    let mut replies = bus.subscribe_topic(topic.as_str());
    process_inbound(
        &bus,
        &identity,
        "alice",
        &receiver,
        IpcMessage::new(
            topic,
            IpcPayload::ElicitResponse {
                request_id: id,
                value: Some("Alice".to_owned()),
                values: None,
            },
            Uuid::nil(),
        ),
    )
    .await
    .expect("reply");
    let event = replies.try_recv().expect("published reply");
    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("IPC reply")
    };
    assert_eq!(message.request_owner, Some(owner));
    assert_ne!(receiver.turn_owner(), Some(owner));
}

#[tokio::test]
async fn management_approval_reply_preserves_request_owner_during_chat() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let connection_owner = astrid_types::ipc::RequestOwnerId::generate();
    let receiver = registry.subscribe_principal("alice".to_owned(), connection_owner);
    let foreign = registry.subscribe_principal(
        "alice".to_owned(),
        astrid_types::ipc::RequestOwnerId::generate(),
    );
    let identity = AuthenticatedIdentity {
        principal_uid: None,
        principal: PrincipalId::new("alice").expect("principal"),
        device_key_id: None,
        registration: None,
        request_owner: connection_owner,
    };
    assert!(receiver.begin_turn("chat"));
    assert_ne!(receiver.turn_owner(), Some(connection_owner));
    for decision in ["approve", "deny"] {
        let request_id = format!("management-{decision}");
        bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message: IpcMessage::new(
                Topic::approval_request(),
                IpcPayload::ApprovalRequired {
                    request_id: request_id.clone(),
                    request_owner: connection_owner.to_string(),
                    action: "install".to_owned(),
                    resource: "capsule".to_owned(),
                    reason: "test".to_owned(),
                },
                Uuid::nil(),
            )
            .with_principal("alice")
            .with_request_owner(connection_owner),
        });
        let topic = Topic::approval_response(&request_id);
        let mut replies = bus.subscribe_topic(topic.as_str());
        let response = || {
            IpcMessage::new(
                topic.clone(),
                IpcPayload::ApprovalResponse {
                    request_id: request_id.clone(),
                    decision: decision.to_owned(),
                    reason: None,
                },
                Uuid::nil(),
            )
        };
        let mut mismatched = response();
        mismatched.topic = Topic::approval_response("another-request");
        assert!(
            process_inbound(&bus, &identity, "alice", &receiver, mismatched)
                .await
                .is_err()
        );
        assert!(
            process_inbound(&bus, &identity, "alice", &foreign, response())
                .await
                .is_err()
        );
        process_inbound(&bus, &identity, "alice", &receiver, response())
            .await
            .expect("reply");
        let event = replies.try_recv().expect("published reply");
        let AstridEvent::Ipc { message, .. } = event.as_ref() else {
            panic!("IPC reply")
        };
        assert_eq!(message.request_owner, Some(connection_owner));
        assert!(
            process_inbound(&bus, &identity, "alice", &receiver, response())
                .await
                .is_err(),
            "replay refused"
        );
    }
}

#[tokio::test]
async fn legacy_kernel_elicitation_gets_connection_reply_ownership_outside_chat() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let identity = AuthenticatedIdentity {
        principal_uid: None,
        principal: PrincipalId::new("alice").unwrap(),
        device_key_id: None,
        registration: None,
        request_owner: astrid_types::ipc::RequestOwnerId::generate(),
    };
    let mut receiver = registry.subscribe_principal("alice".into(), identity.request_owner);
    let id = Uuid::new_v4();
    // Exact shape emitted by the legacy Wasm host: nil source, principal,
    // typed field, no request owner, and no active chat.
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message: IpcMessage::new(
            Topic::elicit_request(),
            IpcPayload::ElicitRequest {
                request_id: id,
                capsule_id: "test".into(),
                field: astrid_types::OnboardingField {
                    key: "name".into(),
                    prompt: "Name".into(),
                    field_type: astrid_types::OnboardingFieldType::Text,
                    description: None,
                    default: None,
                    placeholder: None,
                },
            },
            Uuid::nil(),
        )
        .with_principal("alice"),
    });
    let delivered = receiver.try_recv().unwrap();
    let AstridEvent::Ipc { message, .. } = &*delivered else {
        panic!("IPC request")
    };
    assert_eq!(message.request_owner, Some(identity.request_owner));
    let mut replies = bus.subscribe_topic(Topic::elicit_response(id).as_str());
    process_inbound(
        &bus,
        &identity,
        "alice",
        &receiver,
        IpcMessage::new(
            Topic::elicit_response(id),
            IpcPayload::ElicitResponse {
                request_id: id,
                value: Some("Alice".into()),
                values: None,
            },
            Uuid::nil(),
        ),
    )
    .await
    .unwrap();
    let response_event = replies.try_recv().unwrap();
    let AstridEvent::Ipc { message, .. } = &*response_event else {
        panic!("IPC reply")
    };
    assert_eq!(message.request_owner, Some(identity.request_owner));
    assert_eq!(receiver.session(), None);
}

#[tokio::test]
async fn selection_reply_keeps_picker_owner_and_standalone_selection_stays_connection_scoped() {
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let identity = AuthenticatedIdentity {
        principal_uid: None,
        principal: PrincipalId::new("alice").unwrap(),
        device_key_id: None,
        registration: None,
        request_owner: astrid_types::ipc::RequestOwnerId::generate(),
    };
    let receiver = registry.subscribe_principal("alice".into(), identity.request_owner);
    let foreign = registry.subscribe_principal(
        "alice".into(),
        astrid_types::ipc::RequestOwnerId::generate(),
    );
    assert!(receiver.begin_turn("chat"));
    let topic = Topic::from_raw("registry.v1.selection.callback");
    bus.publish(picker_event("picker", &topic, identity.request_owner));
    bus.publish(picker_event("second", &topic, identity.request_owner));
    let response = |id| {
        IpcMessage::new(
            topic.clone(),
            IpcPayload::Custom {
                data: serde_json::json!({"request_id":id,"selected_id":"model"}),
            },
            Uuid::nil(),
        )
    };
    assert!(receiver.human_reply_owner(&response("wrong")).is_err());
    assert!(foreign.human_reply_owner(&response("picker")).is_err());
    let cancelled = receiver
        .claim_human_reply(&response("picker"))
        .unwrap()
        .unwrap();
    assert!(receiver.claim_human_reply(&response("picker")).is_err());
    assert_eq!(
        receiver.human_reply_owner(&response("second")).unwrap(),
        Some(identity.request_owner)
    );
    drop(cancelled);
    let mut replies = bus.subscribe_topic(topic.as_str());
    process_inbound(&bus, &identity, "alice", &receiver, response("picker"))
        .await
        .unwrap();
    let event = replies.try_recv().unwrap();
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("IPC reply")
    };
    assert_eq!(message.request_owner, Some(identity.request_owner));
    assert_ne!(message.request_owner, receiver.turn_owner());
    assert!(
        receiver.human_reply_owner(&response("picker")).is_err(),
        "picker reply is single use"
    );
    assert_eq!(
        receiver.human_reply_owner(&response("second")).unwrap(),
        Some(identity.request_owner),
        "replying to one picker preserves another on the same callback topic"
    );
    process_inbound(
        &bus,
        &identity,
        "alice",
        &receiver,
        IpcMessage::new(
            topic,
            IpcPayload::RawJson(serde_json::json!({"selected_id":"another-model"})),
            Uuid::nil(),
        ),
    )
    .await
    .unwrap();
    let event = replies.try_recv().unwrap();
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("IPC command")
    };
    assert_eq!(message.request_owner, Some(identity.request_owner));
}
