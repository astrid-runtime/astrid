use super::*;
use crate::engine::wasm::bindings::astrid::ipc::host::Host as IpcHost;
use crate::engine::wasm::test_fixtures::minimal_host_state;

#[tokio::test]
async fn guest_cannot_publish_correlated_kernel_reply_through_broker_pattern() {
    let topic = Topic::kernel_response("status.correlation");
    assert_eq!(topic.as_str(), "astrid.v1.response.status.correlation");

    for pattern in ["astrid.v1.response.*", "astrid.*", topic.as_str()] {
        assert!(astrid_events::topic_pattern_matches(
            pattern,
            topic.as_str()
        ));
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.has_uplink_capability = true;
        state.ipc_publish_patterns = vec![pattern.to_owned()];
        let mut receiver = state.event_bus.subscribe_topic(topic.as_str());

        assert!(matches!(
            IpcHost::publish(&mut state, topic.to_string(), "{}".to_owned()).await,
            Err(ErrorCode::CapabilityDenied)
        ));
        assert!(matches!(
            IpcHost::publish_as(
                &mut state,
                topic.to_string(),
                "{}".to_owned(),
                "alice".to_owned(),
            )
            .await,
            Err(ErrorCode::CapabilityDenied)
        ));

        state.ingress_principal = Some(astrid_core::PrincipalId::new("alice").unwrap());
        let frame = serde_json::json!({"topic": topic.as_str(), "payload": {}}).to_string();
        state.ingress_publication =
            crate::engine::wasm::host_state::IngressPublication::from_frame(frame.as_bytes());
        assert!(matches!(
            IpcHost::publish_as(
                &mut state,
                topic.to_string(),
                "{}".to_owned(),
                "alice".to_owned(),
            )
            .await,
            Err(ErrorCode::CapabilityDenied)
        ));
        assert!(receiver.try_recv().is_none());
    }
}

#[tokio::test]
async fn neighboring_response_family_remains_guest_publishable() {
    let topic = "astrid.v1.responses.status.correlation";
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.ipc_publish_patterns = vec!["astrid.*".to_owned()];
    let mut receiver = state.event_bus.subscribe_topic(topic);

    IpcHost::publish(&mut state, topic.to_owned(), "{}".to_owned())
        .await
        .expect("the neighboring topic family is not a kernel reply");
    assert!(receiver.try_recv().is_some());
}

#[tokio::test]
async fn guest_single_segment_kernel_replies_require_a_selected_broker_ticket() {
    let legacy_kernel_reply = Topic::kernel_response("get_commands");
    for topic in [
        "astrid.v1.response.request-id",
        legacy_kernel_reply.as_str(),
    ] {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.ipc_publish_patterns = vec!["astrid.v1.response.*".to_owned()];
        let mut receiver = state.event_bus.subscribe_topic(topic);

        assert!(matches!(
            IpcHost::publish(&mut state, topic.to_owned(), "{}".to_owned()).await,
            Err(ErrorCode::CapabilityDenied)
        ));
        assert!(receiver.try_recv().is_none());
    }
}

#[tokio::test]
async fn selected_broker_reply_binds_owner_topic_and_live_generation() {
    let topic = Topic::kernel_response("request-id");
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    let gate = astrid_events::RouteAdmissionGate::published();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.ipc_publish_patterns = vec!["astrid.v1.response.*".to_owned()];
    state.runtime_generation = Some(7);
    let mut caller = InternalIpcMessage::new(
        Topic::from_raw("astrid.v1.request.mcp.tool.call"),
        IpcPayload::RawJson(serde_json::json!({"req_id":"request-id"})),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner);
    caller.response_ticket = gate.response_ticket(
        topic.clone(),
        "alice".to_owned(),
        owner,
        state.capsule_uuid,
        7,
    );
    state.caller_context = Some(caller);
    let mut receiver = state.event_bus.subscribe_topic(topic.as_str());

    IpcHost::publish(&mut state, topic.to_string(), "{}".to_owned())
        .await
        .expect("selected live broker");
    let event = receiver.try_recv().expect("selected reply");
    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("IPC reply")
    };
    assert_eq!(message.request_owner, Some(owner));
    assert_eq!(message.source_id, state.capsule_uuid);
    assert!(
        message
            .response_ticket
            .as_ref()
            .is_some_and(|ticket| ticket.is_live())
    );

    state.has_uplink_capability = true;
    assert!(matches!(
        IpcHost::publish_as(
            &mut state,
            topic.to_string(),
            "{}".to_owned(),
            "alice".to_owned(),
        )
        .await,
        Err(ErrorCode::CapabilityDenied)
    ));

    state.caller_context.as_mut().unwrap().request_owner =
        Some(astrid_events::ipc::RequestOwnerId::generate());
    assert!(matches!(
        IpcHost::publish(&mut state, topic.to_string(), "{}".to_owned()).await,
        Err(ErrorCode::CapabilityDenied)
    ));
    state.caller_context.as_mut().unwrap().request_owner = Some(owner);

    state.runtime_generation = Some(8);
    assert!(matches!(
        IpcHost::publish(&mut state, topic.to_string(), "{}".to_owned()).await,
        Err(ErrorCode::CapabilityDenied)
    ));
    state.runtime_generation = Some(7);
    gate.retire();
    assert!(matches!(
        IpcHost::publish(&mut state, topic.to_string(), "{}".to_owned()).await,
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(receiver.try_recv().is_none());
}
