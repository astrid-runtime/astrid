use super::*;
use crate::engine::wasm::bindings::astrid::ipc::host::Host as IpcHost;
use crate::engine::wasm::test_fixtures::minimal_host_state;

#[tokio::test]
async fn guest_cannot_publish_kernel_admin_reply_even_with_a_matching_manifest_pattern() {
    let topic = "astrid.v1.admin.response.agent.list";
    assert_eq!(
        Topic::admin_response("agent.list").as_str(),
        format!("{KERNEL_ADMIN_RESPONSE_PREFIX}agent.list")
    );
    for pattern in ["astrid.v1.admin.response.*", "astrid.*"] {
        assert!(astrid_events::topic_pattern_matches(pattern, topic));
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.has_uplink_capability = true;
        state.ipc_publish_patterns = vec![pattern.to_owned()];
        state.caller_context = Some(
            InternalIpcMessage::new(
                Topic::from_raw("astrid.v1.admin.agent.list"),
                IpcPayload::RawJson(serde_json::json!({})),
                uuid::Uuid::nil(),
            )
            .with_principal("alice")
            .with_request_owner(astrid_events::ipc::RequestOwnerId::generate())
            .with_origin(astrid_events::ipc::MessageOrigin::LocalSocket),
        );
        let mut receiver = state.event_bus.subscribe_topic(topic);

        assert!(matches!(
            IpcHost::publish(&mut state, topic.to_owned(), "{}".to_owned()).await,
            Err(ErrorCode::CapabilityDenied)
        ));
        assert!(matches!(
            IpcHost::publish_as(
                &mut state,
                topic.to_owned(),
                "{}".to_owned(),
                "alice".to_owned(),
            )
            .await,
            Err(ErrorCode::CapabilityDenied)
        ));
        assert!(receiver.try_recv().is_none());
    }
}
