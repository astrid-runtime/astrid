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
async fn guest_broker_can_still_publish_single_segment_reply() {
    let topic = "astrid.v1.response.request-id";
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.ipc_publish_patterns = vec!["astrid.v1.response.*".to_owned()];
    let mut receiver = state.event_bus.subscribe_topic(topic);

    IpcHost::publish(&mut state, topic.to_owned(), "{}".to_owned())
        .await
        .expect("single-segment broker reply remains publishable");
    assert!(receiver.try_recv().is_some());
}
