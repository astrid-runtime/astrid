use std::sync::atomic::{AtomicUsize, Ordering};

use uuid::Uuid;

use crate::EventMetadata;
use crate::ipc::{IpcMessage, IpcPayload, RequestOwnerId, Topic};

use super::*;

fn grant_result() -> IpcMessage {
    let owner = RequestOwnerId::generate();
    IpcMessage::new(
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
}

fn event(message: IpcMessage) -> AstridEvent {
    AstridEvent::Ipc {
        metadata: EventMetadata::new("test"),
        message,
    }
}

#[tokio::test]
async fn grant_result_uses_only_native_observers() {
    let bus = EventBus::new();
    let observations = Arc::new(AtomicUsize::new(0));
    let ordinary = Arc::clone(&observations);
    bus.observe_permanently("test", move |_| {
        ordinary.fetch_add(1, Ordering::Relaxed);
    });
    let native = Arc::new(AtomicUsize::new(0));
    let receiver = Arc::clone(&native);
    bus.observe_native_grant_results(move |_| {
        receiver.fetch_add(1, Ordering::Relaxed);
    });
    let mut broadcast = bus.subscribe();
    let mut ordered = bus.subscribe_ordered_delivery();
    let mut exact = bus.subscribe_topic_routed(
        Uuid::new_v4(),
        "astrid.v1.grant.result.request-1",
        "exact",
        "test",
    );
    let mut wildcard =
        bus.subscribe_topic_routed(Uuid::new_v4(), "astrid.v1.grant.result.*", "wild", "test");

    let result = grant_result();
    let mut topic_only = result.clone();
    topic_only.payload = IpcPayload::RawJson(serde_json::json!({}));
    let mut payload_only = result.clone();
    payload_only.topic = Topic::from_raw("astrid.v1.response.unrelated");
    for ordinary in [result.clone(), topic_only, payload_only] {
        let ordinary = event(ordinary);
        assert_eq!(bus.publish(ordinary.clone()), 0);
        assert_eq!(
            bus.publish_reserved(ordinary.clone(), None, None, Vec::new()),
            0
        );
        assert_eq!(
            bus.publish_guarded::<()>(ordinary.clone(), || panic!(
                "grant result reached ordinary admission"
            )),
            None,
        );
        assert!(matches!(
            bus.reserve_publication(ordinary).await,
            Err(crate::DeliveryAdmissionError::Closed)
        ));
    }

    let mut hosted = result.clone().with_origin(MessageOrigin::LocalSocket);
    hosted.transport_principal_uid = Some([3; 32]);
    let mut remote = hosted.clone().with_origin(MessageOrigin::RemoteGateway);
    remote.device_key_id = Some("device".into());
    assert!(!bus.publish_native_grant_result(&event(remote)));
    assert!(!bus.publish_native_grant_result(&event(hosted.clone())));
    hosted.device_key_id = Some("device".into());
    assert!(bus.clone().publish_native_grant_result(&event(hosted)));
    assert!(bus.publish_native_grant_result(&event(result)));
    assert_eq!(native.load(Ordering::Relaxed), 2);
    assert_eq!(observations.load(Ordering::Relaxed), 0);
    assert!(broadcast.try_recv().is_none());
    assert!(exact.try_recv_one().is_none());
    assert!(wildcard.try_recv_one().is_none());
    assert!(
        std::future::Future::poll(
            std::pin::pin!(ordered.recv()).as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        )
        .is_pending()
    );
}
