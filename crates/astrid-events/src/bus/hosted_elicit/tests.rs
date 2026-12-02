use std::time::Duration;

use crate::EventMetadata;
use crate::ipc::{IpcMessage, MessageOrigin};

use super::*;

fn reply(request: Uuid, principal: &PrincipalId, uid: PrincipalUid, data: &str) -> AstridEvent {
    let mut message = IpcMessage::new(
        Topic::elicit_response(request),
        IpcPayload::ElicitResponse {
            request_id: request,
            value: Some(data.to_owned()),
            values: None,
        },
        Uuid::nil(),
    )
    .with_principal(principal.as_str())
    .with_origin(MessageOrigin::RemoteGateway);
    message.transport_principal_uid = Some(*uid.as_bytes());
    AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new(crate::ipc::GATEWAY_ELICIT_REPLY_SOURCE),
    }
}

#[tokio::test]
async fn wrong_owner_and_shape_do_not_consume_a_waiter_or_publish_the_answer() {
    let bus = EventBus::new_hosted();
    let producer = bus.clone();
    let request = Uuid::from_u128(11);
    let principal = PrincipalId::new("agent-test").unwrap();
    let uid = PrincipalUid::from_bytes([1; 32]);
    let other = PrincipalUid::from_bytes([2; 32]);
    let mut observer = bus.subscribe_topic(Topic::elicit_response(request).as_str());
    let waiter = bus
        .register_hosted_elicit(request, principal.clone(), uid, OnboardingFieldType::Secret)
        .unwrap();

    assert_eq!(
        producer.publish(reply(request, &principal, uid, "broadcast")),
        0
    );
    assert!(
        producer
            .reserve_publication(reply(request, &principal, uid, "reserved"))
            .await
            .is_err()
    );
    assert!(!producer.deliver_hosted_elicit(reply(request, &principal, other, "other owner")));
    let mut foreign = reply(request, &principal, uid, "another producer");
    let AstridEvent::Ipc { metadata, .. } = &mut foreign else {
        panic!("fixture must be IPC");
    };
    metadata.source = "foreign producer".into();
    assert!(!producer.deliver_hosted_elicit(foreign));
    assert!(!producer.deliver_hosted_elicit(reply(request, &principal, uid, "")));
    assert!(producer.deliver_hosted_elicit(reply(request, &principal, uid, "exact answer")));
    assert!(!producer.deliver_hosted_elicit(reply(request, &principal, uid, "repeat")));

    let event = waiter.recv().await.unwrap();
    let AstridEvent::Ipc { message, .. } = event else {
        panic!("expected the original reply");
    };
    assert!(
        matches!(message.payload, IpcPayload::ElicitResponse { value: Some(value), .. } if value == "exact answer")
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), observer.recv())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn dropping_an_old_receiver_cannot_remove_a_new_registration() {
    let bus = EventBus::new_hosted();
    let request = Uuid::from_u128(12);
    let principal = PrincipalId::new("agent-test").unwrap();
    let uid = PrincipalUid::from_bytes([1; 32]);
    let first = bus
        .register_hosted_elicit(request, principal.clone(), uid, OnboardingFieldType::Text)
        .unwrap();
    assert!(
        bus.register_hosted_elicit(request, principal.clone(), uid, OnboardingFieldType::Text)
            .is_none()
    );
    assert!(bus.deliver_hosted_elicit(reply(request, &principal, uid, "first")));

    let replacement = bus
        .register_hosted_elicit(request, principal.clone(), uid, OnboardingFieldType::Text)
        .unwrap();
    drop(first);
    assert!(bus.deliver_hosted_elicit(reply(request, &principal, uid, "second")));
    assert!(replacement.recv().await.is_some());

    let cancelled = bus
        .register_hosted_elicit(request, principal.clone(), uid, OnboardingFieldType::Text)
        .unwrap();
    drop(cancelled);
    assert!(!bus.deliver_hosted_elicit(reply(request, &principal, uid, "late")));
}
