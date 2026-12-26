use std::time::Duration;

use crate::EventMetadata;
use crate::ipc::{IpcMessage, MessageOrigin};

use super::*;

fn authority(request: Uuid, principal: &PrincipalId, owner: PrincipalUid) -> HostedElicitAuthority {
    HostedElicitAuthority::gateway(
        request,
        principal.clone(),
        owner,
        crate::ipc::DeviceStamp::default(),
        u64::MAX,
        |operation| operation(),
    )
}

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
    assert!(
        producer
            .deliver_hosted_elicit(
                reply(request, &principal, other, "other owner"),
                &authority(request, &principal, uid)
            )
            .is_err()
    );
    let mut foreign = reply(request, &principal, uid, "another producer");
    let AstridEvent::Ipc { metadata, .. } = &mut foreign else {
        panic!("fixture must be IPC");
    };
    metadata.source = "foreign producer".into();
    assert!(
        producer
            .deliver_hosted_elicit(foreign, &authority(request, &principal, uid))
            .is_err()
    );
    assert!(
        producer
            .deliver_hosted_elicit(
                reply(request, &principal, uid, ""),
                &authority(request, &principal, uid)
            )
            .is_err()
    );
    assert!(
        producer
            .deliver_hosted_elicit(
                reply(request, &principal, uid, "exact answer"),
                &authority(request, &principal, uid)
            )
            .is_ok()
    );
    assert!(
        producer
            .deliver_hosted_elicit(
                reply(request, &principal, uid, "repeat"),
                &authority(request, &principal, uid)
            )
            .is_err()
    );

    let event = waiter.recv().await.unwrap().into_parts().0;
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
    assert!(
        bus.deliver_hosted_elicit(
            reply(request, &principal, uid, "first"),
            &authority(request, &principal, uid)
        )
        .is_ok()
    );

    let replacement = bus
        .register_hosted_elicit(request, principal.clone(), uid, OnboardingFieldType::Text)
        .unwrap();
    drop(first);
    assert!(
        bus.deliver_hosted_elicit(
            reply(request, &principal, uid, "second"),
            &authority(request, &principal, uid)
        )
        .is_ok()
    );
    assert!(replacement.recv().await.is_some());

    let cancelled = bus
        .register_hosted_elicit(request, principal.clone(), uid, OnboardingFieldType::Text)
        .unwrap();
    drop(cancelled);
    assert!(
        bus.deliver_hosted_elicit(
            reply(request, &principal, uid, "late"),
            &authority(request, &principal, uid)
        )
        .is_err()
    );
}

#[tokio::test]
async fn retained_native_elicit_authority_is_drained_on_retirement() {
    use astrid_core::profile::{DeviceKeyId, device_sessions::DeviceSessions};

    let principal = PrincipalId::new("agent-test").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let sessions = DeviceSessions::default();
    let original = sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let authority = HostedElicitAuthority::native(
        Uuid::from_u128(20),
        PrincipalUid::from_bytes([1; 32]),
        &original,
    );
    drop(original);
    assert_eq!(authority.with_live(|| 7), Some(7));

    let retirement = tokio::spawn(async move { sessions.retire(&principal, &key).await });
    let admitted = tokio::time::timeout(
        Duration::from_secs(1),
        authority.while_live(std::future::pending::<()>()),
    )
    .await
    .unwrap();
    assert!(admitted.is_none());
    assert_eq!(authority.with_live(|| 7), None);
    assert!(!retirement.is_finished());
    drop(authority);
    tokio::time::timeout(Duration::from_secs(1), retirement)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
