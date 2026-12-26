use super::*;
use astrid_core::profile::DeviceKeyId;
use astrid_core::{PrincipalId, PrincipalUid};
use uuid::Uuid;

#[tokio::test]
async fn published_grant_reply_retains_only_the_original_native_connection() {
    let bus = EventBus::new();
    let request_id = "native-grant";
    let topic = Topic::approval_response(request_id);
    let mut responses = bus.subscribe_topic(topic.as_str());
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let sessions = DeviceSessions::default();
    let session = sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let identity = AuthenticatedIdentity {
        principal,
        principal_uid: Some(PrincipalUid::from_bytes([1; 32])),
        device_key_id: Some(key.as_str().to_owned()),
        registration: None,
        request_owner: astrid_types::ipc::RequestOwnerId::generate(),
    };
    let input = IpcMessage::new(
        topic,
        IpcPayload::ApprovalResponse {
            request_id: request_id.into(),
            decision: "approve".into(),
            reason: None,
        },
        Uuid::new_v4(),
    );
    publish_trusted_ingress(
        &bus,
        &identity,
        identity.request_owner,
        input,
        Some(&session),
    )
    .await
    .unwrap();
    let response = responses.try_recv().expect("native approval published");
    let AstridEvent::Ipc { metadata, message } = response.as_ref() else {
        panic!("expected native approval IPC");
    };
    let authority = metadata
        .grant_reply_authority(message)
        .expect("bound response receipt");
    assert_eq!(authority.with_live(|| 1), Some(1));
    let decoded: EventMetadata =
        serde_json::from_slice(&serde_json::to_vec(metadata).unwrap()).unwrap();
    assert!(decoded.grant_reply_authority(message).is_none());

    drop(session);
    let _replacement = sessions
        .challenge(identity.principal)
        .unwrap()
        .bind(key, None)
        .unwrap();
    assert_eq!(authority.with_live(|| 2), None);
}
