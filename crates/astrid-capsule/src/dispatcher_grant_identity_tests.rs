//! Grant-on-use keeps the principal uid sampled before the reserved publish.

use super::access_enforcement::{
    agent_with_capsules, resolver_fixture, spawn_with_capsule_in_views, write_profile,
};
use super::*;

use astrid_core::principal::PrincipalId;

#[tokio::test]
async fn reserved_grant_offer_carries_the_principal_sampled_before_commit() {
    let (_dir, home, resolver) = resolver_fixture();
    write_profile(&home, "bob", &agent_with_capsules(&[]));
    let directory = astrid_storage::PrincipalDirectory::default();
    let principal = PrincipalId::new("bob").unwrap();
    let original = astrid_core::PrincipalUid::from_bytes([10; 32]);
    directory.register(principal.clone(), original).unwrap();
    let topic = "tool.v1.execute.do_thing";
    let (_invoked, bus, handle) = spawn_with_capsule_in_views(
        resolver.with_grant_directory(directory.clone()),
        "secret-tool",
        topic,
        &["bob"],
    );
    let mut approval = bus.subscribe_topic("astrid.v1.approval");
    tokio::task::yield_now().await;
    let event = AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test"),
        message: astrid_events::ipc::IpcMessage::new(
            Topic::from_raw(topic),
            IpcPayload::Custom {
                data: serde_json::json!({}),
            },
            uuid::Uuid::nil(),
        )
        .with_principal("bob")
        .with_request_owner(astrid_events::ipc::RequestOwnerId::generate()),
    };
    let reserved = bus.reserve_publication(event).await.unwrap();
    directory
        .rename(
            original,
            &principal,
            PrincipalId::new("former-bob").unwrap(),
        )
        .unwrap();
    directory
        .register(principal, astrid_core::PrincipalUid::from_bytes([11; 32]))
        .unwrap();
    reserved.publish().unwrap();

    let event = tokio::time::timeout(Duration::from_secs(2), approval.recv())
        .await
        .unwrap()
        .unwrap();
    let AstridEvent::Ipc { metadata, message } = &*event else {
        panic!("expected a grant request");
    };
    assert!(
        matches!(&message.payload, IpcPayload::GrantRequired { principal, .. } if principal == "bob")
    );
    assert_eq!(metadata.grant_principal_uid(), Some(original));
    handle.abort();
}
