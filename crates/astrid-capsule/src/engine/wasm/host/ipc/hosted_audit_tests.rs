//! Exercise the real guest IPC subscription and poll path on a hosted bus.
use super::*;
use crate::engine::wasm::bindings::astrid::ipc::host::Host as IpcHost;
use crate::engine::wasm::test_fixtures::minimal_host_state;
use astrid_core::PrincipalUid;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_audit_poll_uses_the_runtime_owner_uid() {
    let (bus, publisher) = astrid_events::EventBus::new_hosted_kernel();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let owner = PrincipalUid::from_bytes([1; 32]);
    let previous = PrincipalUid::from_bytes([2; 32]);
    state.principal = astrid_core::PrincipalId::new("alice").unwrap();
    state.runtime_owner_uid = Some(owner);
    state.event_bus = bus;
    state.ipc_subscribe_patterns = vec!["astrid.v1.*".into()];
    let subscription = IpcHost::subscribe(&mut state, "astrid.v1.*".into()).unwrap();

    for (uid, marker) in [(previous, "previous"), (owner, "current")] {
        let event = AstridEvent::Ipc {
            metadata: astrid_events::EventMetadata::new("test_admin_audit")
                .with_audit_principal_uid(Some(uid)),
            message: InternalIpcMessage::new(
                Topic::audit_entry(),
                IpcPayload::RawJson(serde_json::json!({ "record": marker })),
                uuid::Uuid::nil(),
            )
            .with_principal("alice"),
        };
        let _ = publisher.publish(&state.event_bus, event);
    }

    let envelope =
        HostSubscription::poll(&mut state, Resource::new_borrow(subscription.rep())).unwrap();
    assert_eq!(envelope.messages.len(), 1);
    assert_eq!(envelope.messages[0].payload, r#"{"record":"current"}"#);
    let envelope =
        HostSubscription::poll(&mut state, Resource::new_borrow(subscription.rep())).unwrap();
    assert!(envelope.messages.is_empty());
}
