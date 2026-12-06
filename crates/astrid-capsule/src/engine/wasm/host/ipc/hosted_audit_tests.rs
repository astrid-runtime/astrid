//! Exercise the real guest IPC subscription and poll path on a hosted bus.
use super::*;
use crate::engine::wasm::bindings::astrid::ipc::host::Host as IpcHost;
use crate::engine::wasm::test_fixtures::minimal_host_state;
use astrid_core::PrincipalUid;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_audit_poll_uses_the_runtime_owner_uid() {
    let (bus, publisher) = astrid_events::EventBus::new_hosted_kernel();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let previous = PrincipalUid::from_bytes([2; 32]);
    state.principal = astrid_core::PrincipalId::new("alice").unwrap();
    let owner = state.principal_directory.uid_for(&state.principal).unwrap();
    state.runtime_owner_uid = Some(owner);
    state.event_bus = bus;
    state.ipc_subscribe_patterns = vec!["astrid.v1.*".into()];
    state.ipc_publish_patterns = vec!["astrid.v1.followup".into()];
    state.caller_context = Some(
        InternalIpcMessage::new(
            Topic::from_raw("astrid.v1.previous"),
            IpcPayload::RawJson(serde_json::Value::Null),
            uuid::Uuid::nil(),
        )
        .with_principal("alice"),
    );
    state.invocation_storage_uid = Some(owner);
    state.invocation_profile_authorized = true;
    state.invocation_kv = Some(state.kv.clone());
    let topic = "astrid.v1.followup";
    IpcHost::publish(&mut state, topic.into(), "{}".into())
        .await
        .expect("the prior invocation can publish");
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
    assert!(state.caller_context.is_none());
    assert!(state.invocation_storage_uid.is_none());
    assert!(state.invocation_kv.is_none());
    assert!(!state.invocation_authority_active());
    assert!(matches!(
        IpcHost::publish(&mut state, topic.into(), "{}".into()).await,
        Err(ErrorCode::CapabilityDenied)
    ));
    let envelope =
        HostSubscription::poll(&mut state, Resource::new_borrow(subscription.rep())).unwrap();
    assert!(envelope.messages.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_firehose_records_recheck_live_permission_at_guest_release() {
    use astrid_core::{GroupConfig, dirs::AstridHome, profile::PrincipalProfile};

    let (bus, publisher) = astrid_events::EventBus::new_hosted_kernel();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let other = PrincipalUid::from_bytes([2; 32]);
    state.principal = astrid_core::PrincipalId::new("alice").unwrap();
    let owner = state.principal_directory.uid_for(&state.principal).unwrap();
    state.runtime_owner_uid = Some(owner);
    state.event_bus = bus;
    state.ipc_subscribe_patterns = vec!["astrid.v1.*".into()];
    state.audit_firehose = true;
    state.audit_groups = Some(crate::context::LiveGroupPolicy {
        groups: Arc::new(arc_swap::ArcSwap::from_pointee(GroupConfig::default())),
        writer: Arc::new(tokio::sync::Mutex::new(())),
    });

    let temporary = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(temporary.path());
    let path = home.profile_path(&state.principal);
    let mut profile = PrincipalProfile {
        groups: vec!["admin".into()],
        ..PrincipalProfile::default()
    };
    profile.save_to_path(&path).unwrap();
    let cache = Arc::new(crate::profile_cache::PrincipalProfileCache::with_home(home));
    state.profile_cache = Some(cache.clone());

    let subscription = IpcHost::subscribe(&mut state, "astrid.v1.*".into()).unwrap();
    let record = |alias: &str, uid: PrincipalUid| AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test_admin_audit")
            .with_audit_principal_uid(Some(uid)),
        message: InternalIpcMessage::new(
            Topic::audit_entry(),
            IpcPayload::RawJson(serde_json::json!({ "principal": alias })),
            uuid::Uuid::nil(),
        )
        .with_principal(alias),
    };
    let writer = state.audit_groups.as_ref().unwrap().writer.clone();
    let changing = writer.lock().await;
    let _ = publisher.publish(&state.event_bus, record("bob", other));
    drop(changing);
    let contended =
        HostSubscription::poll(&mut state, Resource::new_borrow(subscription.rep())).unwrap();
    assert!(contended.messages.is_empty());

    let _ = publisher.publish(&state.event_bus, record("bob", other));
    let first =
        HostSubscription::poll(&mut state, Resource::new_borrow(subscription.rep())).unwrap();
    assert_eq!(first.messages.len(), 1);

    let _ = publisher.publish(&state.event_bus, record("bob", other));
    let _ = publisher.publish(&state.event_bus, record("alice", owner));
    profile.revokes.push("audit:read_all".into());
    profile.save_to_path(&path).unwrap();
    cache.invalidate(&state.principal);
    // If either new foreign record enters the route, it can evict the
    // previously queued own record from the shared byte budget.
    let foreign = |topic: Topic| AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test_admin_audit")
            .with_audit_principal_uid(Some(other)),
        message: InternalIpcMessage::new(
            topic,
            IpcPayload::RawJson(serde_json::json!({
                "record": "x".repeat(astrid_events::MAX_SUBSCRIPTION_BUDGET_BYTES * 3 / 4)
            })),
            uuid::Uuid::nil(),
        )
        .with_principal("bob"),
    };
    for _ in 0..2 {
        let _ = publisher.publish(&state.event_bus, foreign(Topic::audit_entry()));
        let _ = publisher.publish(
            &state.event_bus,
            foreign(Topic::from_raw("astrid.v1.other")),
        );
    }

    let denied = HostSubscription::recv(&mut state, Resource::new_borrow(subscription.rep()), 100)
        .await
        .unwrap();
    assert!(denied.messages.is_empty());
    let own = HostSubscription::poll(&mut state, Resource::new_borrow(subscription.rep())).unwrap();
    assert_eq!(own.messages.len(), 1);
    assert_eq!(own.messages[0].payload, r#"{"principal":"alice"}"#);
}
