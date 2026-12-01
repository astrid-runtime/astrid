use super::*;
use crate::kernel_router::admin::{
    pair_device_handlers, request_authorization::AdminAuthorizationContext,
};

#[tokio::test]
async fn approved_device_profile_requests_recheck_a_disabled_caller() {
    check_live_policy(|profile| profile.enabled = false, "is disabled").await;
}

#[tokio::test]
async fn approved_device_profile_requests_recheck_a_removed_caller_device() {
    check_live_policy(
        |profile| {
            profile.auth.public_keys.clear();
            profile.auth.methods.clear();
        },
        "authenticating device",
    )
    .await;
}

#[tokio::test]
async fn approved_device_profile_requests_recheck_a_removed_grant() {
    check_live_policy(|profile| profile.grants.clear(), "auth:pair").await;
}

async fn check_live_policy(update: impl FnOnce(&mut PrincipalProfile), reason: &str) {
    let (_dir, kernel) = fixture().await;
    let caller = pid("device_manager");
    let target = pid("device_target");
    let device = full_device('a');
    let caller_device = full_device('b');
    let caller_key = caller_device.key_id.clone();
    seed(&kernel, &caller, &["auth:pair"], vec![caller_device]);
    seed(&kernel, &target, &[], vec![device.clone()]);
    let admission =
        crate::kernel_router::authorize_request(&kernel, &caller, Some(&caller_key), "auth:pair")
            .expect("caller holds cross-principal device authority at admission");

    let context = AdminAuthorizationContext {
        caller: &caller,
        device_key_id: Some(&caller_key),
        method: "admin.auth.pair.revoke",
        required_cap: "auth:pair",
        target_principal: Some(&target),
        audit_params: None,
    };
    let mut audit = kernel
        .event_bus
        .subscribe_topic(astrid_events::ipc::Topic::audit_entry().as_str());
    let guard = kernel.admin_write_lock.lock().await;
    let mut revoke = Box::pin(pair_device_handlers::revoke_and_audit(
        &kernel,
        &admission,
        &target,
        &device.key_id,
        &context,
    ));
    tokio::select! {
        biased;
        response = &mut revoke => panic!("revoke completed while the writer lock was held: {response:?}"),
        () = std::future::ready(()) => {}
    }

    let mut caller_profile = load(&kernel, &caller);
    update(&mut caller_profile);
    caller_profile.save(&kernel.astrid_home, &caller).unwrap();
    // Leave the admission profile cached to require a fresh policy observation.
    drop(guard);

    let list = Box::pin(handlers::dispatch_authorized(
        &kernel,
        &admission,
        AdminRequestKind::PairDeviceList {
            principal: target.clone(),
        },
    ));
    let (listing, removal) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(list, revoke)
    })
    .await
    .expect("queued device operations finish after the admin lock is released");
    for result in [listing, removal] {
        assert!(
            matches!(&result, AdminResponseBody::Error(error) if error.contains(reason)),
            "{result:?}",
        );
    }
    let row = tokio::time::timeout(std::time::Duration::from_secs(2), audit.recv())
        .await
        .expect("revocation outcome event")
        .expect("audit subscription remains open");
    let astrid_events::AstridEvent::Ipc { message, .. } = &*row else {
        panic!("expected an audit IPC event");
    };
    let astrid_events::ipc::IpcPayload::RawJson(row) = &message.payload else {
        panic!("expected a JSON audit payload");
    };
    assert_eq!(row["method"], "admin.auth.pair.revoke");
    assert_eq!(row["outcome"], "failure");
    assert_eq!(
        load(&kernel, &target).auth.public_keys.as_slice(),
        std::slice::from_ref(&device),
    );
}
