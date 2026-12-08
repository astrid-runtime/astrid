use super::*;
use crate::kernel_router::admin::{
    pair_device_handlers,
    request_authorization::{AdminAuthorizationContext, authorize_admin_request},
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

#[tokio::test]
async fn approved_device_profile_requests_recheck_a_retiring_caller() {
    check_live_denial(
        async |kernel, caller| {
            kernel
                .capabilities
                .begin_principal_retirement(caller.clone())
                .await;
        },
        "agent is retiring",
    )
    .await;
}

#[tokio::test]
async fn approved_device_profile_requests_deny_an_unreadable_caller_profile() {
    check_live_denial(
        async |kernel, caller| {
            let path = PrincipalProfile::path_for(&kernel.astrid_home, caller);
            std::fs::write(path, b"not valid profile toml").expect("corrupt caller profile");
        },
        "could not be loaded",
    )
    .await;
}

async fn check_live_policy(update: impl FnOnce(&mut PrincipalProfile), reason: &str) {
    check_live_denial(
        async move |kernel, caller| {
            let mut caller_profile = load(kernel, caller);
            update(&mut caller_profile);
            caller_profile
                .save(&kernel.astrid_home, caller)
                .expect("persist caller policy change");
        },
        reason,
    )
    .await;
}

/// A liveness bound for work that must resume once the administration lock is
/// released, not a latency budget. A loaded host may need several seconds for
/// the profile reads and audit writes these operations perform; an operation
/// that never resumes still fails here.
const QUEUED_OPERATION_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

async fn check_live_denial(mutate: impl AsyncFnOnce(&Arc<Kernel>, &PrincipalId), reason: &str) {
    let (_dir, kernel) = fixture().await;
    let caller = pid("device_manager");
    let target = pid("device_target");
    let device = full_device('a');
    let caller_device = full_device('b');
    let caller_key = caller_device.key_id.clone();
    let registration = caller_device.registration_id.map(Into::into);
    seed(&kernel, &caller, &["auth:pair"], vec![caller_device]);
    seed(&kernel, &target, &[], vec![device.clone()]);
    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(kernel.principal_directory.uid_for(&caller).unwrap()),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: Some(&caller_key),
            registration,
        },
        method: "admin.auth.pair.revoke",
        required_cap: "auth:pair",
        target_principal: Some(&target),
        audit_params: None,
    };
    let list_context = AdminAuthorizationContext {
        method: "admin.auth.pair.list",
        ..context
    };
    let mut audit = kernel
        .event_bus
        .subscribe_topic(astrid_events::ipc::Topic::audit_entry().as_str());
    let admission = authorize_admin_request(
        &kernel,
        &context,
        &AdminRequestKind::PairDeviceRevoke {
            principal: target.clone(),
            key_id: device.key_id.clone(),
        },
    )
    .await
    .unwrap();
    let list_admission = authorize_admin_request(
        &kernel,
        &list_context,
        &AdminRequestKind::PairDeviceList {
            principal: target.clone(),
        },
    )
    .await
    .unwrap();
    let guard = kernel.admin_write_lock.lock().await;
    let mut revoke = Box::pin(pair_device_handlers::pair_device_revoke(
        &kernel,
        Some(&admission),
        &target,
        &device.key_id,
        Some(&context),
    ));
    tokio::select! {
        biased;
        response = &mut revoke => panic!("revoke completed while the writer lock was held: {:?}", response.body),
        () = std::future::ready(()) => {}
    }

    // Leave the admission profile cached to require a fresh policy observation.
    mutate(&kernel, &caller).await;
    drop(guard);

    let list = Box::pin(pair_device_handlers::pair_device_list(
        &kernel,
        Some(&list_admission),
        &target,
        Some(&list_context),
    ));
    let (listing, removal) =
        tokio::time::timeout(QUEUED_OPERATION_BOUND, async { tokio::join!(list, revoke) })
            .await
            .expect("queued device operations finish after the admin lock is released");
    for result in [listing, removal.body] {
        assert!(
            matches!(&result, AdminResponseBody::Error(error) if error.contains(reason)),
            "{result:?}",
        );
    }
    super::profile_binding::assert_denied_profile_audits(&kernel, &mut audit).await;
    assert_eq!(
        load(&kernel, &target).auth.public_keys.as_slice(),
        std::slice::from_ref(&device),
    );
}
