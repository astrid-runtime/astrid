use super::*;
use crate::kernel_router::admin::request_authorization::{
    AdminAuthorizationContext, authorize_admin_request,
};

#[tokio::test]
async fn device_list_and_revoke_reject_a_replaced_target() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("pair_admin");
    let target = pid("pair_target");
    let device = full_device('a');
    let key = device.key_id.clone();
    seed(&kernel, &caller, &["auth:pair"], vec![]);
    seed(&kernel, &target, &[], vec![device]);
    let caller_uid = kernel.principal_directory.uid_for(&caller).unwrap();
    let target_uid = kernel.principal_directory.uid_for(&target).unwrap();
    let list = AdminRequestKind::PairDeviceList {
        principal: target.clone(),
    };
    let revoke = AdminRequestKind::PairDeviceRevoke {
        principal: target.clone(),
        key_id: key.clone(),
    };
    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(caller_uid),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: None,
            registration: None,
        },
        method: "admin.auth.pair.list",
        required_cap: "auth:pair",
        target_principal: Some(&target),
        audit_params: None,
    };
    let list_auth = authorize_admin_request(&kernel, &context, &list)
        .await
        .unwrap();
    let revoke_context = AdminAuthorizationContext {
        method: "admin.auth.pair.revoke",
        ..context
    };
    let revoke_auth = authorize_admin_request(&kernel, &revoke_context, &revoke)
        .await
        .unwrap();
    let guard = kernel.admin_write_lock.lock().await;
    let mut queued = std::pin::pin!(handlers::dispatch_authorized(&kernel, &revoke_auth, revoke));
    tokio::select! {
        biased;
        _ = &mut queued => panic!("revocation completed before acquiring the admin lock"),
        () = std::future::ready(()) => {}
    }
    kernel
        .principal_directory
        .rename(target_uid, &target, pid("previous_pair_target"))
        .unwrap();
    let replacement = full_device('a');
    assert_eq!(replacement.key_id, key);
    let replacement_registration = replacement.registration_id;
    let next = PrincipalUid::from_bytes([87; 32]);
    kernel
        .principal_directory
        .register(target.clone(), next)
        .unwrap();
    let mut profile = load(&kernel, &target);
    profile.auth.public_keys = vec![replacement];
    profile.save(&kernel.astrid_home, &target).unwrap();
    drop(guard);

    for result in [
        queued.await,
        handlers::dispatch_authorized(&kernel, &list_auth, list).await,
    ] {
        assert!(
            matches!(&result, AdminResponseBody::Error(reason) if reason.contains("target changed")),
            "{result:?}",
        );
    }
    let profile = load(&kernel, &target);
    assert_eq!(profile.auth.public_keys.len(), 1);
    assert_eq!(
        profile.auth.public_keys[0].registration_id,
        replacement_registration
    );
}

#[tokio::test]
async fn queued_revocation_cannot_remove_a_new_registration_of_the_same_key() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("pair_admin");
    let target = pid("pair_target");
    let original = full_device('a');
    let replacement = full_device('a');
    assert_eq!(original.key_id, replacement.key_id);
    assert_ne!(original.registration_id, replacement.registration_id);
    seed(&kernel, &caller, &["auth:pair"], vec![]);
    let previous_generation = original.registration_id;
    seed(&kernel, &target, &[], vec![original]);
    let caller_uid = kernel.principal_directory.uid_for(&caller).unwrap();
    let revoke = AdminRequestKind::PairDeviceRevoke {
        principal: target.clone(),
        key_id: replacement.key_id.clone(),
    };
    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(caller_uid),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: None,
            registration: None,
        },
        method: "admin.auth.pair.revoke",
        required_cap: "auth:pair",
        target_principal: Some(&target),
        audit_params: None,
    };
    let captured = authorize_admin_request(&kernel, &context, &revoke)
        .await
        .unwrap();
    let guard = kernel.admin_write_lock.lock().await;
    let mut queued = std::pin::pin!(handlers::dispatch_authorized(
        &kernel,
        &captured,
        revoke.clone(),
    ));
    tokio::select! {
        biased;
        _ = &mut queued => panic!("revocation completed before acquiring the admin lock"),
        () = std::future::ready(()) => {}
    }
    let mut profile = load(&kernel, &target);
    profile.auth.public_keys = vec![replacement.clone()];
    profile.save(&kernel.astrid_home, &target).unwrap();
    drop(guard);

    assert!(matches!(
        queued.await,
        AdminResponseBody::Error(reason) if reason.contains("no paired device")
    ));
    let live_generation = replacement.registration_id;
    let key = astrid_core::profile::DeviceKeyId::new(replacement.key_id.clone()).unwrap();
    assert_eq!(load(&kernel, &target).auth.public_keys, [replacement]);

    let previous = kernel
        .device_sessions
        .challenge(target.clone())
        .unwrap()
        .bind(key.clone(), previous_generation)
        .unwrap();
    let mut live = kernel
        .device_sessions
        .challenge(target.clone())
        .unwrap()
        .bind(key, live_generation)
        .unwrap();

    let current = authorize_admin_request(&kernel, &context, &revoke)
        .await
        .unwrap();
    let mut revoking = std::pin::pin!(handlers::dispatch_authorized(&kernel, &current, revoke));
    tokio::select! {
        biased;
        result = &mut revoking => panic!("revocation acknowledged with a live session: {result:?}"),
        () = live.retired() => {}
    }
    assert!(!previous.is_retired());
    drop(live);
    let reply = tokio::time::timeout(std::time::Duration::from_secs(2), revoking)
        .await
        .expect("only the removed registration should be drained");
    assert!(matches!(reply, AdminResponseBody::PairDeviceRevoked { .. }));
    assert!(!previous.is_retired());
    assert!(load(&kernel, &target).auth.public_keys.is_empty());
}

#[tokio::test]
async fn queued_device_requests_reject_a_replaced_caller_with_the_same_target() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("pair_admin");
    let target = pid("pair_target");
    let device = full_device('a');
    let key = device.key_id.clone();
    seed(&kernel, &caller, &["auth:pair"], vec![]);
    seed(&kernel, &target, &[], vec![device.clone()]);
    let caller_uid = kernel.principal_directory.uid_for(&caller).unwrap();
    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(caller_uid),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: None,
            registration: None,
        },
        method: "admin.auth.pair.list",
        required_cap: "auth:pair",
        target_principal: Some(&target),
        audit_params: None,
    };
    let list = AdminRequestKind::PairDeviceList {
        principal: target.clone(),
    };
    let list_auth = authorize_admin_request(&kernel, &context, &list)
        .await
        .unwrap();
    let revoke = AdminRequestKind::PairDeviceRevoke {
        principal: target.clone(),
        key_id: key,
    };
    let revoke_context = AdminAuthorizationContext {
        method: "admin.auth.pair.revoke",
        ..context
    };
    let revoke_auth = authorize_admin_request(&kernel, &revoke_context, &revoke)
        .await
        .unwrap();
    let guard = kernel.admin_write_lock.lock().await;
    let mut queued = std::pin::pin!(handlers::dispatch_authorized(&kernel, &revoke_auth, revoke));
    tokio::select! {
        biased;
        _ = &mut queued => panic!("revocation completed before the admin lock was released"),
        () = std::future::ready(()) => {}
    }
    kernel
        .principal_directory
        .rename(caller_uid, &caller, pid("previous_pair_caller"))
        .unwrap();
    kernel
        .principal_directory
        .register(caller, PrincipalUid::from_bytes([91; 32]))
        .unwrap();
    drop(guard);

    for result in [
        queued.await,
        handlers::dispatch_authorized(&kernel, &list_auth, list).await,
    ] {
        assert!(
            matches!(&result, AdminResponseBody::Error(error) if error.contains("caller or target changed")),
            "{result:?}",
        );
    }
    assert_eq!(load(&kernel, &target).auth.public_keys, [device]);
}
