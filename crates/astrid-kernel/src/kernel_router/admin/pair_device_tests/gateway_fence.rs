use super::{fixture, full_device, load, pid, seed};
use crate::kernel_router::admin::handlers;
use astrid_core::kernel_api::{AdminRequestKind, AdminResponseBody};
use astrid_storage::gateway_fences::{REVOCATION_NAMESPACE, decode, device_address};

#[tokio::test]
async fn device_revocation_retains_registration_until_its_owner_fence_is_durable() {
    let (_dir, kernel) = fixture().await;
    let owner = pid("device-owner");
    let other = pid("other-owner");
    let key = full_device('a');
    let fingerprint = key.key_id.clone();
    let generation = key.registration_id.map(Into::into);
    let sessions = kernel.device_sessions();
    let bind = |principal: &astrid_core::PrincipalId| {
        sessions
            .challenge(principal.clone())
            .unwrap()
            .bind(
                astrid_core::profile::DeviceKeyId::new(fingerprint.clone()).unwrap(),
                key.registration_id,
            )
            .unwrap()
    };
    let target_session = bind(&owner);
    let other_session = bind(&other);
    seed(&kernel, &owner, &["self:*"], vec![key.clone()]);
    seed(&kernel, &other, &["self:*"], vec![key]);
    let stamp = astrid_events::ipc::DeviceStamp {
        fingerprint: Some(&fingerprint),
        registration: generation,
    };
    let permits_native = |principal: &astrid_core::PrincipalId, stamp| {
        let uid = kernel
            .principal_directory
            .bound_uid(principal, None)
            .unwrap();
        let mut delivered = false;
        kernel.with_native_socket_authority(principal, uid, stamp, &mut || delivered = true);
        delivered
    };
    assert!(permits_native(&owner, stamp));
    let address = device_address(owner.as_str(), &fingerprint);
    let other_address = device_address(other.as_str(), &fingerprint);

    kernel
        .kv
        .set(REVOCATION_NAMESPACE, &address, vec![1])
        .await
        .unwrap();
    let revoke = || AdminRequestKind::PairDeviceRevoke {
        principal: owner.clone(),
        key_id: fingerprint.clone(),
    };
    let failed = handlers::dispatch(&kernel, &owner, revoke()).await;
    assert!(matches!(failed, AdminResponseBody::Error(message)
        if message.contains("persist device retirement fence")));
    assert!(
        load(&kernel, &owner)
            .auth
            .device_by_key_id(&fingerprint)
            .is_some()
    );

    assert!(!permits_native(&owner, stamp));
    assert!(target_session.is_retired());
    assert!(!other_session.is_retired());
    drop(target_session);

    let live = kernel.gateway_device_fences();
    assert!(live.read().unwrap().contains_key(&address));
    assert!(!live.read().unwrap().contains_key(&other_address));

    kernel
        .kv
        .delete(REVOCATION_NAMESPACE, &address)
        .await
        .unwrap();
    let complete = handlers::dispatch(&kernel, &owner, revoke()).await;
    assert!(
        matches!(complete, AdminResponseBody::PairDeviceRevoked { key_id, .. }
        if key_id == fingerprint)
    );
    assert!(
        load(&kernel, &owner)
            .auth
            .device_by_key_id(&fingerprint)
            .is_none()
    );
    assert!(
        load(&kernel, &other)
            .auth
            .device_by_key_id(&fingerprint)
            .is_some()
    );
    let stored = kernel
        .kv
        .get(REVOCATION_NAMESPACE, &address)
        .await
        .unwrap()
        .unwrap();
    let epoch = decode(&stored).unwrap();
    let live = kernel.gateway_device_fences();
    let live = live.read().unwrap();
    assert_eq!(live.get(&address), Some(&epoch));
    assert!(!live.contains_key(&other_address));
    assert!(!live.contains_key(&fingerprint));
}

#[tokio::test]
async fn device_revocation_retains_profile_when_the_native_fence_owner_is_unbound() {
    let (_dir, kernel) = fixture().await;
    let principal = pid("device-owner");
    let renamed = pid("renamed-owner");
    let key = full_device('a');
    let fingerprint = key.key_id.clone();
    seed(&kernel, &principal, &["self:*"], vec![key]);
    let uid = kernel
        .principal_directory
        .bound_uid(&principal, None)
        .unwrap();
    kernel
        .principal_directory
        .rename(uid, &principal, renamed)
        .unwrap();

    let result = handlers::dispatch(
        &kernel,
        &principal,
        AdminRequestKind::PairDeviceRevoke {
            principal: principal.clone(),
            key_id: fingerprint.clone(),
        },
    )
    .await;
    assert!(matches!(result, AdminResponseBody::Error(message)
        if message.contains("resolve native retirement owner")));
    assert!(
        load(&kernel, &principal)
            .auth
            .device_by_key_id(&fingerprint)
            .is_some()
    );
    let address = device_address(principal.as_str(), &fingerprint);
    assert!(
        kernel
            .kv
            .get(REVOCATION_NAMESPACE, &address)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn private_result_requires_both_devices_under_the_captured_owner() {
    use astrid_core::profile::DeviceKeyId;
    use astrid_events::ipc::DeviceStamp;

    let (_dir, kernel) = fixture().await;
    let owner = pid("device-owner");
    let replacement = pid("replacement");
    let caller = full_device('a');
    let responder = full_device('b');
    seed(
        &kernel,
        &owner,
        &["self:*"],
        vec![caller.clone(), responder.clone()],
    );
    seed(
        &kernel,
        &replacement,
        &["self:*"],
        vec![caller.clone(), responder.clone()],
    );
    let uid = kernel.principal_directory.bound_uid(&owner, None).unwrap();
    let other_uid = kernel
        .principal_directory
        .bound_uid(&replacement, None)
        .unwrap();
    let caller_stamp = DeviceStamp {
        fingerprint: Some(&caller.key_id),
        registration: caller.registration_id.map(Into::into),
    };
    let responder_stamp = DeviceStamp {
        fingerprint: Some(&responder.key_id),
        registration: responder.registration_id.map(Into::into),
    };
    let may_release = |principal: &astrid_core::PrincipalId, uid, caller, responder| {
        let mut selected = false;
        kernel.with_private_result_authority(principal, uid, caller, responder, &mut || {
            selected = true;
        });
        selected
    };
    assert!(may_release(&owner, uid, caller_stamp, responder_stamp));
    assert!(!may_release(
        &owner,
        other_uid,
        caller_stamp,
        responder_stamp
    ));
    assert!(!may_release(
        &owner,
        uid,
        caller_stamp,
        DeviceStamp::default()
    ));
    kernel
        .native_device_fences
        .publish(
            uid,
            &DeviceKeyId::new(caller.key_id.clone()).unwrap(),
            caller_stamp.registration,
        )
        .unwrap()
        .persist(kernel.kv.as_ref())
        .await
        .unwrap();
    assert!(
        load(&kernel, &owner)
            .active_registration(
                &DeviceKeyId::new(caller.key_id.clone()).unwrap(),
                caller_stamp.registration,
            )
            .is_some()
    );
    assert!(!may_release(&owner, uid, caller_stamp, responder_stamp));
    assert!(!may_release(&owner, uid, responder_stamp, caller_stamp));
    assert!(may_release(
        &owner,
        uid,
        DeviceStamp::default(),
        responder_stamp
    ));
    assert!(may_release(
        &replacement,
        other_uid,
        caller_stamp,
        responder_stamp
    ));
}
