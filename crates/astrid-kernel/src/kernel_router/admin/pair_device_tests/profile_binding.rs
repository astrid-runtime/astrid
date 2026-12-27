use std::future::{Future, poll_fn};
use std::task::Poll;

use super::*;
use crate::kernel_router::admin::request_authorization::{
    AdminAuthorizationContext, authorize_admin_request,
};
use crate::pair_token::{DurablePairToken, PairActivation, hash_token, now_epoch};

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
    assert!(matches!(
        reply,
        AdminResponseBody::PairDeviceRevoked {
            retired_calling_device: false,
            ..
        }
    ));
    assert!(!previous.is_retired());
    assert_eq!(load(&kernel, &target).auth.public_keys.len(), 0);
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

#[tokio::test]
async fn queued_profile_operations_reject_a_replaced_authenticating_registration() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("pair_admin");
    let target = pid("pair_target");
    let old_caller = full_device('a');
    let new_caller = full_device('a');
    assert_eq!(old_caller.key_id, new_caller.key_id);
    assert_ne!(old_caller.registration_id, new_caller.registration_id);
    let signed_key = old_caller.key_id.clone();
    let generation = old_caller.registration_id.map(Into::into);
    let target_device = full_device('b');
    seed(&kernel, &caller, &["auth:pair"], vec![old_caller]);
    seed(&kernel, &target, &[], vec![target_device.clone()]);

    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(kernel.principal_directory.uid_for(&caller).unwrap()),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: Some(&signed_key),
            registration: generation,
        },
        method: "admin.auth.pair.revoke",
        required_cap: "auth:pair",
        target_principal: Some(&target),
        audit_params: None,
    };
    let revoking = AdminRequestKind::PairDeviceRevoke {
        principal: target.clone(),
        key_id: target_device.key_id.clone(),
    };
    let listing = AdminRequestKind::PairDeviceList {
        principal: target.clone(),
    };
    let revoke_auth = authorize_admin_request(&kernel, &context, &revoking)
        .await
        .unwrap();
    let list_context = AdminAuthorizationContext {
        method: "admin.auth.pair.list",
        ..context
    };
    let list_auth = authorize_admin_request(&kernel, &list_context, &listing)
        .await
        .unwrap();
    let mut audit = kernel
        .event_bus
        .subscribe_topic(astrid_events::ipc::Topic::audit_entry().as_str());
    let guard = kernel.admin_write_lock.lock().await;
    let mut revoking = Box::pin(super::super::pair_device_handlers::pair_device_revoke(
        &kernel,
        Some(&revoke_auth),
        &target,
        &target_device.key_id,
        Some(&context),
    ));
    tokio::select! {
        biased;
        response = &mut revoking => panic!("revocation passed the held administration lock: {:?}", response.body),
        () = std::future::ready(()) => {}
    }
    let mut profile = load(&kernel, &caller);
    profile.auth.public_keys = vec![new_caller];
    profile.save(&kernel.astrid_home, &caller).unwrap();
    drop(guard);

    let listing = Box::pin(super::super::pair_device_handlers::pair_device_list(
        &kernel,
        Some(&list_auth),
        &target,
        Some(&list_context),
    ));
    let (list, revoke) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(listing, revoking)
    })
    .await
    .expect("profile operations must finish after releasing the admin lock");
    for body in [list, revoke.body] {
        assert!(
            matches!(&body, AdminResponseBody::Error(reason) if reason.contains("authenticating device")),
            "{body:?}",
        );
    }

    assert_denied_profile_audits(&kernel, &mut audit).await;
    assert_eq!(
        load(&kernel, &target).auth.public_keys.as_slice(),
        std::slice::from_ref(&target_device),
    );
}

pub(super) async fn assert_denied_profile_audits(
    kernel: &Kernel,
    audit: &mut astrid_events::EventReceiver,
) {
    let mut methods = Vec::new();
    for _ in 0..2 {
        let audit = tokio::time::timeout(std::time::Duration::from_secs(2), audit.recv())
            .await
            .expect("device profile outcome audit")
            .expect("audit subscription remains open");
        let astrid_events::AstridEvent::Ipc { message, .. } = &*audit else {
            panic!("expected an audit IPC event");
        };
        let astrid_events::ipc::IpcPayload::RawJson(row) = &message.payload else {
            panic!("expected a JSON audit row");
        };
        assert_eq!(row["outcome"], "failure");
        methods.push(row["method"].as_str().unwrap().to_owned());
    }
    methods.sort();
    assert_eq!(methods, ["admin.auth.pair.list", "admin.auth.pair.revoke"]);
    let entries = kernel
        .audit_log
        .get_session_entries(&kernel.session_id)
        .await
        .unwrap();
    let relevant = entries
        .iter()
        .filter(|entry| {
            matches!(&entry.action, astrid_audit::AuditAction::AdminRequest { method, .. }
            if methods.contains(method))
        })
        .collect::<Vec<_>>();
    assert_eq!(relevant.len(), 2);
    for entry in relevant {
        assert!(matches!(
            entry.authorization,
            astrid_audit::AuthorizationProof::Denied { .. }
        ));
    }
}

#[tokio::test]
async fn queued_revocation_admission_rechecks_policy_before_capturing_the_target() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("queued_caller");
    let target = pid("pair_target");
    let target_device = full_device('a');
    seed(&kernel, &caller, &["auth:pair"], vec![]);
    seed(&kernel, &target, &[], vec![target_device.clone()]);
    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(kernel.principal_directory.uid_for(&caller).unwrap()),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: None,
            registration: None,
        },
        method: "admin.auth.pair.revoke",
        required_cap: "auth:pair",
        target_principal: Some(&target),
        audit_params: None,
    };
    let request = AdminRequestKind::PairDeviceRevoke {
        principal: target.clone(),
        key_id: full_device('b').key_id,
    };
    let guard = kernel.admin_write_lock.lock().await;
    let mut admission = Box::pin(authorize_admin_request(&kernel, &context, &request));
    tokio::select! {
        biased;
        result = &mut admission => panic!("admission inspected the profile while the writer lock was held: {result:?}"),
        () = std::future::ready(()) => {}
    }
    let mut profile = load(&kernel, &caller);
    profile.enabled = false;
    profile.save(&kernel.astrid_home, &caller).unwrap();
    drop(guard);
    let reason = tokio::time::timeout(std::time::Duration::from_secs(2), admission)
        .await
        .expect("admission after releasing the writer lock")
        .unwrap_err();
    assert!(reason.contains("is disabled"), "{reason}");
    assert_eq!(load(&kernel, &target).auth.public_keys, [target_device]);
}

#[tokio::test]
async fn confirmed_revocation_identifies_the_calling_registration() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("pair_owner");
    let device = full_device('a');
    let key = device.key_id.clone();
    let registration = device.registration_id.expect("registered device");
    seed(&kernel, &caller, &["self:auth:pair"], vec![device]);
    let uid = kernel.principal_directory.uid_for(&caller).unwrap();
    let kind = AdminRequestKind::PairDeviceRevoke {
        principal: caller.clone(),
        key_id: key.clone(),
    };
    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(uid),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: Some(&key),
            registration: Some(registration.into()),
        },
        method: "admin.auth.pair.revoke",
        required_cap: "self:auth:pair",
        target_principal: Some(&caller),
        audit_params: None,
    };
    let authority = authorize_admin_request(&kernel, &context, &kind)
        .await
        .unwrap();
    let reply = super::super::pair_device_handlers::pair_device_revoke(
        &kernel,
        Some(&authority),
        &caller,
        &key,
        Some(&context),
    )
    .await;
    let evidence = reply
        .self_retirement
        .expect("confirmed self-retirement evidence");
    assert_eq!(evidence.principal, caller);
    assert_eq!(evidence.principal_uid, uid);
    assert_eq!(evidence.registration_id, Some(registration));
    assert!(matches!(
        reply.body,
        AdminResponseBody::PairDeviceRevoked {
            key_id,
            retired_calling_device: true,
        } if key_id == key
    ));
    assert_eq!(load(&kernel, &caller).auth.public_keys.len(), 0);
}

async fn stage_activation(
    kernel: &crate::Kernel,
    store: &DurablePairTokenStore,
    row: &DurablePairToken,
    activation: &PairActivation,
) {
    assert!(store.issue(row).await.unwrap());
    assert!(store.reserve_if_unchanged(row).await.unwrap());
    assert!(
        store
            .commit_activation(&kernel.profile_cache, activation)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn authorized_revoke_cancels_an_unpublished_device_without_installing_it() {
    let (_dir, kernel) = fixture().await;
    let principal = pid("unpublished_pairing_owner");
    seed(&kernel, &principal, &["self:auth:pair"], vec![]);
    let previous = load(&kernel, &principal);
    let device = full_device('d');
    let key_id = device.key_id.clone();
    let mut updated = previous.clone();
    updated.auth.methods.push(AuthMethod::Keypair);
    updated.add_device(device);
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let row = DurablePairToken {
        token_hash: hash_token("pending device to cancel"),
        principal_uid: uid,
        expires_at_epoch: now_epoch().saturating_add(300),
        issued_at_epoch: now_epoch(),
        label: None,
        scope: DeviceScope::Full,
    };
    let activation = PairActivation::new(
        row.clone(),
        key_id.clone(),
        previous.clone(),
        updated.clone(),
    );
    let store = DurablePairTokenStore::new(kernel.principal_store.as_ref().unwrap().kv()).unwrap();
    stage_activation(&kernel, &store, &row, &activation).await;

    let context = AdminAuthorizationContext {
        caller: &principal,
        expected_uid: Some(uid),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: None,
            registration: None,
        },
        method: "admin.auth.pair.revoke",
        required_cap: "self:auth:pair",
        target_principal: Some(&principal),
        audit_params: None,
    };
    let revoke = AdminRequestKind::PairDeviceRevoke {
        principal: principal.clone(),
        key_id: key_id.clone(),
    };
    let admitted = authorize_admin_request(&kernel, &context, &revoke)
        .await
        .unwrap();
    let gate = kernel.profile_cache.lock_pair_publication().await;
    // A profile read would fail immediately while the gate is held.
    std::fs::write(kernel.astrid_home.profile_path(&principal), "[").unwrap();
    let mut cancellation = std::pin::pin!(handlers::dispatch_authorized(
        &kernel,
        &admitted,
        revoke.clone()
    ));
    assert!(poll_fn(|cx| Poll::Ready(cancellation.as_mut().poll(cx).is_pending())).await);
    previous.save(&kernel.astrid_home, &principal).unwrap();
    drop(gate);
    let response = cancellation.await;
    assert!(matches!(
        response,
        AdminResponseBody::PairDeviceActivationCancelled { key_id: cancelled } if cancelled == key_id
    ));
    assert!(matches!(
        handlers::dispatch_authorized(&kernel, &admitted, revoke.clone()).await,
        AdminResponseBody::Error(_)
    ));
    store
        .recover_activations(
            &kernel.principal_directory,
            &kernel.profile_cache,
            &kernel.capabilities,
        )
        .await
        .unwrap();
    assert_eq!(load(&kernel, &principal), previous);

    let replacement = DurablePairToken {
        label: Some("replacement".into()),
        ..row
    };
    let activation = PairActivation::new(
        replacement.clone(),
        key_id.clone(),
        previous.clone(),
        updated,
    );
    stage_activation(&kernel, &store, &replacement, &activation).await;
    assert!(matches!(
        handlers::dispatch_authorized(&kernel, &admitted, revoke.clone()).await,
        AdminResponseBody::Error(_)
    ));
    let fresh = authorize_admin_request(&kernel, &context, &revoke)
        .await
        .unwrap();
    assert!(matches!(
        handlers::dispatch_authorized(&kernel, &fresh, revoke).await,
        AdminResponseBody::PairDeviceActivationCancelled { key_id: cancelled } if cancelled == key_id
    ));
    assert_eq!(load(&kernel, &principal), previous);
}

#[tokio::test]
async fn completed_revocation_cannot_replay_a_leftover_pair_activation() {
    let (_temp, kernel) = fixture().await;
    let caller = pid("pending_activation_owner");
    seed(
        &kernel,
        &caller,
        &["self:auth:pair"],
        vec![full_device('b')],
    );
    let previous = load(&kernel, &caller);
    let device = full_device('a');
    let key = device.key_id.clone();
    let mut updated = previous.clone();
    updated.add_device(device);
    let row = DurablePairToken {
        token_hash: hash_token("activation awaiting retirement"),
        principal_uid: kernel.principal_directory.uid_for(&caller).unwrap(),
        expires_at_epoch: now_epoch().saturating_add(300),
        issued_at_epoch: now_epoch(),
        label: None,
        scope: DeviceScope::Full,
    };
    let activation =
        PairActivation::new(row.clone(), key.clone(), previous.clone(), updated.clone());
    let store = DurablePairTokenStore::new(kernel.principal_store.as_ref().unwrap().kv()).unwrap();
    stage_activation(&kernel, &store, &row, &activation).await;
    assert!(
        kernel
            .profile_cache
            .lock_pair_publication()
            .await
            .publish_pair_activation(&caller, &previous, &updated)
            .unwrap()
    );

    let reply = handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: caller.clone(),
            key_id: key,
        },
    )
    .await;
    assert!(
        matches!(reply, AdminResponseBody::PairDeviceRevoked { .. }),
        "{reply:?}"
    );
    assert_eq!(load(&kernel, &caller), previous);
    store
        .recover_activations(
            &kernel.principal_directory,
            &kernel.profile_cache,
            &kernel.capabilities,
        )
        .await
        .unwrap();
    assert_eq!(load(&kernel, &caller), previous);
}

#[tokio::test]
async fn cancellation_refuses_a_second_matching_activation_committed_after_admission() {
    let (_dir, kernel) = fixture().await;
    let principal = pid("ambiguous_pairing_owner");
    seed(&kernel, &principal, &["self:auth:pair"], vec![]);
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let previous = load(&kernel, &principal);
    let device = full_device('e');
    let key_id = device.key_id.clone();
    let mut updated = previous.clone();
    updated.auth.methods.push(AuthMethod::Keypair);
    updated.add_device(device);

    let store = DurablePairTokenStore::new(kernel.principal_store.as_ref().unwrap().kv()).unwrap();
    let stage = async |token: &str| {
        let row = DurablePairToken {
            token_hash: hash_token(token),
            principal_uid: uid,
            expires_at_epoch: now_epoch().saturating_add(300),
            issued_at_epoch: now_epoch(),
            label: None,
            scope: DeviceScope::Full,
        };
        let activation = PairActivation::new(
            row.clone(),
            key_id.clone(),
            previous.clone(),
            updated.clone(),
        );
        stage_activation(&kernel, &store, &row, &activation).await;
    };
    stage("first matching activation").await;
    let context = AdminAuthorizationContext {
        caller: &principal,
        expected_uid: Some(uid),
        device: astrid_events::ipc::DeviceStamp {
            fingerprint: None,
            registration: None,
        },
        method: "admin.auth.pair.revoke",
        required_cap: "self:auth:pair",
        target_principal: Some(&principal),
        audit_params: None,
    };
    let revoke = AdminRequestKind::PairDeviceRevoke {
        principal: principal.clone(),
        key_id: key_id.clone(),
    };
    let admitted = authorize_admin_request(&kernel, &context, &revoke)
        .await
        .unwrap();
    stage("second matching activation").await;

    assert!(matches!(
        handlers::dispatch_authorized(&kernel, &admitted, revoke).await,
        AdminResponseBody::Error(error) if error.contains("multiple pending activations")
    ));
    assert!(
        store
            .capture_unpublished_activation(uid, &key_id)
            .await
            .is_err()
    );
    assert_eq!(load(&kernel, &principal), previous);
}
