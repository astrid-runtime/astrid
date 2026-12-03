use super::{PairIssueError, before_removal, remove_after_fences};
use crate::Kernel;
use crate::kernel_router::admin::request_authorization::{
    AdminAuthorizationContext, authorize_admin_request,
};
use astrid_core::dirs::AstridHome;
use astrid_core::kernel_api::AdminRequestKind;
use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile};
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_events::ipc::DeviceStamp;
use std::sync::Arc;

async fn fixture() -> (
    tempfile::TempDir,
    Arc<Kernel>,
    PrincipalId,
    PrincipalUid,
    String,
) {
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let owner = PrincipalId::new("fenced-device-owner").unwrap();
    let uid = PrincipalUid::from_bytes([4; 32]);
    kernel
        .principal_directory
        .register(owner.clone(), uid)
        .unwrap();

    let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let fingerprint = device.key_id.clone();
    let mut profile = PrincipalProfile {
        enabled: true,
        grants: vec!["self:auth:pair".into()],
        ..Default::default()
    };
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys.push(device);
    profile.save(&kernel.astrid_home, &owner).unwrap();
    (directory, kernel, owner, uid, fingerprint)
}

fn rebind(kernel: &Kernel, owner: &PrincipalId, original_uid: PrincipalUid) -> PrincipalUid {
    let renamed = PrincipalId::new("renamed-device-owner").unwrap();
    let replacement = PrincipalUid::from_bytes([5; 32]);
    kernel
        .principal_directory
        .rename(original_uid, owner, renamed)
        .unwrap();
    kernel
        .principal_directory
        .register(owner.clone(), replacement)
        .unwrap();
    replacement
}

fn assert_device_remains(kernel: &Kernel, owner: &PrincipalId, fingerprint: &str) {
    let loaded = PrincipalProfile::load_required(&kernel.astrid_home, owner).unwrap();
    assert!(loaded.auth.device_by_key_id(fingerprint).is_some());
}

#[tokio::test]
async fn fenced_removal_rechecks_the_original_uid_before_touching_the_profile() {
    let (_directory, kernel, owner, original_uid, fingerprint) = fixture().await;
    let _admin = kernel.admin_write_lock.lock().await;
    let publication = kernel.profile_cache.lock_pair_publication().await;
    let key = DeviceKeyId::new(fingerprint.as_str()).unwrap();
    let Ok(fenced) = before_removal(&kernel, None, &owner, &publication, &key, None).await else {
        panic!("retirement fences must complete before the owner changes");
    };

    rebind(&kernel, &owner, original_uid);
    assert!(matches!(
        remove_after_fences(&kernel, None, &publication, fenced),
        Err(PairIssueError::Unauthorized(_))
    ));
    assert_device_remains(&kernel, &owner, &fingerprint);
}

#[tokio::test]
async fn fenced_removal_cannot_use_authorization_for_the_replacement_uid() {
    let (_directory, kernel, owner, original_uid, fingerprint) = fixture().await;
    let request = AdminRequestKind::PairDeviceRevoke {
        principal: owner.clone(),
        key_id: fingerprint.clone(),
    };
    let context = AdminAuthorizationContext {
        caller: &owner,
        expected_uid: Some(original_uid),
        device: DeviceStamp::default(),
        method: "admin.auth.pair.revoke",
        required_cap: "self:auth:pair",
        target_principal: Some(&owner),
        audit_params: None,
    };
    let admitted = authorize_admin_request(&kernel, &context, &request)
        .await
        .unwrap();
    let key = DeviceKeyId::new(fingerprint.as_str()).unwrap();
    let Some(super::super::DeviceRevocation::Registered(target)) =
        admitted.device_revocation.as_ref()
    else {
        panic!("request must capture the device registration");
    };
    let admin = kernel.admin_write_lock.lock().await;
    let publication = kernel.profile_cache.lock_pair_publication().await;
    let Ok(fenced) = before_removal(
        &kernel,
        Some(&admitted),
        &owner,
        &publication,
        &key,
        Some(target),
    )
    .await
    else {
        panic!("retirement fences must complete before the owner changes");
    };

    let replacement = rebind(&kernel, &owner, original_uid);
    // Authorizing another request takes the administration lock while it
    // captures the currently registered device.
    drop(publication);
    drop(admin);
    let context = AdminAuthorizationContext {
        expected_uid: Some(replacement),
        ..context
    };
    let replacement_request = authorize_admin_request(&kernel, &context, &request)
        .await
        .unwrap();
    let _admin = kernel.admin_write_lock.lock().await;
    let publication = kernel.profile_cache.lock_pair_publication().await;
    assert!(matches!(
        remove_after_fences(&kernel, Some(&replacement_request), &publication, fenced),
        Err(PairIssueError::Unauthorized(reason))
            if reason.contains("retirement fence does not match")
    ));
    assert_device_remains(&kernel, &owner, &fingerprint);
}
