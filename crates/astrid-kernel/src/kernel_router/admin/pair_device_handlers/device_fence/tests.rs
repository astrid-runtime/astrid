use super::{PairIssueError, before_removal, remove_after_fences};
use astrid_core::dirs::AstridHome;
use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile};
use astrid_core::{PrincipalId, PrincipalUid};

#[tokio::test]
async fn fenced_removal_rechecks_the_original_uid_before_touching_the_profile() {
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let owner = PrincipalId::new("fenced-device-owner").unwrap();
    let renamed = PrincipalId::new("renamed-device-owner").unwrap();
    let original_uid = PrincipalUid::from_bytes([4; 32]);
    let replacement_uid = PrincipalUid::from_bytes([5; 32]);
    kernel
        .principal_directory
        .register(owner.clone(), original_uid)
        .unwrap();

    let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let fingerprint = device.key_id.clone();
    let mut profile = PrincipalProfile {
        enabled: true,
        ..Default::default()
    };
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys.push(device);
    profile
        .save_to_path(&PrincipalProfile::path_for(&kernel.astrid_home, &owner))
        .unwrap();

    let _admin = kernel.admin_write_lock.lock().await;
    let publication = kernel.profile_cache.lock_pair_publication().await;
    let key = DeviceKeyId::new(fingerprint.as_str()).unwrap();
    let Ok(fenced) = before_removal(&kernel, None, &owner, &publication, &key, None).await else {
        panic!("retirement fences must complete before the owner changes");
    };

    // Change only the live directory binding while retaining the old profile.
    kernel
        .principal_directory
        .rename(original_uid, &owner, renamed)
        .unwrap();
    kernel
        .principal_directory
        .register(owner.clone(), replacement_uid)
        .unwrap();

    assert!(matches!(
        remove_after_fences(&kernel, None, &publication, fenced),
        Err(PairIssueError::Unauthorized(_))
    ));
    let loaded = PrincipalProfile::load_required(&kernel.astrid_home, &owner).unwrap();
    assert!(loaded.auth.device_by_key_id(&fingerprint).is_some());
}
