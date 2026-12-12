use super::*;

#[tokio::test]
async fn partial_cleanup_can_be_retried_without_reopening_the_lease() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        root.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let retained = lease.resource_path.join("retained");
    std::fs::write(&retained, b"keep").unwrap();

    let error = revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap_err();
    assert!(error.contains("clean up storage mount"), "{error}");
    assert!(!state.is_live());
    assert!(Arc::ptr_eq(
        kernel.storage_mounts.get(&lease.mount_id).unwrap().value(),
        &state,
    ));

    std::fs::remove_file(retained).unwrap();
    revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap();
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!lease.resource_path.exists());
}

#[cfg(windows)]
#[test]
fn checked_retry_retires_manifest_lock_before_removing_the_lease_directory() {
    use astrid_core::platform_fs;

    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("lease");
    platform_fs::ensure_private_directory(&root).unwrap();
    let manifest = root.join(LEASE_MANIFEST_NAME);
    platform_fs::atomic_write_private_file(&manifest, b"lease").unwrap();
    let endpoint = root.join("control.endpoint");
    let journal = root.join(".astrid-private-write.transaction.json");
    std::fs::write(&journal, b"pending recovery").unwrap();

    assert!(remove_mount_resources(&root, &endpoint).is_err());
    assert_eq!(std::fs::read(&manifest).unwrap(), b"lease");
    assert_eq!(std::fs::read(&journal).unwrap(), b"pending recovery");

    std::fs::remove_file(journal).unwrap();
    remove_mount_resources(&root, &endpoint).unwrap();
    assert!(!root.exists());
}
