use super::*;

#[tokio::test]
async fn partial_cleanup_can_be_retried_without_reopening_the_lease() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_read_only(&kernel, &caller, &root.path().join("mount")).await;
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
