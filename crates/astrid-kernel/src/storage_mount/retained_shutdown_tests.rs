//! Retained runtime finalization after a native mount cleanup failure.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_shutdown_reports_mount_cleanup_error_and_drains_other_leases() {
    use astrid_storage::principal_state::RuntimeLifecycleGuard;

    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let finalizer = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let mount = |path: &'static str| {
        issue_lease(
            &kernel,
            caller.clone(),
            false,
            StorageProviderViewV1::Principal(caller.clone()),
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            temporary.path().join(path),
        )
    };
    let blocked = mount("blocked").await.unwrap();
    let peer = mount("peer").await.unwrap();
    let retained = blocked.resource_path.join("retained");
    std::fs::write(&retained, b"keep").unwrap();
    let pending = kernel.shutdown_retain_pending(None).await.unwrap();
    assert!(
        !kernel
            .storage_mounts
            .get(&blocked.mount_id)
            .unwrap()
            .is_live()
    );
    let peer_registered = kernel.storage_mounts.contains_key(&peer.mount_id);
    let peer_resources_present = peer.resource_path.exists();
    assert_eq!(std::fs::read(&retained).unwrap(), b"keep");

    let receipt = pending.handoff_for_finalization().unwrap();
    let error = finalizer.finish_retained(receipt).unwrap_err().to_string();
    assert!(
        !peer_registered && !peer_resources_present,
        "peer {} must drain before finalization (registered: {peer_registered}, resources present: {peer_resources_present}); shutdown reported: {error}",
        peer.mount_id,
    );
    assert!(
        error.contains(&format!("clean up storage mount {}", blocked.mount_id)),
        "{error}"
    );
    // Whole-runtime finalization retires the Windows run directory, which
    // contains mount resources. Unix lease resources are outside that tree.
    #[cfg(windows)]
    assert!(!blocked.resource_path.exists());
    #[cfg(unix)]
    {
        assert_eq!(std::fs::read(&retained).unwrap(), b"keep");
        std::fs::remove_file(retained).unwrap();
    }
    revoke_lease(&kernel, &caller, false, blocked.mount_id)
        .await
        .unwrap();
    assert!(!kernel.storage_mounts.contains_key(&blocked.mount_id));
    assert!(!blocked.resource_path.exists());
}
