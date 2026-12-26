//! Native mount retirement and retained runtime finalization.

use super::*;

#[cfg(unix)]
#[test]
fn endpoint_removal_failure_preserves_mount_manifest_and_root() {
    let temporary = tempfile::tempdir().expect("temporary directory");
    let root = temporary.path().join("lease");
    std::fs::create_dir(&root).expect("lease root");
    let manifest = root.join(LEASE_MANIFEST_NAME);
    std::fs::write(&manifest, b"retain until endpoint removal").expect("lease manifest");
    let endpoint = root.join("control.endpoint");
    std::fs::create_dir(&endpoint).expect("directory blocks endpoint unlink");

    let error = remove_mount_resources(&root, &endpoint).expect_err("endpoint unlink must fail");
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(endpoint.is_dir());
    assert_eq!(
        std::fs::read(&manifest).expect("manifest remains"),
        b"retain until endpoint removal"
    );

    std::fs::remove_dir(&endpoint).expect("clear the obstruction");
    remove_mount_resources(&root, &endpoint).expect("retry removes remaining resources");
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn blocked_endpoint_withholds_retirement_receipt_and_retains_lease_for_retry() {
    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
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
        temporary.path().join("mount"),
    )
    .await
    .expect("issue a native mount");
    let selected = Arc::clone(
        kernel
            .storage_mounts
            .get(&lease.mount_id)
            .expect("issued lease")
            .value(),
    );
    let manifest = selected.resource_path.join(LEASE_MANIFEST_NAME);
    let manifest_bytes = std::fs::read(&manifest).expect("read issued manifest");
    // Leave the bound socket open, but make the endpoint pathname refuse unlink.
    std::fs::remove_file(&selected.callback_path).expect("unlink original socket path");
    std::fs::create_dir(&selected.callback_path).expect("place endpoint obstruction");

    let error = revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .expect_err("blocked endpoint must withhold a retirement receipt");
    assert!(
        error.contains(&format!("clean up storage mount {}", lease.mount_id)),
        "{error}"
    );
    assert_eq!(
        std::fs::read(&manifest).expect("manifest retained"),
        manifest_bytes
    );
    {
        let retained = kernel
            .storage_mounts
            .get(&lease.mount_id)
            .expect("lease retained for retry");
        assert!(Arc::ptr_eq(retained.value(), &selected));
        assert!(!retained.is_live());
    }

    std::fs::remove_dir(&selected.callback_path).expect("clear endpoint obstruction");
    let receipt = revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .expect("retry the original lease");
    assert_eq!(receipt.mount_id(), lease.mount_id);
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!selected.resource_path.exists());
}

#[cfg(windows)]
#[tokio::test]
async fn held_manifest_lock_leaves_the_same_mount_sealed_for_retry() {
    use std::os::windows::fs::OpenOptionsExt as _;

    use astrid_core::platform_fs;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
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
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let selected = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let manifest = selected.resource_path.join(LEASE_MANIFEST_NAME);
    let manifest_bytes = std::fs::read(&manifest).unwrap();
    // Model an existing private transaction lock with an open, non-delete-sharing handle.
    platform_fs::atomic_write_private_file(&manifest, &manifest_bytes).unwrap();
    let lock = selected
        .resource_path
        .join(platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME);
    let held = std::fs::OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(lock)
        .unwrap();

    let error = revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .expect_err("a held lock must withhold retirement");
    assert!(
        error.contains(&format!("clean up storage mount {}", lease.mount_id)),
        "{error}"
    );
    assert_eq!(std::fs::read(&manifest).unwrap(), manifest_bytes);
    {
        let retained = kernel.storage_mounts.get(&lease.mount_id).unwrap();
        assert!(Arc::ptr_eq(retained.value(), &selected));
        assert!(!retained.is_live());
    }

    drop(held);
    let receipt = revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!selected.resource_path.exists());
}

#[tokio::test]
async fn foreign_lifecycle_drain_preserves_live_mount_until_own_gate_drains() {
    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .expect("issue a native mount");

    let foreign = crate::runtime_work::RuntimeWork::default();
    let error = drain_shutdown_mounts(&kernel, foreign.close_and_drain().await)
        .await
        .expect_err("foreign drain must be refused");
    assert!(
        error.to_string().contains("foreign lifecycle drain"),
        "{error}"
    );
    assert!(
        kernel
            .storage_mounts
            .get(&lease.mount_id)
            .expect("lease remains registered")
            .is_live()
    );
    assert!(lease.resource_path.exists());

    let own_drain = kernel.runtime_work.close_and_drain().await;
    drain_shutdown_mounts(&kernel, own_drain)
        .await
        .expect("retire the mount with its own drain");
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!lease.resource_path.exists());
}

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
    // Whole-runtime finalization retires the Windows run directory. A
    // registry row still retained after that cleanup must be retryable.
    #[cfg(windows)]
    {
        assert!(
            !blocked.resource_path.exists(),
            "finalization left the retired mount directory {}: {error}",
            blocked.resource_path.display(),
        );
        revoke_lease_if_present(&kernel, &caller, false, blocked.mount_id)
            .await
            .unwrap();
    }
    // Unix lease resources live outside the retired run directory.
    #[cfg(unix)]
    {
        assert_eq!(std::fs::read(&retained).unwrap(), b"keep");
        std::fs::remove_file(retained).unwrap();
        revoke_lease(&kernel, &caller, false, blocked.mount_id)
            .await
            .unwrap();
    }
    assert!(!kernel.storage_mounts.contains_key(&blocked.mount_id));
    assert!(!blocked.resource_path.exists());
}
