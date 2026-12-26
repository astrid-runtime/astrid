//! Native identity checks at the administrative sync worker boundary.

use super::*;

#[tokio::test]
async fn administrative_sync_requires_the_issued_backing_and_mutex() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    assert_eq!(
        callback(&lease, &lease.lease_token, create("dirty-before-sync.bin")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    assert!(state.dirty.load(Ordering::Acquire));

    let issued = &state.issued.backing;
    let unissued = Arc::new(MountBacking {
        home: issued.home.clone(),
        store: issued.store.clone(),
        mutations: Arc::clone(&issued.mutations),
    });
    let unissued_mutex = Arc::new(tokio::sync::Mutex::new(()));
    for (case, backing, mutex) in [
        ("unissued backing", unissued, Arc::clone(&issued.mutations)),
        ("unissued mutex", Arc::clone(issued), unissued_mutex),
    ] {
        let guard = Arc::clone(&mutex).lock_owned().await;
        let permit = state.accept_callback().unwrap();
        let refused =
            spawn_mount_worker((Arc::clone(&state), backing, guard), permit, run_admin_sync)
                .await
                .unwrap();
        assert_eq!(refused.unwrap_err(), STALE_LEASE, "{case}");
        assert!(state.dirty.load(Ordering::Acquire), "{case}");
        assert!(
            mutex.try_lock().is_ok(),
            "{case}: worker must release its mutex"
        );
    }

    assert_eq!(
        sync_lease(&kernel, &caller, true, lease.mount_id)
            .await
            .unwrap(),
        lease.mount_id
    );
    assert!(!state.dirty.load(Ordering::Acquire));
}
