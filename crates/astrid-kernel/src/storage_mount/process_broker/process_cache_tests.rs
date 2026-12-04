use super::*;

fn test_key(marker: u8) -> ProcessProjectionKey {
    ProcessProjectionKey {
        principal_uid: astrid_core::PrincipalUid::from_bytes([marker; 32]),
        owner: StateOwner::Principal(astrid_core::PrincipalUid::from_bytes([marker; 32])),
        branch: astrid_core::WorkspaceUid::from_bytes([marker.wrapping_add(1); 16]),
        read_write: true,
    }
}

fn projection_with_cleanup(
    cleanup: ProjectionCleanup,
    cleanup_failed: bool,
) -> Arc<CachedProcessProjection> {
    Arc::new(CachedProcessProjection {
        workspace_mountpoint: PathBuf::from("/private/workspace-admit"),
        home_mountpoint: PathBuf::from("/private/home-admit"),
        fleet_shared_mountpoint: None,
        refs: AtomicU64::new(0),
        closing: AtomicBool::new(false),
        cleanup_failed: AtomicBool::new(cleanup_failed),
        cleanup,
    })
}

#[tokio::test]
async fn admit_releases_cache_lock_before_failed_cleanup_retry() {
    let projection = projection_with_cleanup(Arc::new(|| Box::pin(async { true })), true);
    let cache = Arc::new(tokio::sync::Mutex::new(std::collections::BTreeMap::new()));
    let key = test_key(0xC1);
    cache.lock().await.insert(key, Arc::clone(&projection));
    let guard = cache.lock().await;

    let admitted = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        admit_cached_process_projection(&cache, guard, key),
    )
    .await
    .expect("retry must not deadlock on the projection cache lock")
    .expect("successful cleanup retry");
    let (cached, guard) = admitted;
    assert!(
        cached.is_none(),
        "successful retry must clear the cached pair before a new mount"
    );
    assert!(guard.is_empty());
    drop(guard);
    assert!(
        !projection.cleanup_failed.load(Ordering::Acquire),
        "cleanup_failed must clear only after the pair is removed under the cache lock"
    );
}

#[tokio::test]
async fn concurrent_admit_after_failed_cleanup_does_not_hold_lock_across_join() {
    let projection = projection_with_cleanup(Arc::new(|| Box::pin(async { true })), true);
    let cache = Arc::new(tokio::sync::Mutex::new(std::collections::BTreeMap::new()));
    let key = test_key(0xC2);
    cache.lock().await.insert(key, Arc::clone(&projection));

    let left = {
        let cache = Arc::clone(&cache);
        tokio::spawn(async move {
            let guard = cache.lock().await;
            let (cached, guard) = admit_cached_process_projection(&cache, guard, key)
                .await
                .expect("left admit");
            drop(guard);
            cached.is_some()
        })
    };
    let right = {
        let cache = Arc::clone(&cache);
        tokio::spawn(async move {
            let guard = cache.lock().await;
            let (cached, guard) = admit_cached_process_projection(&cache, guard, key)
                .await
                .expect("right admit");
            drop(guard);
            cached.is_some()
        })
    };

    let left_cached = left.await.expect("left join");
    let right_cached = right.await.expect("right join");
    assert!(
        !left_cached && !right_cached,
        "neither admit should retain a pair after both retries clear the cache"
    );
    assert!(cache.lock().await.is_empty());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mount_for_launch_failure_fences_until_cleanup_can_finish() {
    // Branch, owner, then Fleet shared. Each case must enter mount_for's
    // launch-failure arm, not the cleanup helper used by the other tests.
    for (fail_at, fleet) in [(0_usize, false), (1, false), (2, true)] {
        check_mount_for_launch_failure(fail_at, fleet).await;
    }
}

#[cfg(unix)]
async fn check_mount_for_launch_failure(fail_at: usize, fleet: bool) {
    let home = tempfile::tempdir().expect("process projection home");
    let astrid_home = astrid_core::dirs::AstridHome::from_path(home.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(astrid_home).await;
    if fleet {
        assign_default_principal_to_fleet(&kernel).await;
    }
    let caller = PrincipalId::default();
    let uid = kernel
        .principal_directory
        .uid_for(&caller)
        .expect("default principal uid");
    let broker = KernelProcessStorageMountBroker::new(Arc::downgrade(&kernel));
    broker.install_test_launcher(fail_at);

    let error = mount_for_launch_error(&broker, &caller, uid).await;
    assert!(
        error.contains("injected process provider launch failure"),
        "fail_at={fail_at} fleet={fleet}: {error}"
    );
    let expected_leases = if fleet { 3 } else { 2 };
    assert_eq!(
        kernel.storage_mounts.len(),
        expected_leases,
        "fail_at={fail_at} fleet={fleet} leases: {error}"
    );
    assert_launch_failure_is_fenced(&broker).await;

    broker.release_test_launch_wedge().await;
    broker.reset_test_launcher_for_clean_failure();
    let cleaned = mount_for_launch_error(&broker, &caller, uid).await;
    assert!(
        cleaned.contains("injected process provider launch failure"),
        "clean fail_at={fail_at} fleet={fleet}: {cleaned}"
    );
    assert!(
        broker.projections.lock().await.is_empty(),
        "clean failure must remove the same-key fence: {cleaned}"
    );
    assert!(
        kernel.storage_mounts.is_empty(),
        "clean failure must revoke every projection lease: {cleaned}"
    );
    let process_storage = kernel.astrid_home.run_dir().join("process-storage");
    let leftover = std::fs::read_dir(&process_storage).map_or(0, std::iter::Iterator::count);
    assert_eq!(
        leftover, 0,
        "process storage root must be empty after clean launch failure"
    );
    drop(home);
}

#[cfg(unix)]
async fn mount_for_launch_error(
    broker: &KernelProcessStorageMountBroker,
    caller: &PrincipalId,
    uid: astrid_core::PrincipalUid,
) -> String {
    use astrid_capsule::context::ProcessStorageMountBroker as _;

    match tokio::time::timeout(
        std::time::Duration::from_secs(20),
        broker.mount_for(caller, uid),
    )
    .await
    {
        Ok(Err(error)) => error,
        Ok(Ok(_)) => panic!("injected provider launch must fail"),
        Err(elapsed) => panic!("mount_for launch failure must not hang: {elapsed}"),
    }
}

#[cfg(unix)]
async fn assert_launch_failure_is_fenced(broker: &KernelProcessStorageMountBroker) {
    let projections = broker.projections.lock().await;
    assert_eq!(projections.len(), 1, "launch failure must retain one fence");
    let projection = projections.values().next().expect("fenced projection");
    assert!(
        projection.cleanup_failed.load(Ordering::Acquire),
        "failed STOP must keep cleanup_failed set"
    );
    let mount_root = projection
        .workspace_mountpoint
        .parent()
        .expect("projection mount root");
    assert!(
        mount_root.exists(),
        "failed STOP must retain the mount root"
    );
}

#[cfg(unix)]
async fn assign_default_principal_to_fleet(kernel: &Kernel) {
    use astrid_core::{FleetGenesis, FleetIdentity, PrincipalOwnership, UserGenesis, UserIdentity};

    let user = UserIdentity::from_genesis(UserGenesis::from_parts(
        uuid::Uuid::from_u128(0x2592),
        chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("user timestamp"),
        [0x59; 32],
    ))
    .expect("test fleet user");
    let fleet = FleetIdentity::from_genesis(FleetGenesis::from_parts(
        uuid::Uuid::from_u128(0x2593),
        chrono::DateTime::from_timestamp(1_700_000_001, 0).expect("fleet timestamp"),
        user.uid,
    ))
    .expect("test fleet");
    kernel
        .ownership_store()
        .create_user(user.clone())
        .await
        .expect("create fleet user");
    kernel
        .ownership_store()
        .create_fleet(fleet.clone())
        .await
        .expect("create fleet");
    kernel
        .ownership_store()
        .assign_principal(PrincipalOwnership {
            principal_uid: kernel
                .principal_directory
                .uid_for(&PrincipalId::default())
                .expect("default principal uid"),
            fleet_uid: fleet.uid,
            assigned_by: user.uid,
        })
        .await
        .expect("assign default principal to fleet");
}
