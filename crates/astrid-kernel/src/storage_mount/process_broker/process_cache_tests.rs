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
        observe_providers: Box::new(|| Ok(())),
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
async fn completed_projection_cleanup_keeps_a_replacement_cache_entry() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let cleanup: ProjectionCleanup = {
        let entered = Arc::clone(&entered);
        let resume = Arc::clone(&resume);
        Arc::new(move || {
            let entered = Arc::clone(&entered);
            let resume = Arc::clone(&resume);
            Box::pin(async move {
                entered.notify_one();
                resume.notified().await;
                true
            })
        })
    };
    let original = projection_with_cleanup(cleanup, true);
    let replacement = projection_with_cleanup(Arc::new(|| Box::pin(async { true })), false);
    let key = test_key(0xC3);
    let cache = Arc::new(tokio::sync::Mutex::new(ProjectionMap::new()));
    cache.lock().await.insert(key, Arc::clone(&original));

    let cleanup_task = {
        let cache = Arc::clone(&cache);
        let original = Arc::clone(&original);
        tokio::spawn(async move { retry_failed_projection(&original, &cache, key).await })
    };
    let budget = std::time::Duration::from_secs(3);
    tokio::time::timeout(budget, entered.notified())
        .await
        .unwrap();
    cache.lock().await.insert(key, Arc::clone(&replacement));
    resume.notify_one();

    assert!(
        tokio::time::timeout(budget, cleanup_task)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(Arc::ptr_eq(
        cache.lock().await.get(&key).unwrap(),
        &replacement
    ));
    assert!(original.cleanup_failed.load(Ordering::Acquire));
}

#[tokio::test]
async fn failed_provider_observation_refuses_reuse_without_tearing_down_active_projection() {
    let checks = Arc::new(AtomicU64::new(0));
    let observer_calls = Arc::clone(&checks);
    let mut projection = projection_with_cleanup(Arc::new(|| Box::pin(async { true })), false);
    Arc::get_mut(&mut projection).unwrap().observe_providers = Box::new(move || {
        observer_calls.fetch_add(1, Ordering::Relaxed);
        Err("workspace provider exited".to_owned())
    });
    projection.refs.store(1, Ordering::Release);
    let key = test_key(0xC4);
    let cache = Arc::new(tokio::sync::Mutex::new(ProjectionMap::new()));
    let mut guard = cache.lock().await;
    guard.insert(key, Arc::clone(&projection));
    let Err(error) =
        retain_locked_projection(Arc::clone(&projection), guard, Arc::clone(&cache), key)
    else {
        panic!("a failed observation must refuse a cached projection");
    };
    assert_eq!(error, "workspace provider exited");
    assert_eq!(checks.load(Ordering::Relaxed), 1);
    assert_eq!(projection.refs.load(Ordering::Acquire), 1);
    assert!(!projection.closing.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(
        cache.lock().await.get(&key).unwrap(),
        &projection
    ));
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
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mount_for_launch_failure_fences_until_cleanup_can_finish() {
    // Branch, owner, then Fleet shared. Each case must enter mount_for's
    // launch-failure arm and keep the same-key fence while STOP is wedged.
    for (fail_at, fleet) in [(0_usize, false), (1, false), (2, true)] {
        check_mount_for_launch_failure(fail_at, fleet).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn mount_for_rolls_back_after_a_ready_provider_exits() {
    for fleet in [false, true] {
        let fixture = ProjectionFailureFixture::open(fleet).await;
        fixture.broker.install_test_launcher(usize::MAX);
        let error = mount_for_error(&fixture.broker, fixture.uid).await;
        assert!(
            error.contains("exited before projection publication"),
            "{error}"
        );
        assert_eq!(fixture.broker.launch_calls(), if fleet { 3 } else { 2 });
        assert_projection_cleaned(&fixture, "exited ready provider").await;
    }
}

#[cfg(unix)]
async fn check_mount_for_launch_failure(fail_at: usize, fleet: bool) {
    let fixture = ProjectionFailureFixture::open(fleet).await;
    fixture.broker.install_test_launcher(fail_at);
    let uid = fixture.uid;
    let launched = {
        let broker = Arc::clone(&fixture.broker);
        tokio::spawn(async move { mount_for_result(&broker, uid).await })
    };

    wait_for_cleanup_fence(&fixture.broker).await;
    let guard = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        fixture.broker.projections.lock(),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "fail_at={fail_at} fleet={fleet}: projection lock must be free while rollback cleans up"
        )
    });
    drop(guard);

    let calls_before_retry = fixture.broker.launch_calls();
    let retry = {
        let broker = Arc::clone(&fixture.broker);
        tokio::spawn(async move { mount_for_result(&broker, uid).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(
        !retry.is_finished(),
        "fail_at={fail_at} fleet={fleet}: same-key retry must stay pending behind the fence"
    );
    assert_eq!(
        fixture.broker.launch_calls(),
        calls_before_retry,
        "fail_at={fail_at} fleet={fleet}: fenced retry must not launch a provider"
    );
    assert_cleanup_fence_held(&fixture.broker, fail_at, fleet).await;
    let root = fixture.kernel.astrid_home.run_dir().join("process-storage");
    let projection = std::fs::read_dir(root).unwrap().next().unwrap().unwrap();
    let record = projection.path().join(super::restart_record::RECORD_NAME);
    astrid_core::platform_fs::validate_private_file(&record).unwrap();
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap();
    let directory_id = uuid::Uuid::parse_str(projection.file_name().to_str().unwrap()).unwrap();
    assert_eq!(record["projection"], serde_json::json!(directory_id));
    assert_eq!(
        record["root_identity"],
        serde_json::json!(
            astrid_core::platform_fs::private_directory_identity(&projection.path()).unwrap()
        )
    );
    let workspace = projection
        .path()
        .join(super::restart_record::WORKSPACE_MOUNTPOINT);
    let owner = projection
        .path()
        .join(super::restart_record::OWNER_MOUNTPOINT);
    let shared = projection
        .path()
        .join(super::restart_record::SHARED_MOUNTPOINT);
    assert_eq!(
        record["mountpoints"],
        serde_json::json!({
            "workspace": astrid_core::platform_fs::private_directory_identity(&workspace).unwrap(),
            "home": astrid_core::platform_fs::private_directory_identity(&owner).unwrap(),
            "fleet_shared": fleet.then(|| astrid_core::platform_fs::private_directory_identity(&shared).unwrap()),
        }),
    );
    assert_eq!(record["parent_pid"], std::process::id());
    assert_eq!(
        record["parent_start"],
        serde_json::json!(parent_start_identity(std::process::id()).unwrap())
    );

    let expected_leases = if fleet { 3 } else { 2 };
    assert_eq!(
        fixture.kernel.storage_mounts.len(),
        expected_leases,
        "fail_at={fail_at} fleet={fleet}: wedged STOP must still hold the issued leases"
    );

    retry.abort();
    let _ = retry.await;
    fixture.broker.release_test_launch_wedge().await;
    let launched = launched.await.expect("launch task");
    let Err(error) = launched else {
        panic!("fail_at={fail_at} fleet={fleet}: injected provider launch must fail");
    };
    assert!(
        error.contains("injected process provider launch failure"),
        "fail_at={fail_at} fleet={fleet}: {error}"
    );
    assert_projection_cleaned(&fixture, "wedged launch failure").await;

    fixture.broker.reset_test_launcher_for_clean_failure();
    let cleaned = mount_for_error(&fixture.broker, uid).await;
    assert!(
        cleaned.contains("injected process provider launch failure"),
        "clean fail_at={fail_at} fleet={fleet}: {cleaned}"
    );
    assert_projection_cleaned(&fixture, "clean launch failure").await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_launch_rollback_retains_cleanup_for_the_same_projection() {
    let fixture = ProjectionFailureFixture::open(false).await;
    fixture.broker.install_test_launcher(0);
    let uid = fixture.uid;
    let launched = {
        let broker = Arc::clone(&fixture.broker);
        tokio::spawn(async move { mount_for_result(&broker, uid).await })
    };

    wait_for_cleanup_fence(&fixture.broker).await;
    launched.abort();
    assert!(matches!(launched.await, Err(error) if error.is_cancelled()));
    assert!(cleanup_fence_is_held(&fixture.broker).await);
    assert_eq!(fixture.kernel.storage_mounts.len(), 2);

    let (key, projection) = {
        let cache = fixture.broker.projections.lock().await;
        let (key, projection) = cache.first_key_value().unwrap();
        (*key, Arc::clone(projection))
    };
    fixture.broker.release_test_launch_wedge().await;
    let guard = fixture.broker.projections.lock().await;
    let (cached, guard) = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        admit_cached_process_projection(&fixture.broker.projections, guard, key),
    )
    .await
    .expect("cleanup retry must finish")
    .expect("cleanup retry must succeed");
    assert!(cached.is_none());
    drop(guard);
    assert!(!projection.cleanup_failed.load(Ordering::Acquire));
    assert_eq!(fixture.broker.launch_calls(), 1);
    assert_projection_cleaned(&fixture, "cancelled launch rollback").await;
}

#[cfg(unix)]
async fn wait_for_cleanup_fence(broker: &KernelProcessStorageMountBroker) {
    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(8))
        .expect("fence wait deadline");
    loop {
        if cleanup_fence_is_held(broker).await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "launch failure must publish one cleanup_failed fence within 8s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[cfg(unix)]
async fn assert_cleanup_fence_held(
    broker: &KernelProcessStorageMountBroker,
    fail_at: usize,
    fleet: bool,
) {
    assert!(
        cleanup_fence_is_held(broker).await,
        "fail_at={fail_at} fleet={fleet}: same-key fence must remain while STOP is wedged"
    );
}

#[cfg(unix)]
async fn cleanup_fence_is_held(broker: &KernelProcessStorageMountBroker) -> bool {
    let projections = broker.projections.lock().await;
    projections.len() == 1
        && projections
            .values()
            .next()
            .is_some_and(|projection| projection.cleanup_failed.load(Ordering::Acquire))
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn launch_handshake_failure_releases_projection_lock_before_stop() {
    let fixture = ProjectionFailureFixture::open(false).await;
    fixture.broker.install_handshake_failure_launcher();
    let uid = fixture.uid;
    let launched = {
        let broker = Arc::clone(&fixture.broker);
        tokio::spawn(async move { mount_for_result(&broker, uid).await })
    };

    wait_for_cleanup_fence(&fixture.broker).await;
    let guard = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        fixture.broker.projections.lock(),
    )
    .await
    .expect("projection lock must be free while STOP handles a handshake failure");
    drop(guard);

    let roots = fixture.kernel.astrid_home.run_dir().join("process-storage");
    let root = std::fs::read_dir(roots)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("provider-workspace.json")).unwrap())
            .unwrap();
    assert_eq!(receipt["version"], 2);
    assert_eq!(receipt["role"], "workspace");
    assert_eq!(
        receipt["projection"],
        serde_json::json!(
            uuid::Uuid::parse_str(root.file_name().unwrap().to_str().unwrap()).unwrap()
        )
    );
    let pid = u32::try_from(receipt["pid"].as_u64().unwrap()).unwrap();
    assert_eq!(
        receipt["start"],
        serde_json::json!(parent_start_identity(pid).unwrap())
    );
    assert!(!root.join("provider-owner.json").exists());
    assert!(receipt.get("token").is_none());

    let calls_before_retry = fixture.broker.launch_calls();
    let retry = {
        let broker = Arc::clone(&fixture.broker);
        tokio::spawn(async move { mount_for_result(&broker, uid).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(
        !retry.is_finished(),
        "same-key retry must stay pending behind the handshake-failure fence"
    );
    assert_eq!(
        fixture.broker.launch_calls(),
        calls_before_retry,
        "fenced retry must not enter provider launch"
    );
    retry.abort();
    let _ = retry.await;
    fixture.broker.release_test_launch_wedge().await;
    let launched = launched.await.expect("launch task");
    let Err(error) = launched else {
        panic!("handshake failure must return Err");
    };
    assert!(
        error.contains("native storage provider stdout unavailable"),
        "failure must come from the production handshake return: {error}"
    );
    assert_projection_cleaned(&fixture, "handshake failure").await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mount_for_pre_lease_and_lease_failures_leave_no_projection() {
    for fleet in [false, true] {
        check_pre_lease_failure(fleet).await;
    }
    // Attempt 0 is before the branch lease and stays armed. Attempt 1 rolls
    // back that branch lease. Attempt 2 exists only for a Fleet projection and
    // rolls back the branch and owner leases; Fleet shared is not issued yet.
    for (attempt, fleet) in [(0_usize, false), (1, false), (2, true)] {
        check_lease_attempt_failure(attempt, fleet).await;
    }
}

#[cfg(unix)]
async fn check_pre_lease_failure(fleet: bool) {
    let fixture = ProjectionFailureFixture::open(fleet).await;
    fixture
        .broker
        .install_test_launcher_config(TestLauncherConfig {
            launch_call: usize::MAX,
            lease_attempt: None,
            before_lease: true,
            fail_handshake: false,
        });
    let error = mount_for_error(&fixture.broker, fixture.uid).await;
    assert!(
        error.contains("injected process projection pre-lease failure"),
        "fleet={fleet}: {error}"
    );
    assert_eq!(
        fixture.broker.launch_calls(),
        0,
        "fleet={fleet}: pre-lease failure must not launch"
    );
    assert_eq!(
        fixture.broker.lease_attempts(),
        0,
        "fleet={fleet}: pre-lease failure must not request a lease"
    );
    assert!(
        !fixture.broker.pre_lease_failure_armed(),
        "fleet={fleet}: pre-lease injection is one-shot"
    );
    assert_projection_cleaned(&fixture, "pre-lease failure").await;
}

#[cfg(unix)]
async fn check_lease_attempt_failure(attempt: usize, fleet: bool) {
    let fixture = ProjectionFailureFixture::open(fleet).await;
    fixture
        .broker
        .install_test_launcher_config(TestLauncherConfig {
            launch_call: usize::MAX,
            lease_attempt: Some(attempt),
            before_lease: false,
            fail_handshake: false,
        });
    let error = mount_for_error(&fixture.broker, fixture.uid).await;
    assert!(
        error.contains("injected process projection lease failure"),
        "attempt={attempt} fleet={fleet}: {error}"
    );
    let expected_attempts = attempt.checked_add(1).expect("lease attempt count");
    assert_eq!(
        fixture.broker.lease_attempts(),
        expected_attempts,
        "attempt={attempt} fleet={fleet}: failing attempt must be the last lease request"
    );
    assert_eq!(
        fixture.broker.launch_calls(),
        0,
        "attempt={attempt} fleet={fleet}: lease failure must not launch a provider"
    );
    assert_projection_cleaned(&fixture, "lease failure").await;
}

#[cfg(unix)]
struct ProjectionFailureFixture {
    kernel: Arc<Kernel>,
    broker: Arc<KernelProcessStorageMountBroker>,
    uid: astrid_core::PrincipalUid,
    _home: tempfile::TempDir,
}

#[cfg(unix)]
impl ProjectionFailureFixture {
    async fn open(fleet: bool) -> Self {
        let home = tempfile::tempdir().expect("process projection home");
        let astrid_home = astrid_core::dirs::AstridHome::from_path(home.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(astrid_home).await;
        if fleet {
            assign_default_principal_to_fleet(&kernel).await;
        }
        let uid = kernel
            .principal_directory
            .uid_for(&PrincipalId::default())
            .expect("default principal uid");
        let broker = Arc::new(KernelProcessStorageMountBroker::new(Arc::downgrade(
            &kernel,
        )));
        Self {
            kernel,
            broker,
            uid,
            _home: home,
        }
    }
}

#[cfg(unix)]
async fn mount_for_result(
    broker: &KernelProcessStorageMountBroker,
    uid: astrid_core::PrincipalUid,
) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
    use astrid_capsule::context::ProcessStorageMountBroker as _;

    let caller = PrincipalId::default();
    broker.mount_for(&caller, uid).await
}

#[cfg(unix)]
async fn mount_for_error(
    broker: &KernelProcessStorageMountBroker,
    uid: astrid_core::PrincipalUid,
) -> String {
    let Err(error) = mount_for_result(broker, uid).await else {
        panic!("injected process projection failure must return Err");
    };
    error
}

#[cfg(unix)]
async fn assert_projection_cleaned(fixture: &ProjectionFailureFixture, reason: &str) {
    assert!(
        fixture.broker.projections.lock().await.is_empty(),
        "{reason}: projection cache must not keep a fence"
    );
    assert!(
        fixture.kernel.storage_mounts.is_empty(),
        "{reason}: projection leases must be gone"
    );
    let process_storage = fixture.kernel.astrid_home.run_dir().join("process-storage");
    let leftover = std::fs::read_dir(&process_storage).map_or(0, std::iter::Iterator::count);
    assert_eq!(leftover, 0, "{reason}: process storage root must be empty");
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
