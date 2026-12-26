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
async fn cancelled_final_projection_teardown_leaves_the_selected_row_retryable() {
    let calls = Arc::new(AtomicU64::new(0));
    let cleanup_calls = Arc::clone(&calls);
    let entered = Arc::new(tokio::sync::Notify::new());
    let cleanup_entered = Arc::clone(&entered);
    let cleanup: ProjectionCleanup = Arc::new(move || {
        let entered = Arc::clone(&cleanup_entered);
        let calls = Arc::clone(&cleanup_calls);
        Box::pin(async move {
            if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                entered.notify_one();
                std::future::pending::<()>().await;
            }
            true
        })
    });
    let projection = projection_with_cleanup(cleanup, false);
    let cache = Arc::new(tokio::sync::Mutex::new(ProjectionMap::new()));
    let key = test_key(0xC5);
    projection.refs.store(1, Ordering::Release);
    cache.lock().await.insert(key, Arc::clone(&projection));
    let worker = {
        let projection = Arc::clone(&projection);
        let cache = Arc::clone(&cache);
        tokio::spawn(async move {
            let closing = {
                let guard = cache.lock().await;
                projection_release::release_reference(
                    &*guard,
                    &key,
                    &projection,
                    |selected| {
                        selected.refs.fetch_update(
                            Ordering::AcqRel,
                            Ordering::Acquire,
                            projection_release::decrement_refs,
                        )
                    },
                    |cache, key, selected| {
                        cache.get(key).is_some_and(|row| Arc::ptr_eq(row, selected))
                    },
                    |selected| selected.closing.store(true, Ordering::Release),
                )
                .unwrap()
                .unwrap()
            };
            finish_projection_close(closing, &cache, key).await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), entered.notified())
        .await
        .expect("cleanup worker reaches provider teardown");

    let guard = cache.lock().await;
    let (cached, guard) = admit_cached_process_projection(&cache, guard, key)
        .await
        .expect("inspect the still-closing row");
    assert!(Arc::ptr_eq(&cached.unwrap(), &projection));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(!projection.cleanup_failed.load(Ordering::Acquire));
    drop(guard);

    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert!(projection.cleanup_failed.load(Ordering::Acquire));
    let guard = cache.lock().await;
    assert!(Arc::ptr_eq(guard.get(&key).unwrap(), &projection));
    let (cached, guard) = admit_cached_process_projection(&cache, guard, key)
        .await
        .expect("cancelled cleanup is retryable");
    assert!(cached.is_none());
    assert!(guard.is_empty());
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn cancelled_eviction_wait_marks_only_the_original_projection() {
    let cleanup_calls = Arc::new(AtomicU64::new(0));
    let calls = Arc::clone(&cleanup_calls);
    let original = projection_with_cleanup(
        Arc::new(move || {
            calls.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { true })
        }),
        false,
    );
    let replacement = projection_with_cleanup(Arc::new(|| Box::pin(async { true })), false);
    let cache = Arc::new(tokio::sync::Mutex::new(ProjectionMap::new()));
    let key = test_key(0xC6);
    original.refs.store(1, Ordering::Release);
    let mut guard = cache.lock().await;
    guard.insert(key, Arc::clone(&original));
    let closing = projection_release::release_reference(
        &*guard,
        &key,
        &original,
        |selected| {
            selected.refs.fetch_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                projection_release::decrement_refs,
            )
        },
        |cache, key, selected| cache.get(key).is_some_and(|row| Arc::ptr_eq(row, selected)),
        |selected| selected.closing.store(true, Ordering::Release),
    )
    .unwrap()
    .unwrap();
    let mut worker = Box::pin(finish_projection_close(closing, &cache, key));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(worker.as_mut().poll(&mut context).is_pending());
    assert_eq!(cleanup_calls.load(Ordering::Relaxed), 1);
    assert!(!original.cleanup_failed.load(Ordering::Acquire));

    guard.insert(key, Arc::clone(&replacement));
    drop(worker);
    assert!(original.cleanup_failed.load(Ordering::Acquire));
    assert!(!replacement.cleanup_failed.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(guard.get(&key).unwrap(), &replacement));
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
async fn cancelled_projection_request_does_not_cancel_counted_rollback() {
    let fixture = ProjectionFailureFixture::open(false).await;
    fixture.broker.install_test_launcher(0);
    let uid = fixture.uid;
    let waiter = {
        let broker = Arc::clone(&fixture.broker);
        tokio::spawn(async move { mount_for_result(&broker, uid).await })
    };
    wait_for_cleanup_fence(&fixture.broker).await;
    waiter.abort();
    assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));

    let mut drain = std::pin::pin!(fixture.kernel.runtime_work.close());
    std::future::poll_fn(|cx| {
        assert!(drain.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    fixture.broker.release_test_launch_wedge().await;
    tokio::time::timeout(std::time::Duration::from_secs(20), drain)
        .await
        .expect("shutdown drain must finish after rollback");
    assert_projection_cleaned(&fixture, "cancelled projection request").await;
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

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LaunchStage {
    BeforeLease,
    BranchIssued,
    OwnerIssued,
    SharedIssued,
    ChildSpawned,
}

#[cfg(unix)]
pub(super) struct LaunchPause {
    stage: LaunchStage,
    entered: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(unix)]
impl KernelProcessStorageMountBroker {
    pub(super) async fn pause_launch(&self, stage: LaunchStage) {
        let pause = {
            let mut slot = self.launch_pause.lock().unwrap();
            if slot.as_ref().is_some_and(|pause| pause.stage == stage) {
                slot.take()
            } else {
                None
            }
        };
        if let Some(pause) = pause {
            pause.entered.send(()).unwrap();
            pause.resume.await.unwrap();
        }
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_projection_request_keeps_ownership_at_each_lease_stage() {
    let budget = std::time::Duration::from_secs(20);
    for (stage, leases) in [
        (LaunchStage::BeforeLease, 0),
        (LaunchStage::BranchIssued, 1),
        (LaunchStage::OwnerIssued, 2),
        (LaunchStage::SharedIssued, 3),
        (LaunchStage::ChildSpawned, 3),
    ] {
        let fixture = ProjectionFailureFixture::open(true).await;
        if stage == LaunchStage::ChildSpawned {
            fixture.broker.install_handshake_failure_launcher();
        } else {
            fixture.broker.install_test_launcher(0);
            fixture.broker.reset_test_launcher_for_clean_failure();
        }
        let (entered, pause) = tokio::sync::oneshot::channel();
        let (resume, wait) = tokio::sync::oneshot::channel();
        *fixture.broker.launch_pause.lock().unwrap() = Some(LaunchPause {
            stage,
            entered,
            resume: wait,
        });
        let broker = Arc::clone(&fixture.broker);
        let uid = fixture.uid;
        let waiter = tokio::spawn(async move { mount_for_result(&broker, uid).await });
        tokio::time::timeout(budget, pause).await.unwrap().unwrap();
        assert_eq!(fixture.kernel.storage_mounts.len(), leases, "{stage:?}");
        waiter.abort();
        assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));

        let mut drain = std::pin::pin!(fixture.kernel.runtime_work.close());
        std::future::poll_fn(|cx| {
            assert!(drain.as_mut().poll(cx).is_pending(), "{stage:?}");
            std::task::Poll::Ready(())
        })
        .await;
        if stage == LaunchStage::ChildSpawned {
            fixture.broker.release_test_launch_wedge().await;
        }
        resume.send(()).unwrap();
        tokio::time::timeout(budget, drain).await.unwrap();
        assert_projection_cleaned(&fixture, "cancelled during lease issuance").await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_a_buffered_mount_result_keeps_cleanup_counted() {
    let fixture = ProjectionFailureFixture::open(false).await;
    let kernel = &fixture.kernel;
    let (started, start) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let (finished, mut finish) = tokio::sync::oneshot::channel();
    let mount = astrid_capsule::context::ProcessStorageMount::new_async(
        "workspace".into(),
        "owner".into(),
        move || {
            Box::pin(async move {
                started.send(()).unwrap();
                wait.await.unwrap();
                finished.send(()).unwrap();
            })
        },
    );
    let (send, receive) = tokio::sync::oneshot::channel();
    assert!(
        send.send(PendingMount::new(
            mount,
            Arc::clone(kernel),
            kernel.runtime_work.admit_owned().unwrap(),
            tokio::runtime::Handle::current(),
        ))
        .is_ok()
    );
    drop(receive);

    let budget = std::time::Duration::from_secs(3);
    tokio::time::timeout(budget, start).await.unwrap().unwrap();
    let mut drain = std::pin::pin!(kernel.runtime_work.close());
    std::future::poll_fn(|cx| {
        assert!(drain.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    release.send(()).unwrap();
    tokio::time::timeout(budget, drain).await.unwrap();
    finish.try_recv().unwrap();
}

#[cfg(unix)]
async fn bound_projection_key(fixture: &ProjectionFailureFixture) -> ProcessProjectionKey {
    let caller = PrincipalId::default();
    let service = fixture
        .kernel
        .workspace_branches
        .as_ref()
        .expect("workspace branch service");
    let binding = service
        .bind_for_uid(&caller, fixture.uid)
        .await
        .expect("bind default principal");
    ProcessProjectionKey {
        principal_uid: fixture.uid,
        owner: binding.owner,
        branch: binding.branch,
        read_write: true,
    }
}

#[cfg(unix)]
fn assert_no_process_storage_root(fixture: &ProjectionFailureFixture, reason: &str) {
    let process_storage = fixture.kernel.astrid_home.run_dir().join("process-storage");
    let leftover = std::fs::read_dir(&process_storage).map_or(0, std::iter::Iterator::count);
    assert_eq!(leftover, 0, "{reason}: process storage root must be empty");
}

/// Cancellation while the projection lock is held returns at the first check.
///
/// One poll of the caller queues the worker and then waits on the receiver.
/// Dropping that caller is the abort: the worker has not acquired the lock, so
/// the closed receiver is visible at the first `abandoned()` return. The second
/// return is not reachable on this path. `mount_owned` holds the projection
/// lock from that first check through the second unless cached admission drops
/// it to retry a failed pair.
#[cfg(unix)]
async fn cancelled_request_returns_at_the_first_abandon_check() {
    let fixture = ProjectionFailureFixture::open(false).await;
    let key = bound_projection_key(&fixture).await;
    let entered = Arc::new(AtomicBool::new(false));
    let entered_cleanup = Arc::clone(&entered);
    fixture.broker.projections.lock().await.insert(
        key,
        projection_with_cleanup(
            Arc::new(move || {
                entered_cleanup.store(true, Ordering::Release);
                Box::pin(async { true })
            }),
            true,
        ),
    );

    let broker = Arc::clone(&fixture.broker);
    let uid = fixture.uid;
    let mut request = Box::pin(mount_for_result(&broker, uid));
    let guard = fixture.broker.projections.lock().await;
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    assert!(
        request.as_mut().poll(&mut context).is_pending(),
        "the caller must be waiting after the worker is queued"
    );
    drop(request);
    drop(guard);

    let budget = std::time::Duration::from_secs(3);
    tokio::time::timeout(budget, fixture.kernel.runtime_work.close())
        .await
        .expect("close completes when cancellation returns before admission");
    assert!(
        !entered.load(Ordering::Acquire),
        "the first cancellation return must not retry a cached projection"
    );
    assert!(
        fixture.kernel.storage_mounts.is_empty(),
        "cancellation before admission must not issue a lease"
    );
    assert_no_process_storage_root(&fixture, "first abandoned return");
    assert_eq!(
        fixture.broker.projections.lock().await.len(),
        1,
        "the pre-admission return must leave the existing fence"
    );
}

/// Cancellation during the failed-pair retry returns at the second check.
///
/// That retry is the await between the checks that releases the projection
/// lock. Holding the lock across the retry's re-acquire, aborting the caller,
/// then releasing the lock is the same sequence as the first return, at the
/// second acquisition. The pre-lease pause is not taken on that return. It is
/// there so a missing check cannot slip through: shutdown refuses the branch
/// lease, which would otherwise finish with no provider and no mount, and the
/// pause holds the admission instead.
#[cfg(unix)]
async fn cancelled_request_returns_at_the_second_abandon_check() {
    let fixture = ProjectionFailureFixture::open(false).await;
    fixture.broker.install_test_launcher(0);
    let (entered, pause) = tokio::sync::oneshot::channel();
    let (_resume, wait) = tokio::sync::oneshot::channel();
    *fixture.broker.launch_pause.lock().expect("launch pause") = Some(LaunchPause {
        stage: LaunchStage::BeforeLease,
        entered,
        resume: wait,
    });
    // The pause must stay parked. Reaching it means admission was not refused
    // at the second check.
    let _pause = pause;
    let key = bound_projection_key(&fixture).await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let resume_rx = Arc::new(std::sync::Mutex::new(Some(resume_rx)));
    fixture.broker.projections.lock().await.insert(
        key,
        projection_with_cleanup(
            Arc::new(move || {
                let entered_tx = Arc::clone(&entered_tx);
                let resume_rx = Arc::clone(&resume_rx);
                Box::pin(async move {
                    if let Some(sender) = entered_tx.lock().expect("entered signal").take() {
                        let _ = sender.send(());
                    }
                    let resume = resume_rx
                        .lock()
                        .expect("resume signal")
                        .take()
                        .expect("cleanup runs once");
                    resume.await.expect("resume cleanup");
                    true
                })
            }),
            true,
        ),
    );

    let broker = Arc::clone(&fixture.broker);
    let uid = fixture.uid;
    let request = tokio::spawn(async move { mount_for_result(&broker, uid).await });
    tokio::time::timeout(std::time::Duration::from_secs(8), entered_rx)
        .await
        .expect("failed-projection retry must start between the cancellation checks")
        .expect("entered signal");

    let guard = fixture.broker.projections.lock().await;
    request.abort();
    assert!(matches!(request.await, Err(error) if error.is_cancelled()));
    resume_tx.send(()).expect("resume cleanup");
    drop(guard);

    let budget = std::time::Duration::from_secs(3);
    tokio::time::timeout(budget, fixture.kernel.runtime_work.close())
        .await
        .expect("second cancellation return releases admission without a launch");
    assert_eq!(
        fixture.broker.launch_calls(),
        0,
        "the second cancellation return must not start a provider"
    );
    assert!(
        fixture.kernel.storage_mounts.is_empty(),
        "cancellation during cached admission must not issue a lease"
    );
    assert_no_process_storage_root(&fixture, "second abandoned return");
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn abandoned_mount_request_closes_with_no_lease_or_root() {
    cancelled_request_returns_at_the_first_abandon_check().await;
    cancelled_request_returns_at_the_second_abandon_check().await;
}

#[tokio::test]
async fn saturated_projection_reference_count_refuses_another_handle() {
    let cleanup_started = Arc::new(AtomicBool::new(false));
    let cleanup_observer = Arc::clone(&cleanup_started);
    let projection = projection_with_cleanup(
        Arc::new(move || {
            let observer = Arc::clone(&cleanup_observer);
            Box::pin(async move {
                observer.store(true, Ordering::Release);
                true
            })
        }),
        false,
    );
    projection.refs.store(u64::MAX, Ordering::Release);
    let key = test_key(0xC7);
    let cache = Arc::new(tokio::sync::Mutex::new(ProjectionMap::new()));
    let mut guard = cache.lock().await;
    guard.insert(key, Arc::clone(&projection));

    let Err(error) =
        retain_locked_projection(Arc::clone(&projection), guard, Arc::clone(&cache), key)
    else {
        panic!("a saturated row cannot issue a new mount handle");
    };
    assert!(error.contains("reference count is exhausted"), "{error}");
    assert_eq!(projection.refs.load(Ordering::Acquire), u64::MAX);
    assert!(!cleanup_started.load(Ordering::Acquire));
    assert!(!projection.closing.load(Ordering::Acquire));
    assert!(!projection.cleanup_failed.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(
        cache.lock().await.get(&key).expect("projection retained"),
        &projection,
    ));
}

#[tokio::test]
async fn uncounted_projection_release_does_not_wrap_or_evict() {
    let projection = projection_with_cleanup(
        Arc::new(|| Box::pin(async { panic!("uncounted guard cannot trigger cleanup") })),
        false,
    );
    let key = test_key(0xC6);
    let cache = Arc::new(tokio::sync::Mutex::new(ProjectionMap::new()));
    cache.lock().await.insert(key, Arc::clone(&projection));

    // Exercise the production close adapter with an inconsistent count.
    projection_mount(Arc::clone(&projection), Arc::clone(&cache), key)
        .close_async()
        .await;

    assert_eq!(projection.refs.load(Ordering::Acquire), 0);
    assert!(!projection.closing.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(
        cache.lock().await.get(&key).expect("projection retained"),
        &projection,
    ));
}
