use super::*;

async fn spawn_reaped_child() -> tokio::process::Child {
    let mut command = {
        #[cfg(unix)]
        {
            tokio::process::Command::new("true")
        }
        #[cfg(windows)]
        {
            let mut command = tokio::process::Command::new("cmd");
            command.args(["/C", "exit", "0"]);
            command
        }
    };
    command.kill_on_drop(true);
    let mut child = command.spawn().expect("spawn reaped child");
    let _ = child.wait().await;
    child
}

async fn reaped_provider(mountpoint: PathBuf) -> RunningProvider {
    RunningProvider {
        child: Some(spawn_reaped_child().await),
        control_path: mountpoint.join("missing.sock"),
        token: "unused-token".to_owned(),
        stopped: true,
        mountpoint,
    }
}

#[cfg(unix)]
struct RestoreMode {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for RestoreMode {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
    }
}

#[tokio::test]
async fn ensure_unmounted_accepts_missing_and_ordinary_directories() {
    let missing = {
        let temporary = tempfile::tempdir().expect("temporary root");
        temporary.path().join("absent")
    };
    ensure_unmounted(&missing)
        .await
        .expect("missing path is not a native projection mount");

    let temporary = tempfile::tempdir().expect("temporary root");
    let empty = temporary.path().join("empty");
    astrid_core::platform_fs::ensure_private_directory(&empty).expect("ordinary empty directory");
    ensure_unmounted(&empty)
        .await
        .expect("ordinary empty directory must not be unmounted");
    assert!(empty.is_dir(), "host directory must remain");
}

#[cfg(windows)]
#[test]
fn native_projection_inspect_detects_a_directory_junction() {
    let temporary = tempfile::tempdir().expect("projection fixture");
    let target = temporary.path().join("target");
    let junction = temporary.path().join("projection");
    std::fs::create_dir(&target).expect("junction target");
    let result = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()
        .expect("create directory junction");
    assert!(result.status.success(), "{result:?}");

    assert!(native_projection_mount_is_active(&junction).expect("inspect junction"));
    assert!(!native_projection_mount_is_active(&target).expect("inspect junction target"));
    std::fs::remove_dir(&junction).expect("detach junction");
    assert!(!native_projection_mount_is_active(&junction).expect("inspect detached path"));
    assert!(target.is_dir());
}

#[cfg(windows)]
#[tokio::test]
async fn native_projection_inspect_unlinks_a_stale_directory_junction() {
    let temporary = tempfile::tempdir().expect("projection fixture");
    let target = temporary.path().join("target");
    let junction = temporary.path().join("projection");
    std::fs::create_dir(&target).expect("junction target");
    std::fs::write(target.join("kept.txt"), b"kept").expect("target marker");
    let result = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()
        .expect("create directory junction");
    assert!(result.status.success(), "{result:?}");

    ensure_unmounted(&junction)
        .await
        .expect("stale directory junction detaches");
    assert!(!native_projection_mount_is_active(&junction).expect("inspect detached path"));
    assert!(
        std::fs::symlink_metadata(&junction)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "stale junction must be removed"
    );
    assert!(target.is_dir(), "junction target must remain");
    assert_eq!(
        std::fs::read(target.join("kept.txt")).expect("read target marker"),
        b"kept"
    );
}

#[cfg(windows)]
#[test]
fn native_projection_inspect_fails_closed_on_invalid_path() {
    let invalid = std::path::Path::new(r"C:\*");
    let error = native_projection_mount_is_active(invalid)
        .expect_err("invalid Windows path inspect must fail closed");
    assert!(error.contains("inspect projection mountpoint"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_lease_if_present_is_idempotent_and_preserves_principal_check() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let foreign = PrincipalId::new("other").expect("foreign principal");
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "cleanup-test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();

    let error = revoke_lease_if_present(&kernel, &foreign, false, lease.mount_id)
        .await
        .expect_err("foreign principal must not revoke");
    assert!(error.contains("another principal"));

    let state = kernel
        .storage_mounts
        .get(&lease.mount_id)
        .expect("lease remains after foreign reject");
    state.expire_for_test();
    drop(state);

    revoke_lease_if_present(&kernel, &caller, false, lease.mount_id)
        .await
        .expect("expired present lease is removed");
    revoke_lease_if_present(&kernel, &caller, false, lease.mount_id)
        .await
        .expect("missing lease is success");
    revoke_lease_if_present(&kernel, &caller, false, StorageMountId::new())
        .await
        .expect("unknown lease is success");
    let missing = revoke_lease(&kernel, &caller, false, StorageMountId::new())
        .await
        .expect_err("admin revoke still fails closed on missing");
    assert!(missing.contains("was not found"));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_retries_after_failed_root_removal() {
    use std::os::unix::fs::PermissionsExt as _;

    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let mount_root = temporary.path().join("process-root");
    let workspace = mount_root.join("workspace");
    let owner = mount_root.join("owner");
    astrid_core::platform_fs::ensure_private_directory(&workspace).unwrap();
    astrid_core::platform_fs::ensure_private_directory(&owner).unwrap();

    let branch_lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "cleanup-branch".to_owned(),
        workspace.clone(),
    )
    .await
    .unwrap();
    let owner_lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "cleanup-owner".to_owned(),
        owner.clone(),
    )
    .await
    .unwrap();

    let cleanup_state = Arc::new(tokio::sync::Mutex::new(ProjectionCleanupState {
        kernel: Arc::downgrade(&kernel),
        principal: caller.clone(),
        branch: reaped_provider(workspace).await,
        owner: reaped_provider(owner).await,
        shared: None,
        branch_id: branch_lease.mount_id,
        owner_id: Some(owner_lease.mount_id),
        shared_id: None,
        mount_root: mount_root.clone(),
        cleaned: false,
    }));

    let original = std::fs::metadata(&mount_root)
        .expect("mount root metadata")
        .permissions()
        .mode();
    let first = {
        let _guard = RestoreMode {
            path: mount_root.clone(),
            mode: original,
        };
        std::fs::set_permissions(&mount_root, std::fs::Permissions::from_mode(0o500))
            .expect("restrict mount root");
        cleanup_projection_state(Arc::clone(&cleanup_state)).await
    };
    assert!(!first, "first pass must fail closed on root removal");
    assert!(
        mount_root.exists(),
        "failed removal must leave the root for retry"
    );
    assert!(
        !cleanup_state.lock().await.cleaned,
        "failed removal cannot record completion"
    );
    for mount_id in [branch_lease.mount_id, owner_lease.mount_id] {
        assert!(
            !kernel.storage_mounts.contains_key(&mount_id),
            "the original lease {mount_id} must already be retired"
        );
    }
    assert!(
        cleanup_projection_state(Arc::clone(&cleanup_state)).await,
        "retry must succeed after idempotent revoke and restored root mode"
    );
    assert!(!mount_root.exists(), "projection root must be removed");
    assert!(
        cleanup_state.lock().await.cleaned,
        "retry records completion"
    );
    assert!(
        cleanup_projection_state(cleanup_state).await,
        "another cleanup observes completion"
    );
    revoke_lease_if_present(&kernel, &caller, true, branch_lease.mount_id)
        .await
        .unwrap();
    revoke_lease_if_present(&kernel, &caller, true, owner_lease.mount_id)
        .await
        .unwrap();
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn hung_unmount_command_times_out_and_reaps() {
    let temporary = tempfile::tempdir().expect("hung unmount fixture");
    let script = temporary.path().join("hung-umount");
    let pidfile = temporary.path().join("pid");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho $$ > '{}'\nexec sleep 30\n",
            pidfile.display()
        ),
    )
    .expect("hung unmount script");
    // Read the fixture through an existing interpreter. Executing the newly
    // written file can fail with ETXTBSY before exercising timeout/reaping.
    let error = run_unmount_command("/bin/sh", &script, Duration::from_millis(200))
        .await
        .expect_err("hung unmount must time out");
    assert!(
        error.contains("timed out"),
        "timeout error must name the native unmount: {error}"
    );
    assert!(
        !error.contains("did not reap"),
        "timed-out unmount must reap the owned subprocess: {error}"
    );
    if let Ok(pid_text) = std::fs::read_to_string(&pidfile) {
        let pid = pid_text.trim();
        if !pid.is_empty() {
            let status = std::process::Command::new("/bin/kill")
                .args(["-0", pid])
                .status()
                .expect("probe hung unmount pid");
            assert!(
                !status.success(),
                "hung unmount child must be reaped, pid={pid}"
            );
        }
    }
}

fn lease_recorded(kernel: &Kernel, mount_id: StorageMountId) -> bool {
    kernel.storage_mounts.get(&mount_id).is_some()
}

async fn issue_rollback_lease(
    kernel: &Arc<Kernel>,
    caller: &PrincipalId,
    provider: &str,
    mountpoint: PathBuf,
) -> StorageMountLeaseV1 {
    issue_lease(
        kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        provider.to_owned(),
        mountpoint,
    )
    .await
    .expect("issue process projection lease")
}

struct RollbackLaunch {
    kernel: Arc<Kernel>,
    // Keeps the throwaway Astrid home alive until the kernel drops.
    _home: tempfile::TempDir,
    caller: PrincipalId,
    mount_root: PathBuf,
    paths: super::super::process_launch::ProjectionPaths,
    branch_lease: StorageMountLeaseV1,
    owner_lease: StorageMountLeaseV1,
    shared_lease: StorageMountLeaseV1,
    key: ProcessProjectionKey,
}

async fn rollback_launch(marker: u8) -> RollbackLaunch {
    let home = tempfile::tempdir().expect("rollback home");
    let astrid_home = astrid_core::dirs::AstridHome::from_path(home.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(astrid_home).await;
    let caller = PrincipalId::default();
    let mount_root = home.path().join("process-root");
    let workspace = mount_root.join("workspace");
    let owner = mount_root.join("owner");
    let shared = mount_root.join("shared");
    for path in [&workspace, &owner, &shared] {
        astrid_core::platform_fs::ensure_private_directory(path)
            .expect("projection mount directory");
    }
    assert!(
        mount_root.is_absolute(),
        "process projection leases require an absolute mount root"
    );
    let branch_lease =
        issue_rollback_lease(&kernel, &caller, "rollback-branch", workspace.clone()).await;
    let owner_lease = issue_rollback_lease(&kernel, &caller, "rollback-owner", owner.clone()).await;
    let shared_lease =
        issue_rollback_lease(&kernel, &caller, "rollback-shared", shared.clone()).await;
    let paths = super::super::process_launch::ProjectionPaths {
        mount_root: mount_root.clone(),
        workspace_mountpoint: workspace,
        home_mountpoint: owner,
        fleet_shared_mountpoint: Some(shared),
    };
    let key = ProcessProjectionKey {
        principal_uid: astrid_core::PrincipalUid::from_bytes([marker; 32]),
        owner: StateOwner::Principal(astrid_core::PrincipalUid::from_bytes([marker; 32])),
        branch: astrid_core::WorkspaceUid::from_bytes([marker; 16]),
        read_write: true,
    };
    RollbackLaunch {
        kernel,
        _home: home,
        caller,
        mount_root,
        paths,
        branch_lease,
        owner_lease,
        shared_lease,
        key,
    }
}

#[tokio::test]
async fn failed_fleet_stop_keeps_all_projection_leases_for_retry() {
    let launch = rollback_launch(0xD3).await;
    let workspace = launch.paths.workspace_mountpoint.clone();
    let owner = launch.paths.home_mountpoint.clone();
    let shared = launch
        .paths
        .fleet_shared_mountpoint
        .clone()
        .expect("Fleet mountpoint");
    let mut fleet = reaped_provider(shared).await;
    // An unconfirmed stop with no child handle must fail closed.
    fleet.child = None;
    fleet.stopped = false;
    let cleanup = Arc::new(tokio::sync::Mutex::new(ProjectionCleanupState {
        kernel: Arc::downgrade(&launch.kernel),
        principal: launch.caller.clone(),
        branch: reaped_provider(workspace).await,
        owner: reaped_provider(owner).await,
        shared: Some(fleet),
        branch_id: launch.branch_lease.mount_id,
        owner_id: Some(launch.owner_lease.mount_id),
        shared_id: Some(launch.shared_lease.mount_id),
        mount_root: launch.mount_root.clone(),
        cleaned: false,
    }));

    assert!(!cleanup_projection_state(Arc::clone(&cleanup)).await);
    assert_launch_leases(&launch, true, "unconfirmed Fleet stop retains lease");
    assert!(launch.mount_root.exists());
    {
        let mut state = cleanup.lock().await;
        assert!(!state.cleaned);
        // Supply the now-confirmed stop before retrying the same projection.
        state.shared.as_mut().expect("Fleet provider").stopped = true;
    }
    assert!(cleanup_projection_state(cleanup).await);
    assert_launch_leases(&launch, false, "confirmed stop allows retirement");
    assert!(!launch.mount_root.exists());
}

fn projection_cache() -> Arc<
    tokio::sync::Mutex<
        std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
    >,
> {
    Arc::new(tokio::sync::Mutex::new(std::collections::BTreeMap::new()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_revokes_shared_lease_and_removes_mount_root() {
    let launch = rollback_launch(0xD1).await;
    let cache = projection_cache();
    let projections = cache.lock().await;
    let failed = super::super::process_launch::failed_launch(
        launch.key,
        &launch.kernel,
        &launch.caller,
        &launch.paths,
        &launch.branch_lease,
        Some(&launch.owner_lease),
        Some(&launch.shared_lease),
    );
    super::super::process_launch::rollback_failed_launch(&cache, projections, failed).await;
    let projections = cache.lock().await;
    assert!(
        projections.is_empty(),
        "successful rollback must remove the same-key fence"
    );
    drop(projections);
    assert!(
        !launch.mount_root.exists(),
        "rollback must remove the projection mount root"
    );
    for mount_id in [
        launch.branch_lease.mount_id,
        launch.owner_lease.mount_id,
        launch.shared_lease.mount_id,
    ] {
        assert!(
            !lease_recorded(&launch.kernel, mount_id),
            "rollback must revoke every issued lease, including the shared lease {mount_id}"
        );
    }
    drop(launch);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_drains_peer_leases_when_branch_cleanup_fails() {
    let launch = rollback_launch(0xD2).await;
    let obstruction = launch
        .branch_lease
        .resource_path
        .join("cleanup-obstruction");
    std::fs::write(&obstruction, b"retain branch contents").unwrap();
    let cache = projection_cache();
    let projections = cache.lock().await;
    let failed = super::super::process_launch::failed_launch(
        launch.key,
        &launch.kernel,
        &launch.caller,
        &launch.paths,
        &launch.branch_lease,
        Some(&launch.owner_lease),
        Some(&launch.shared_lease),
    );
    super::super::process_launch::rollback_failed_launch(&cache, projections, failed).await;

    assert!(
        launch.mount_root.exists(),
        "failed rollback must retain the root"
    );
    assert!(lease_recorded(&launch.kernel, launch.branch_lease.mount_id));
    assert!(
        super::super::super::lease_status(
            &launch.kernel,
            &launch.caller,
            true,
            launch.branch_lease.mount_id,
        )
        .is_err(),
        "the retained branch must already be sealed"
    );
    assert!(!lease_recorded(&launch.kernel, launch.owner_lease.mount_id));
    assert!(!lease_recorded(
        &launch.kernel,
        launch.shared_lease.mount_id
    ));
    let fenced = Arc::clone(
        cache
            .lock()
            .await
            .get(&launch.key)
            .expect("cleanup is still fenced"),
    );
    std::fs::remove_file(obstruction).unwrap();
    assert!(super::super::retry_failed_projection(&fenced, &cache, launch.key).await);
    assert!(cache.lock().await.is_empty());
    assert!(!lease_recorded(
        &launch.kernel,
        launch.branch_lease.mount_id
    ));
    assert!(!launch.mount_root.exists());
}

#[cfg(unix)]
fn bind_ready_control_socket() -> (tempfile::TempDir, PathBuf, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let socket_root = tempfile::tempdir_in("/tmp").expect("short control socket root");
    let control_path = socket_root.path().join("ready.sock");
    let path_len = control_path.as_os_str().len();
    assert!(
        path_len < 104,
        "control socket must fit the shortest Unix sun_path ({path_len})"
    );
    let listener =
        astrid_core::local_transport::bind(&control_path).expect("bind residual control socket");
    let listener_task = tokio::spawn(async move {
        loop {
            let Ok(mut stream) = astrid_core::local_transport::accept(&listener).await else {
                break;
            };
            let mut saw_newline = false;
            let mut byte = [0_u8; 1];
            for _ in 0..8192 {
                match stream.read(&mut byte).await {
                    Ok(1) if byte[0] == b'\n' => {
                        saw_newline = true;
                        break;
                    },
                    Ok(1) => {},
                    _ => break,
                }
            }
            if saw_newline {
                let _ = stream.write_all(b"{\"status\":\"ready\"}\n").await;
                let _ = stream.flush().await;
            }
        }
    });
    (socket_root, control_path, listener_task)
}

#[cfg(unix)]
fn assert_launch_leases(launch: &RollbackLaunch, present: bool, reason: &str) {
    for mount_id in [
        launch.branch_lease.mount_id,
        launch.owner_lease.mount_id,
        launch.shared_lease.mount_id,
    ] {
        assert_eq!(
            lease_recorded(&launch.kernel, mount_id),
            present,
            "{reason} {mount_id}"
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_stop_fences_same_key_until_retry_finishes_cleanup() {
    let launch = rollback_launch(0xD2).await;
    let (_socket_root, control_path, listener_task) = bind_ready_control_socket();
    let mut command = tokio::process::Command::new("/bin/sleep");
    command.arg("30").kill_on_drop(true);
    let child = command.spawn().expect("spawn residual projection child");

    let cache = projection_cache();
    let projections = cache.lock().await;
    let mut failed = super::super::process_launch::failed_launch(
        launch.key,
        &launch.kernel,
        &launch.caller,
        &launch.paths,
        &launch.branch_lease,
        Some(&launch.owner_lease),
        Some(&launch.shared_lease),
    );
    failed.branch = super::super::process_launch::provider_slot(
        Some(child),
        control_path.clone(),
        "residual-token",
        launch.paths.workspace_mountpoint.clone(),
    );
    let rollback = tokio::time::timeout(
        Duration::from_secs(20),
        super::super::process_launch::rollback_failed_launch(&cache, projections, failed),
    )
    .await;
    assert!(
        rollback.is_ok(),
        "live control socket must fail STOP without hanging the rollback"
    );
    let projections = cache.lock().await;
    let fenced = projections
        .get(&launch.key)
        .expect("failed STOP must retain the same-key fence");
    assert!(
        fenced.cleanup_failed.load(Ordering::Acquire),
        "fenced projection must stay cleanup_failed"
    );
    assert!(
        launch.mount_root.exists(),
        "failed STOP must retain the mount root"
    );
    assert_launch_leases(&launch, true, "failed STOP must retain lease");
    listener_task.abort();
    let _ = listener_task.await;
    let _ = std::fs::remove_file(&control_path);
    let admitted = tokio::time::timeout(Duration::from_secs(20), async {
        admit_cached_process_projection(&cache, projections, launch.key).await
    })
    .await
    .expect("cleanup retry must finish after the control socket is gone");
    let (cached, projections) = admitted.expect("retryable cleanup returns the cache guard");
    assert!(
        cached.is_none(),
        "successful retry must clear the fence instead of reusing it"
    );
    assert!(
        projections.get(&launch.key).is_none(),
        "successful retry must remove the projection key"
    );
    drop(projections);
    assert!(
        !launch.mount_root.exists(),
        "retry must remove the projection mount root"
    );
    assert_launch_leases(&launch, false, "retry must revoke lease");
    drop(launch);
}
