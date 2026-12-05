//! Fail-closed launch and rollback for one process-storage projection.
//!
//! Launch failure happens before the healthy cache insert. Rollback inserts a
//! same-key fence under the projection lock, drops that lock, then uses the
//! existing cleanup path for every issued lease, residual child, and the mount
//! root. Other projection keys are not stalled on STOP, unmount, or revocation.
//! A finished rollback removes the fence. A failed STOP/reap leaves it so the
//! next admit retries cleanup instead of starting a second provider pair.

use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

use super::process_stop::stop_process_provider;
use super::*;

#[cfg(any(unix, windows))]
fn platform_process_provider_argument() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "--astrid-provider-fuse-service-v1"
    }
    #[cfg(target_os = "macos")]
    {
        "--astrid-provider-fskit-service-v1"
    }
    #[cfg(windows)]
    {
        "--astrid-provider-winfsp-service-v1"
    }
}

#[cfg(any(unix, windows))]
fn find_process_provider(name: &str) -> Result<PathBuf, String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("resolve kernel executable for storage provider: {error}"))?;
    let directory = executable
        .parent()
        .ok_or_else(|| "kernel executable has no installation directory".to_owned())?;
    let candidate = directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    validate_process_provider_binary(&candidate)?;
    Ok(candidate)
}

#[cfg(any(unix, windows))]
fn validate_process_provider_binary(candidate: &Path) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(candidate)
        .map_err(|error| format!("inspect coinstalled storage provider: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("coinstalled storage provider is not a regular non-symlink file".to_owned());
    }
    astrid_core::platform_fs::verify_no_redirects(candidate)
        .map_err(|error| format!("validate coinstalled storage provider path: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(
                "coinstalled storage provider is group/world writable and not trusted".to_owned(),
            );
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
pub(super) struct ProjectionPaths {
    pub(super) mount_root: PathBuf,
    pub(super) workspace_mountpoint: PathBuf,
    pub(super) home_mountpoint: PathBuf,
    pub(super) fleet_shared_mountpoint: Option<PathBuf>,
}

#[cfg(any(unix, windows))]
pub(super) struct FailedProjection {
    key: ProcessProjectionKey,
    kernel: std::sync::Weak<Kernel>,
    principal: PrincipalId,
    pub(super) mount_root: PathBuf,
    pub(super) workspace_mountpoint: PathBuf,
    pub(super) home_mountpoint: PathBuf,
    pub(super) fleet_shared_mountpoint: Option<PathBuf>,
    pub(super) branch: RunningProvider,
    branch_id: StorageMountId,
    pub(super) owner: RunningProvider,
    owner_id: Option<StorageMountId>,
    pub(super) shared: Option<RunningProvider>,
    shared_id: Option<StorageMountId>,
}

#[cfg(any(unix, windows))]
pub(super) fn provider_slot(
    child: Option<tokio::process::Child>,
    control_path: PathBuf,
    token: impl Into<String>,
    mountpoint: PathBuf,
) -> RunningProvider {
    let stopped = child.is_none();
    RunningProvider {
        child,
        control_path,
        token: token.into(),
        stopped,
        mountpoint,
    }
}

#[cfg(any(unix, windows))]
fn idle_slot(control_path: PathBuf, mountpoint: PathBuf) -> RunningProvider {
    provider_slot(None, control_path, String::new(), mountpoint)
}

/// Build the rollback record for every lease issued so far.
///
/// The Fleet shared lease is included whenever it exists, including when its
/// provider never started. Branch and owner launch failure used to revoke
/// only those two leases and leave the shared one behind.
#[cfg(any(unix, windows))]
pub(super) fn failed_launch(
    key: ProcessProjectionKey,
    kernel: &Arc<Kernel>,
    principal: &PrincipalId,
    paths: &ProjectionPaths,
    branch_lease: &StorageMountLeaseV1,
    owner_lease: Option<&StorageMountLeaseV1>,
    shared_lease: Option<&StorageMountLeaseV1>,
) -> FailedProjection {
    let shared_mount = paths
        .fleet_shared_mountpoint
        .clone()
        .unwrap_or_else(|| paths.mount_root.join("shared"));
    FailedProjection {
        key,
        kernel: Arc::downgrade(kernel),
        principal: principal.clone(),
        mount_root: paths.mount_root.clone(),
        workspace_mountpoint: paths.workspace_mountpoint.clone(),
        home_mountpoint: paths.home_mountpoint.clone(),
        fleet_shared_mountpoint: paths.fleet_shared_mountpoint.clone(),
        branch: idle_slot(
            branch_lease.resource_path.join("process-control.sock"),
            paths.workspace_mountpoint.clone(),
        ),
        branch_id: branch_lease.mount_id,
        owner: idle_slot(
            owner_lease.map_or_else(
                || paths.home_mountpoint.join("process-control.sock"),
                |lease| lease.resource_path.join("process-control.sock"),
            ),
            paths.home_mountpoint.clone(),
        ),
        owner_id: owner_lease.map(|lease| lease.mount_id),
        shared: shared_lease.map(|lease| {
            idle_slot(
                lease.resource_path.join("process-control.sock"),
                shared_mount,
            )
        }),
        shared_id: shared_lease.map(|lease| lease.mount_id),
    }
}

/// Insert a same-key fence, then clean up without the global projection lock.
///
/// Launch failure happens before the healthy cache insert. Without this
/// fence, a retry of the same projection key starts a second provider pair
/// while the first child, leases, or mount root are still live. The fence is
/// the only admission block for that key. STOP, unmount, and lease revocation
/// run after the lock is released so other principals are not stalled. Cleanup
/// is idempotent: a finished rollback removes the fence, and a failed
/// STOP/reap leaves it so the next admit retries cleanup instead of launching.
#[cfg(any(unix, windows))]
pub(super) async fn rollback_failed_launch(
    projections: &ProjectionCache,
    mut guard: tokio::sync::MutexGuard<'_, ProjectionMap>,
    failed: FailedProjection,
) {
    let key = failed.key;
    let cleanup_state = Arc::new(tokio::sync::Mutex::new(ProjectionCleanupState {
        kernel: failed.kernel,
        principal: failed.principal,
        branch: failed.branch,
        owner: failed.owner,
        shared: failed.shared,
        branch_id: failed.branch_id,
        owner_id: failed.owner_id,
        shared_id: failed.shared_id,
        mount_root: failed.mount_root,
        cleaned: false,
    }));
    let cleanup_state_for_projection = Arc::clone(&cleanup_state);
    let cleanup: ProjectionCleanup = Arc::new(move || {
        let cleanup_state = Arc::clone(&cleanup_state_for_projection);
        Box::pin(async move { cleanup_projection_state(cleanup_state).await })
    });
    let projection = Arc::new(CachedProcessProjection {
        workspace_mountpoint: failed.workspace_mountpoint,
        home_mountpoint: failed.home_mountpoint,
        fleet_shared_mountpoint: failed.fleet_shared_mountpoint,
        refs: AtomicU64::new(0),
        closing: AtomicBool::new(false),
        cleanup_failed: AtomicBool::new(true),
        cleanup,
    });
    guard.insert(key, Arc::clone(&projection));
    // Admission of every other key uses this mutex. Drop it before the
    // potentially slow STOP/reap, unmount, and revocation work.
    drop(guard);
    let cleaned = cleanup_projection_state(cleanup_state).await;
    let mut guard = projections.lock().await;
    if !cleaned {
        tracing::error!(
            "native process projection launch rollback is incomplete; same-key mounts stay fenced until cleanup finishes"
        );
        return;
    }
    if guard
        .get(&key)
        .is_some_and(|current| Arc::ptr_eq(current, &projection))
    {
        guard.remove(&key);
        projection.cleanup_failed.store(false, Ordering::Release);
    }
}

#[cfg(any(unix, windows))]
pub(super) async fn parent_tokens_or_rollback<'guard>(
    projections: &ProjectionCache,
    guard: tokio::sync::MutexGuard<'guard, ProjectionMap>,
    has_shared: bool,
    failed: impl FnOnce() -> FailedProjection,
) -> Result<
    (
        String,
        String,
        Option<String>,
        tokio::sync::MutexGuard<'guard, ProjectionMap>,
    ),
    String,
> {
    let branch = random_parent_token();
    let owner = random_parent_token();
    let shared = has_shared.then(random_parent_token).transpose();
    match (branch, owner, shared) {
        (Ok(branch), Ok(owner), Ok(shared)) => Ok((branch, owner, shared, guard)),
        (branch, owner, shared) => {
            let message = branch
                .err()
                .or_else(|| owner.err())
                .or_else(|| shared.err())
                .unwrap_or_else(|| "process provider parent token failed".to_owned());
            rollback_failed_launch(projections, guard, failed()).await;
            Err(message)
        },
    }
}

#[cfg(any(unix, windows))]
pub(super) struct ProcessProviderLaunchError {
    pub(super) message: String,
    pub(super) residual_child: Option<tokio::process::Child>,
}

#[cfg(any(unix, windows))]
#[allow(clippy::too_many_lines)]
pub(super) async fn launch_process_provider(
    launch: &StorageProviderServiceLaunchV1,
) -> Result<tokio::process::Child, ProcessProviderLaunchError> {
    let binary = find_process_provider(platform_process_provider_name()).map_err(|message| {
        ProcessProviderLaunchError {
            message,
            residual_child: None,
        }
    })?;
    let mut command = tokio::process::Command::new(binary);
    command
        .arg(platform_process_provider_argument())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| ProcessProviderLaunchError {
            message: format!("launch native storage provider: {error}"),
            residual_child: None,
        })?;
    let stderr_task = child.stderr.take().map(|stderr| {
        tokio::spawn(async move {
            let mut bytes = Vec::new();
            let _ = stderr.take(64 * 1024 + 1).read_to_end(&mut bytes).await;
            bytes.truncate(64 * 1024);
            bytes
        })
    });
    let payload = match serde_json::to_vec(launch) {
        Ok(payload) => payload,
        Err(error) => {
            return Err(abort_process_provider(
                child,
                launch,
                format!("encode native storage provider launch: {error}"),
                stderr_task,
            )
            .await);
        },
    };
    let Some(mut stdin) = child.stdin.take() else {
        return Err(abort_process_provider(
            child,
            launch,
            "native storage provider stdin unavailable".to_owned(),
            stderr_task,
        )
        .await);
    };
    if let Err(error) = stdin.write_all(&payload).await {
        return Err(abort_process_provider(
            child,
            launch,
            format!("send native storage provider launch: {error}"),
            stderr_task,
        )
        .await);
    }
    drop(stdin);
    let Some(stdout) = child.stdout.take() else {
        return Err(abort_process_provider(
            child,
            launch,
            "native storage provider stdout unavailable".to_owned(),
            stderr_task,
        )
        .await);
    };
    let mut line = String::new();
    let reader = tokio::io::BufReader::new(stdout);
    let read = match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        reader.take((64 * 1024 + 1) as u64).read_line(&mut line),
    )
    .await
    {
        Ok(Ok(read)) => read,
        Ok(Err(error)) => {
            return Err(abort_process_provider(
                child,
                launch,
                format!("read native storage provider readiness: {error}"),
                stderr_task,
            )
            .await);
        },
        Err(_) => {
            return Err(abort_process_provider(
                child,
                launch,
                "timed out waiting for native storage provider readiness".to_owned(),
                stderr_task,
            )
            .await);
        },
    };
    if read > 64 * 1024 || !line.ends_with('\n') {
        return Err(abort_process_provider(
            child,
            launch,
            "native storage provider readiness frame is malformed or oversized".to_owned(),
            stderr_task,
        )
        .await);
    }
    let line = line.strip_suffix('\n').unwrap_or(&line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if let Err(error) = validate_process_provider_ready(launch, line) {
        return Err(abort_process_provider(child, launch, error, stderr_task).await);
    }
    drop(stderr_task);
    Ok(child)
}

#[cfg(any(unix, windows))]
async fn abort_process_provider(
    mut child: tokio::process::Child,
    launch: &StorageProviderServiceLaunchV1,
    message: String,
    stderr_task: Option<tokio::task::JoinHandle<Vec<u8>>>,
) -> ProcessProviderLaunchError {
    let stopped = stop_process_provider(
        &mut child,
        launch.control_path.clone(),
        launch.parent.token.clone(),
    )
    .await;
    let residual_child = if stopped { None } else { Some(child) };
    let diagnostics = match stderr_task {
        Some(task) => task.await.ok().and_then(|bytes| {
            (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).trim().to_owned())
        }),
        None => None,
    };
    let message = diagnostics.map_or_else(
        || message.clone(),
        |diagnostics| format!("{message}; provider diagnostics: {diagnostics}"),
    );
    ProcessProviderLaunchError {
        message,
        residual_child,
    }
}

#[cfg(any(unix, windows))]
pub(crate) fn validate_process_provider_ready(
    launch: &StorageProviderServiceLaunchV1,
    line: &str,
) -> Result<(), String> {
    if line.len() > 64 * 1024 {
        return Err("native storage provider readiness exceeds the bounded frame".to_owned());
    }
    let ready: StorageProviderServiceReadyV1 = serde_json::from_str(line)
        .map_err(|error| format!("decode native storage provider readiness: {error}"))?;
    let canonical = serde_json::to_string(&ready)
        .map_err(|error| format!("encode native storage provider readiness: {error}"))?;
    if canonical != line {
        return Err("native storage provider readiness is not canonical JSON".to_owned());
    }
    if ready.schema != STORAGE_FILESYSTEM_SERVICE_READY_SCHEMA_V1
        || ready.provider != platform_process_provider_name()
        || ready.mount_id != launch.lease.mount_id.as_uuid()
        || ready.control_path != launch.control_path
    {
        return Err("native storage provider readiness identity mismatch".to_owned());
    }
    let expected = storage_provider_service_ready_challenge(
        &launch.parent.token,
        STORAGE_FILESYSTEM_SERVICE_READY_SCHEMA_V1,
        platform_process_provider_name(),
        launch.lease.mount_id.as_uuid(),
        &launch.control_path,
        &launch.lease.resource_path,
        &launch.lease.callback_path,
    )
    .map_err(|error| format!("derive native storage provider readiness challenge: {error}"))?;
    if !bool::from(expected.as_bytes().ct_eq(ready.challenge.as_bytes())) {
        return Err("native storage provider readiness challenge mismatch".to_owned());
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn provider_binary_validation_rejects_group_or_world_writable_files() {
        let temporary = tempfile::tempdir().expect("provider fixture root");
        let provider = temporary.path().join("astrid-storage-provider");
        std::fs::write(&provider, b"provider").expect("provider fixture");
        std::fs::set_permissions(&provider, std::fs::Permissions::from_mode(0o755))
            .expect("trusted provider mode");
        validate_process_provider_binary(&provider).expect("trusted provider accepted");

        std::fs::set_permissions(&provider, std::fs::Permissions::from_mode(0o775))
            .expect("unsafe provider mode");
        let error = validate_process_provider_binary(&provider)
            .expect_err("group-writable provider must fail closed");
        assert!(error.contains("group/world writable"));
    }
}

#[cfg(any(unix, windows))]
fn random_parent_token() -> Result<String, String> {
    let (token, _) = generate_lease_token()?;
    Ok(token)
}
