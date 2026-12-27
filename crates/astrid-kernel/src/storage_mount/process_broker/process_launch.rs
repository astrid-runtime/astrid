//! Fail-closed launch and rollback for one process-storage projection.
//!
//! Launch failure happens before the healthy cache insert. A post-spawn failure
//! returns the live child and its stderr reader without STOP or reap: the
//! caller still holds the projection lock. Rollback inserts a same-key fence
//! under that lock, drops it, and only then uses the existing cleanup path for
//! every issued lease, residual child, and the mount root. Other projection
//! keys are not stalled on STOP, unmount, or revocation. A finished rollback
//! removes the fence. A failed STOP/reap leaves it so the next admit retries
//! cleanup instead of starting a second provider pair.

use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

use super::{
    Arc, AtomicBool, AtomicU64, CachedProcessProjection, Kernel, Ordering, Path, PathBuf,
    PrincipalId, ProcessProjectionKey, ProjectionCache, ProjectionCleanup, ProjectionCleanupState,
    ProjectionMap, RunningProvider, STORAGE_FILESYSTEM_SERVICE_READY_SCHEMA_V1, StorageMountId,
    StorageMountLeaseV1, StorageProviderServiceLaunchV1, StorageProviderServiceReadyV1,
    cleanup_projection_state, generate_lease_token, platform_process_provider_name,
    storage_provider_service_ready_challenge,
};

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
        observe_providers: Box::new(|| {
            Err("native process storage projection has a rollback fence".to_owned())
        }),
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
    pub(super) residual_child: Option<Box<tokio::process::Child>>,
    /// Joined only after rollback. STOP closes the pipe; joining first would
    /// wait on the provider while the caller still held the projection lock.
    pub(super) stderr_task: Option<tokio::task::JoinHandle<Vec<u8>>>,
}

#[cfg(any(unix, windows))]
fn idle_provider_error(message: String) -> ProcessProviderLaunchError {
    ProcessProviderLaunchError {
        message,
        residual_child: None,
        stderr_task: None,
    }
}

/// Keep the child. Cleanup stops it after the projection lock is released.
#[cfg(any(unix, windows))]
fn live_provider_error(
    child: tokio::process::Child,
    message: String,
    stderr_task: Option<tokio::task::JoinHandle<Vec<u8>>>,
) -> ProcessProviderLaunchError {
    ProcessProviderLaunchError {
        message,
        residual_child: Some(Box::new(child)),
        stderr_task,
    }
}

#[cfg(any(unix, windows))]
pub(super) async fn launch_process_provider(
    launch: &StorageProviderServiceLaunchV1,
) -> Result<tokio::process::Child, ProcessProviderLaunchError> {
    let binary =
        find_process_provider(platform_process_provider_name()).map_err(idle_provider_error)?;
    let mut command = tokio::process::Command::new(binary);
    command
        .arg(platform_process_provider_argument())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = command
        .spawn()
        .map_err(|error| idle_provider_error(format!("launch native storage provider: {error}")))?;
    complete_provider_handshake(child, launch).await
}

/// Readiness handshake for a spawned provider.
///
/// Every failure returns the live child. This function must not STOP, reap, or
/// join stderr: `mount_for` still holds the projection cache across the call.
#[cfg(any(unix, windows))]
pub(super) async fn complete_provider_handshake(
    mut child: tokio::process::Child,
    launch: &StorageProviderServiceLaunchV1,
) -> Result<tokio::process::Child, ProcessProviderLaunchError> {
    if let Err(error) = super::restart_record::record_provider(&child, launch) {
        return Err(live_provider_error(
            child,
            format!("record native storage provider before launch: {error}"),
            None,
        ));
    }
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
            return Err(live_provider_error(
                child,
                format!("encode native storage provider launch: {error}"),
                stderr_task,
            ));
        },
    };
    let Some(mut stdin) = child.stdin.take() else {
        return Err(live_provider_error(
            child,
            "native storage provider stdin unavailable".to_owned(),
            stderr_task,
        ));
    };
    if let Err(error) = stdin.write_all(&payload).await {
        return Err(live_provider_error(
            child,
            format!("send native storage provider launch: {error}"),
            stderr_task,
        ));
    }
    drop(stdin);
    let Some(stdout) = child.stdout.take() else {
        return Err(live_provider_error(
            child,
            "native storage provider stdout unavailable".to_owned(),
            stderr_task,
        ));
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
            return Err(live_provider_error(
                child,
                format!("read native storage provider readiness: {error}"),
                stderr_task,
            ));
        },
        Err(_) => {
            return Err(live_provider_error(
                child,
                "timed out waiting for native storage provider readiness".to_owned(),
                stderr_task,
            ));
        },
    };
    if read > 64 * 1024 || !line.ends_with('\n') {
        return Err(live_provider_error(
            child,
            "native storage provider readiness frame is malformed or oversized".to_owned(),
            stderr_task,
        ));
    }
    let line = line.strip_suffix('\n').unwrap_or(&line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if let Err(error) = validate_process_provider_ready(launch, line) {
        return Err(live_provider_error(child, error, stderr_task));
    }
    drop(stderr_task);
    Ok(child)
}

/// Fence and clean up, then attach provider stderr captured during STOP.
#[cfg(any(unix, windows))]
pub(super) async fn report_failed_launch(
    projections: &ProjectionCache,
    guard: tokio::sync::MutexGuard<'_, ProjectionMap>,
    failed: FailedProjection,
    message: String,
    stderr_task: Option<tokio::task::JoinHandle<Vec<u8>>>,
) -> String {
    rollback_failed_launch(projections, guard, failed).await;
    let Some(task) = stderr_task else {
        return message;
    };
    let Ok(bytes) = task.await else {
        return message;
    };
    let diagnostics = String::from_utf8_lossy(&bytes);
    let diagnostics = diagnostics.trim();
    if diagnostics.is_empty() {
        message
    } else {
        format!("{message}; provider diagnostics: {diagnostics}")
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
