//! Confirm native unmount before revoking process-projection leases.

use std::path::Path;
use std::time::Duration;

use super::{Arc, Kernel, PathBuf, PrincipalId, StorageMountId};
use super::{cleanup_progress, process_stop::stop_process_provider};
use crate::storage_mount::retire_projection_mounts;

#[cfg(test)]
use super::{
    CachedProcessProjection, Ordering, ProcessProjectionKey, StateOwner, StorageFilesystemTargetV1,
    StorageMountLeaseV1, StorageProviderAccessV1, StorageProviderViewV1,
    admit_cached_process_projection, issue_lease, revoke_lease, revoke_lease_if_present,
};

const UNMOUNT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);
const UNMOUNT_CONFIRM_INTERVAL: Duration = Duration::from_millis(50);

pub(super) struct RunningProvider {
    /// `None` when this slot never started or its process was already reaped.
    /// A live residual stays here so a later same-key retry can finish STOP/reap.
    pub(super) child: Option<tokio::process::Child>,
    pub(super) control_path: PathBuf,
    pub(super) token: String,
    pub(super) stopped: bool,
    pub(super) mountpoint: PathBuf,
}

impl RunningProvider {
    fn require_running(&mut self, role: &str) -> Result<(), String> {
        let child = self.child.as_mut().ok_or_else(|| {
            format!("{role} native storage provider has no child at projection publication")
        })?;
        match child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(format!(
                "{role} native storage provider exited before projection publication: {status}"
            )),
            Err(error) => Err(format!(
                "cannot observe {role} native storage provider at projection publication: {error}"
            )),
        }
    }
}

pub(super) struct ProjectionCleanupState {
    pub(super) kernel: std::sync::Weak<Kernel>,
    pub(super) principal: PrincipalId,
    pub(super) branch: RunningProvider,
    pub(super) owner: RunningProvider,
    pub(super) shared: Option<RunningProvider>,
    pub(super) branch_id: StorageMountId,
    pub(super) owner_id: Option<StorageMountId>,
    pub(super) shared_id: Option<StorageMountId>,
    pub(super) mount_root: PathBuf,
    pub(super) cleaned: bool,
}

impl ProjectionCleanupState {
    pub(super) fn require_running_providers(&mut self) -> Result<(), String> {
        self.branch.require_running("workspace")?;
        self.owner.require_running("owner home")?;
        if let Some(shared) = self.shared.as_mut() {
            shared.require_running("Fleet shared")?;
        }
        Ok(())
    }
}

pub(super) async fn cleanup_projection_state(
    cleanup_state: Arc<tokio::sync::Mutex<ProjectionCleanupState>>,
) -> bool {
    let mut state = cleanup_state.lock().await;
    if state.cleaned {
        return true;
    }
    let Some(providers) = cleanup_progress::stopped(stop_projection_providers(&mut state).await)
    else {
        return false;
    };
    let Some(unmounted) =
        cleanup_progress::unmounted(&providers, unmount_projection_mounts(&state).await)
    else {
        return false;
    };
    let Some(kernel) = state.kernel.upgrade() else {
        tracing::error!("kernel shut down before process storage projection leases were revoked");
        return false;
    };
    let Some(revoked) =
        cleanup_progress::revoked(&unmounted, revoke_projection_leases(&kernel, &state).await)
    else {
        return false;
    };
    let removed =
        cleanup_progress::remove_root(&revoked, state.mount_root.as_path(), |root: &Path| {
            std::fs::remove_dir_all(root)
        });
    if let Err(error) = removed {
        tracing::error!(%error, "failed to remove process storage projection root");
        return false;
    }
    state.cleaned = true;
    state.cleaned
}

async fn stop_projection_providers(state: &mut ProjectionCleanupState) -> bool {
    let branch_stopped = stop_running_provider(&mut state.branch).await;
    let owner_stopped = stop_running_provider(&mut state.owner).await;
    let shared_stopped = match state.shared.as_mut() {
        Some(shared) => stop_running_provider(shared).await,
        None => true,
    };
    if branch_stopped && owner_stopped && shared_stopped {
        return true;
    }
    tracing::error!(
        branch_stopped,
        owner_stopped,
        shared_stopped,
        "native process storage provider teardown failed; retaining private mount resources"
    );
    false
}

async fn stop_running_provider(provider: &mut RunningProvider) -> bool {
    if provider.stopped {
        return true;
    }
    let Some(child) = provider.child.as_mut() else {
        tracing::error!("process projection provider is not stopped and has no process handle");
        return false;
    };
    let stopped =
        stop_process_provider(child, provider.control_path.clone(), provider.token.clone()).await;
    if stopped {
        provider.stopped = true;
    }
    stopped
}

async fn unmount_projection_mounts(state: &ProjectionCleanupState) -> bool {
    let mut ok = true;
    for mountpoint in projection_mountpoints(state) {
        if let Err(error) = ensure_unmounted(mountpoint).await {
            cfg_select! {
                windows => {
                    tracing::error!(
                        %error,
                        mountpoint = %mountpoint.display(),
                        "projection mountpoint is still a reparse point after the unmount step"
                    );
                }
                _ => {
                    tracing::error!(
                        %error,
                        mountpoint = %mountpoint.display(),
                        "failed to unmount process storage projection"
                    );
                }
            }
            ok = false;
        }
    }
    ok
}

fn projection_mountpoints(state: &ProjectionCleanupState) -> impl Iterator<Item = &Path> {
    std::iter::once(state.branch.mountpoint.as_path())
        .chain(std::iter::once(state.owner.mountpoint.as_path()))
        .chain(
            state
                .shared
                .as_ref()
                .map(|provider| provider.mountpoint.as_path()),
        )
}

async fn revoke_projection_leases(kernel: &Kernel, state: &ProjectionCleanupState) -> bool {
    match retire_projection_mounts(kernel, state.branch_id, state.owner_id, state.shared_id).await {
        Ok(()) => true,
        Err(error) => {
            tracing::error!(
                principal = %state.principal,
                %error,
                "failed to retire process storage projection leases; retaining resources"
            );
            false
        },
    }
}

async fn ensure_unmounted(mountpoint: &Path) -> Result<(), String> {
    if !native_projection_mount_is_active(mountpoint)? {
        return Ok(());
    }
    if let Err(error) = unmount_known_projection_path(mountpoint).await {
        return cleanup_progress::after_unmount_error(
            native_projection_mount_is_active(mountpoint)?,
            error,
        );
    }
    let deadline = tokio::time::Instant::now()
        .checked_add(UNMOUNT_CONFIRM_TIMEOUT)
        .unwrap_or_else(tokio::time::Instant::now);
    loop {
        match cleanup_progress::inspect_unmount(
            mountpoint,
            native_projection_mount_is_active,
            || tokio::time::Instant::now() >= deadline,
        )? {
            cleanup_progress::UnmountPoll::Complete => return Ok(()),
            cleanup_progress::UnmountPoll::Expired => {
                return Err(cfg_select! {
                    windows => format!(
                        "projection mountpoint is still a reparse point after the unmount step: {}",
                        mountpoint.display()
                    ),
                    _ => format!(
                        "projection mountpoint remains mounted: {}",
                        mountpoint.display()
                    ),
                });
            },
            cleanup_progress::UnmountPoll::Pending => {
                tokio::time::sleep(UNMOUNT_CONFIRM_INTERVAL).await;
            },
        }
    }
}

fn native_projection_mount_is_active(mountpoint: &Path) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        match nix::sys::statfs::statfs(mountpoint) {
            Ok(status) => Ok(status.filesystem_type_name() == "astridfs"),
            Err(nix::errno::Errno::ENOENT) => Ok(false),
            Err(error) => Err(format!(
                "inspect projection mountpoint {}: {error}",
                mountpoint.display()
            )),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let canonical = match std::fs::canonicalize(mountpoint) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(format!(
                    "canonicalize projection mountpoint {}: {error}",
                    mountpoint.display()
                ));
            },
        };
        linux_mountinfo_has_path(&canonical)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        match std::fs::symlink_metadata(mountpoint) {
            // WinFsp uses a junction. Treat any reparse point as unresolved so
            // cleanup never confirms detachment while a redirect remains.
            Ok(metadata) => Ok(metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!(
                "inspect projection mountpoint {}: {error}",
                mountpoint.display()
            )),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        match std::fs::symlink_metadata(mountpoint) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!(
                "inspect projection mountpoint {}: {error}",
                mountpoint.display()
            )),
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn unmount_known_projection_path(mountpoint: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    const UMOUNT: &str = "/sbin/umount";
    #[cfg(target_os = "linux")]
    const UMOUNT: &str = "/bin/umount";

    run_unmount_command(UMOUNT, mountpoint, UNMOUNT_CONFIRM_TIMEOUT).await
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn run_unmount_command(
    program: impl AsRef<std::ffi::OsStr>,
    mountpoint: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let mut child = tokio::process::Command::new(program)
        .arg(mountpoint)
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("invoke native unmount {}: {error}", mountpoint.display()))?;
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(format!(
            "native unmount of {} failed with {status}",
            mountpoint.display()
        )),
        Ok(Err(error)) => Err(format!(
            "invoke native unmount {}: {error}",
            mountpoint.display()
        )),
        Err(_) => {
            let _ = child.start_kill();
            match tokio::time::timeout(timeout, child.wait()).await {
                Ok(Ok(_)) => Err(format!(
                    "native unmount of {} timed out",
                    mountpoint.display()
                )),
                Ok(Err(error)) => Err(format!(
                    "invoke native unmount {}: {error}",
                    mountpoint.display()
                )),
                Err(_) => Err(format!(
                    "native unmount of {} timed out and did not reap",
                    mountpoint.display()
                )),
            }
        },
    }
}

#[cfg(windows)]
fn unmount_known_projection_path(mountpoint: &Path) -> std::future::Ready<Result<(), String>> {
    std::future::ready(unlink_residual_projection_junction(mountpoint))
}

/// Providers are already reaped. A directory junction left at the mountpoint is
/// not a live filesystem: `remove_dir` unlinks that reparse point and leaves
/// its target in place. Any other removal error fails cleanup.
#[cfg(windows)]
fn unlink_residual_projection_junction(mountpoint: &Path) -> Result<(), String> {
    cleanup_progress::unlink_if_active(mountpoint, native_projection_mount_is_active, |selected| {
        std::fs::remove_dir(selected).map_err(|error| {
            format!(
                "unlink residual projection junction {}: {error}",
                selected.display()
            )
        })
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn unmount_known_projection_path(mountpoint: &Path) -> std::future::Ready<Result<(), String>> {
    let _ = mountpoint;
    std::future::ready(Ok(()))
}

#[cfg(target_os = "linux")]
fn linux_mountinfo_has_path(canonical: &Path) -> Result<bool, String> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|error| format!("read mount table: {error}"))?;
    Ok(mountinfo.lines().any(|line| {
        line.split_whitespace()
            .nth(4)
            .and_then(decode_mountinfo_path)
            .is_some_and(|mount| mount == canonical)
    }))
}

#[cfg(target_os = "linux")]
fn decode_mountinfo_path(raw: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt as _;

    let mut decoded = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let escape_end = index.checked_add(4)?;
        let escape_start = index.checked_add(1)?;
        if bytes[index] == b'\\' && escape_end <= bytes.len() {
            let value = u8::from_str_radix(
                std::str::from_utf8(bytes.get(escape_start..escape_end)?).ok()?,
                8,
            )
            .ok()?;
            decoded.push(value);
            index = escape_end;
        } else {
            decoded.push(bytes[index]);
            index = index.checked_add(1)?;
        }
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(decoded)))
}

#[cfg(test)]
mod tests {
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
            let _ =
                std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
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
        astrid_core::platform_fs::ensure_private_directory(&empty)
            .expect("ordinary empty directory");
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
            cleanup_projection_state(cleanup_state).await,
            "retry must succeed after idempotent revoke and restored root mode"
        );
        assert!(!mount_root.exists(), "projection root must be removed");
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
        let owner_lease =
            issue_rollback_lease(&kernel, &caller, "rollback-owner", owner.clone()).await;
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
        let listener = astrid_core::local_transport::bind(&control_path)
            .expect("bind residual control socket");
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
}
