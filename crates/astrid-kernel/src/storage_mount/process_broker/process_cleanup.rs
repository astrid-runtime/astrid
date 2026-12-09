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

struct ProjectionRetirementSubject {
    root: PathBuf,
    branch: StorageMountId,
    owner: Option<StorageMountId>,
    shared: Option<StorageMountId>,
    workspace_mountpoint: PathBuf,
    owner_mountpoint: PathBuf,
    shared_mountpoint: Option<PathBuf>,
}

pub(super) async fn cleanup_projection_state(
    cleanup_state: Arc<tokio::sync::Mutex<ProjectionCleanupState>>,
) -> bool {
    let mut state = cleanup_state.lock().await;
    if state.cleaned {
        return true;
    }
    let Some(providers) = stop_projection_providers(&mut state).await else {
        return false;
    };
    let Some(unmounted) = unmount_projection_mounts(providers).await else {
        return false;
    };
    let Some(kernel) = state.kernel.upgrade() else {
        tracing::error!("kernel shut down before process storage projection leases were revoked");
        return false;
    };
    let revocation = unmounted
        .retirement_request(|subject| {
            retire_projection_mounts(&kernel, subject.branch, subject.owner, subject.shared)
        })
        .await;
    let revoked = match cleanup_progress::revoked(unmounted, revocation) {
        Ok(receipt) => receipt,
        Err(error) => {
            tracing::error!(
                principal = %state.principal,
                %error,
                "failed to retire process storage projection leases; retaining resources"
            );
            return false;
        },
    };
    let removed =
        cleanup_progress::remove_root(revoked, |subject| std::fs::remove_dir_all(subject.root));
    if let Err(error) = cleanup_progress::record_root_cleanup(&mut state.cleaned, removed) {
        tracing::error!(%error, "failed to remove process storage projection root");
        return false;
    }
    state.cleaned
}

async fn stop_projection_providers(
    state: &mut ProjectionCleanupState,
) -> Option<cleanup_progress::StoppedProviders<ProjectionRetirementSubject>> {
    let branch_stopped = stop_running_provider(&mut state.branch).await;
    let owner_stopped = stop_running_provider(&mut state.owner).await;
    let shared_stopped = match state.shared.as_mut() {
        Some(shared) => Some(stop_running_provider(shared).await),
        None => None,
    };
    let stopped = cleanup_progress::stopped(
        ProjectionRetirementSubject {
            root: state.mount_root.clone(),
            branch: state.branch_id,
            owner: state.owner_id,
            shared: state.shared_id,
            workspace_mountpoint: state.branch.mountpoint.clone(),
            owner_mountpoint: state.owner.mountpoint.clone(),
            shared_mountpoint: state
                .shared
                .as_ref()
                .map(|provider| provider.mountpoint.clone()),
        },
        branch_stopped,
        owner_stopped,
        shared_stopped,
    );
    if stopped.is_none() {
        tracing::error!(
            branch_stopped,
            owner_stopped,
            ?shared_stopped,
            "native process storage provider teardown failed; retaining private mount resources"
        );
    }
    stopped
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

async fn unmount_projection_mounts(
    stopped: cleanup_progress::StoppedProviders<ProjectionRetirementSubject>,
) -> Option<cleanup_progress::UnmountedProjection<ProjectionRetirementSubject>> {
    let subject = stopped.subject();
    let workspace = unmount_projection_mountpoint(&subject.workspace_mountpoint).await;
    let owner = unmount_projection_mountpoint(&subject.owner_mountpoint).await;
    let shared = match subject.shared_mountpoint.as_deref() {
        Some(mountpoint) => Some(unmount_projection_mountpoint(mountpoint).await),
        None => None,
    };
    cleanup_progress::unmounted(stopped, &workspace, &owner, shared.as_ref())
}

async fn unmount_projection_mountpoint(mountpoint: &Path) -> Result<(), String> {
    let outcome = ensure_unmounted(mountpoint).await;
    if let Err(error) = &outcome {
        tracing::error!(
            %error,
            mountpoint = %mountpoint.display(),
            "failed to unmount process storage projection"
        );
    }
    outcome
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
#[path = "process_cleanup/tests.rs"]
mod tests;
