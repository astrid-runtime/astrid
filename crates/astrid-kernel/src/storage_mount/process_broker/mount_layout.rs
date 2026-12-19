//! The host layout of one process storage projection: the mountpoints under
//! its mount root, the guard that removes a root created before the branch
//! lease exists, and the owner and Fleet directories the leases point at.

use super::{
    Arc, AstridFilesystem, FilesystemEntryKind, FilesystemError, FilesystemPath, Kernel, PathBuf,
    ProjectionMap, StateOwner,
};

#[cfg(any(unix, windows))]
pub(super) struct PreparedProcessMount {
    pub(super) workspace: PathBuf,
    pub(super) home: PathBuf,
    pub(super) fleet_shared: Option<PathBuf>,
}

#[cfg(any(unix, windows))]
pub(super) fn create_process_mount_root(
    process_root: &std::path::Path,
    projection_id: uuid::Uuid,
) -> std::io::Result<PathBuf> {
    let root = process_root.join(projection_id.simple().to_string());
    // Only a newly created root can be handed to the rollback guard.
    astrid_core::platform_fs::create_private_directory(&root)?;
    Ok(root)
}

#[cfg(test)]
mod tests;

#[cfg(any(unix, windows))]
pub(super) fn prepare_process_mount_layout(
    mount_root: &std::path::Path,
    owner: StateOwner,
) -> Result<PreparedProcessMount, String> {
    let workspace_mountpoint = mount_root.join(super::restart_record::WORKSPACE_MOUNTPOINT);
    let home_mountpoint = mount_root.join(super::restart_record::OWNER_MOUNTPOINT);
    astrid_core::platform_fs::ensure_private_directory(&workspace_mountpoint)
        .map_err(|error| format!("create workspace mountpoint: {error}"))?;
    astrid_core::platform_fs::ensure_private_directory(&home_mountpoint)
        .map_err(|error| format!("create owner mountpoint: {error}"))?;
    let fleet_shared_mountpoint = if let StateOwner::Fleet(_) = owner {
        let path = mount_root.join(super::restart_record::SHARED_MOUNTPOINT);
        astrid_core::platform_fs::ensure_private_directory(&path)
            .map_err(|error| format!("create Fleet shared mountpoint: {error}"))?;
        Some(path)
    } else {
        None
    };
    Ok(PreparedProcessMount {
        workspace: workspace_mountpoint,
        home: home_mountpoint,
        fleet_shared: fleet_shared_mountpoint,
    })
}

/// Drop admission before the armed root destructor removes the directory.
#[cfg(any(unix, windows))]
pub(super) fn pre_lease_failure(
    guard: tokio::sync::MutexGuard<'_, ProjectionMap>,
    error: String,
) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
    drop(guard);
    Err(error)
}

/// Removes a mount root created before the branch lease is issued.
///
/// Disarm only after that lease succeeds. Later failures belong to rollback,
/// which keeps the root when cleanup does not finish. Callers drop the
/// projection admission guard before returning so this `Drop` does not remove
/// the directory while another key is waiting on that mutex. `Drop` logs
/// removal errors other than `NotFound` and does not panic.
#[cfg(any(unix, windows))]
pub(super) struct ArmedMountRoot {
    path: Option<PathBuf>,
}

#[cfg(any(unix, windows))]
impl ArmedMountRoot {
    pub(super) fn arm(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(super) fn disarm(&mut self) {
        self.path.take();
    }
}

#[cfg(any(unix, windows))]
impl Drop for ArmedMountRoot {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else {
            return;
        };
        if let Err(error) = std::fs::remove_dir_all(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::error!(
                %error,
                "failed to remove process storage mount root before the branch lease"
            );
        }
    }
}

pub(super) async fn ensure_owner_home(
    kernel: &Arc<Kernel>,
    uid: astrid_core::PrincipalUid,
) -> Result<(), String> {
    let store = kernel
        .principal_store
        .clone()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    tokio::task::spawn_blocking(move || {
        let filesystem = AstridFilesystem::new(store.content(), StateOwner::Principal(uid));
        let path = FilesystemPath::new("home").map_err(|error| error.to_string())?;
        match filesystem.stat(&path) {
            Ok(entry) if entry.kind() == FilesystemEntryKind::Directory => Ok(()),
            Ok(_) => Err("principal HOME entry is not a directory".to_owned()),
            Err(FilesystemError::NotFound(_)) => filesystem
                .create_dir(&path)
                .map_err(|error| format!("create principal HOME entry: {error}")),
            Err(error) => Err(format!("inspect principal HOME entry: {error}")),
        }
    })
    .await
    .map_err(|error| format!("HOME preparation worker failed: {error}"))?
}

pub(super) async fn ensure_fleet_shared(
    kernel: &Arc<Kernel>,
    fleet_uid: astrid_core::FleetUid,
) -> Result<(), String> {
    let store = kernel
        .principal_store
        .clone()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    tokio::task::spawn_blocking(move || {
        let filesystem =
            AstridFilesystem::new_fleet_shared(store.content(), StateOwner::Fleet(fleet_uid));
        let root = FilesystemPath::root();
        match filesystem.stat(&root) {
            Ok(entry) if entry.kind() == FilesystemEntryKind::Directory => Ok(()),
            Ok(_) => Err("Fleet shared attachment is not a directory".to_owned()),
            Err(FilesystemError::NotFound(_)) => filesystem
                .create_dir(&root)
                .map_err(|error| format!("create Fleet shared attachment: {error}")),
            Err(error) => Err(format!("inspect Fleet shared attachment: {error}")),
        }
    })
    .await
    .map_err(|error| format!("Fleet shared preparation worker failed: {error}"))?
}
