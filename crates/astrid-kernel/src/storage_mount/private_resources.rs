//! Private Unix storage mount resource paths.

use std::path::PathBuf;

use super::StorageMountId;

pub(super) fn private_mount_resource_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    let temporary_root = "/private/tmp";
    #[cfg(not(target_os = "macos"))]
    let temporary_root = "/tmp";
    PathBuf::from(temporary_root).join(format!("astrid-mounts-{}", nix::unistd::getuid()))
}

pub(super) fn private_mount_resource_path(mount_id: StorageMountId) -> Result<PathBuf, String> {
    let root = private_mount_resource_root();
    astrid_core::platform_fs::ensure_private_directory(&root)
        .map_err(|error| format!("create private mount resource root: {error}"))?;
    Ok(root.join(mount_id.to_string()))
}
