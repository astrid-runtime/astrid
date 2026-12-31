//! Exclusive creation for an issued lease's native resource directory.

use std::io;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(all(test, unix))]
use super::StorageMountId;

#[cfg(unix)]
pub(super) fn private_mount_resource_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    let temporary_root = "/private/tmp";
    #[cfg(not(target_os = "macos"))]
    let temporary_root = "/tmp";
    PathBuf::from(temporary_root).join(format!("astrid-mounts-{}", nix::unistd::getuid()))
}

#[cfg(all(test, unix))]
pub(super) fn private_mount_resource_path(mount_id: StorageMountId) -> Result<PathBuf, String> {
    let root = private_mount_resource_root();
    astrid_core::platform_fs::ensure_private_directory(&root)
        .map_err(|error| format!("create private mount resource root: {error}"))?;
    Ok(root.join(mount_id.to_string()))
}

pub(super) fn reserve(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "mount resource has no parent")
    })?;
    // Listener and manifest cleanup are scoped to this issue attempt.
    // Reserve an empty directory before either can touch the lease's paths.
    super::lease_authority::reservation::reserve_resource(
        parent,
        path,
        astrid_core::platform_fs::ensure_private_directory,
        astrid_core::platform_fs::create_private_directory,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_resource_reservation_preserves_existing_manifest() {
        let directory = tempfile::tempdir().unwrap();
        let resource = directory.path().join("mounts").join("lease");
        reserve(&resource).unwrap();
        let manifest = resource.join("lease.json");
        astrid_core::platform_fs::atomic_write_private_file(&manifest, b"retained lease").unwrap();

        assert_eq!(
            reserve(&resource).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(manifest).unwrap(), b"retained lease");
    }
}
