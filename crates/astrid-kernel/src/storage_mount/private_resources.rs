//! Exclusive creation for an issued lease's native resource directory.

use std::io;
use std::path::Path;

pub(super) fn reserve(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "mount resource has no parent")
    })?;
    astrid_core::platform_fs::ensure_private_directory(parent)?;
    // Listener and manifest cleanup are scoped to this issue attempt.
    // Reserve an empty directory before either can touch the lease's paths.
    astrid_core::platform_fs::create_private_directory(path)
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
