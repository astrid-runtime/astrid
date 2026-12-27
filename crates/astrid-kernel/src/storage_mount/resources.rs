//! Publish and remove the resources owned by a native mount lease.

use super::{LEASE_MANIFEST_NAME, Path, StorageMountLeaseV1, io, local_transport};

pub(super) fn publish_issued_manifest(path: &Path, lease: &StorageMountLeaseV1) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(lease).map_err(io::Error::other)?;
    bytes.push(b'\n');
    cfg_select! {
        windows => astrid_core::platform_fs::atomic_create_private_file(path, &bytes),
        _ => astrid_core::platform_fs::atomic_write_private_file(path, &bytes),
    }
}

pub(super) fn cleanup_resource(resource_path: &Path, callback_path: &Path) {
    report_rollback_failure(
        callback_path,
        local_transport::remove_endpoint(callback_path),
    );
    #[cfg(windows)]
    if let Err(error) =
        astrid_core::platform_fs::retire_private_file_transaction_lock(resource_path)
    {
        tracing::warn!(directory = %resource_path.display(), %error, "storage mount transaction lock retirement deferred");
        return;
    }
    let manifest_path = resource_path.join(LEASE_MANIFEST_NAME);
    report_rollback_failure(&manifest_path, std::fs::remove_file(&manifest_path));
    report_rollback_failure(resource_path, std::fs::remove_dir(resource_path));
    // The parent is shared across leases (and Unix daemon processes). Another
    // creator may already hold it open before creating its UUID directory;
    // unlinking the empty parent here would make that mkdirat fail with ENOENT.
}

fn report_rollback_failure(path: &Path, result: io::Result<()>) {
    if let Err(error) = result
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), %error, "storage mount rollback failed");
    }
}

pub(super) fn remove_mount_resources(resource_path: &Path, callback_path: &Path) -> io::Result<()> {
    let absent_ok = |result: io::Result<()>| {
        result.or_else(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        })
    };
    absent_ok(local_transport::remove_endpoint(callback_path))?;
    #[cfg(windows)]
    astrid_core::platform_fs::retire_private_file_transaction_lock(resource_path)?;
    absent_ok(std::fs::remove_file(
        resource_path.join(LEASE_MANIFEST_NAME),
    ))?;
    absent_ok(std::fs::remove_dir(resource_path))
}
