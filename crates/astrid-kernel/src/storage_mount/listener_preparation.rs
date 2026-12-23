use super::{LEASE_MANIFEST_NAME, LocalListener, lease_authority, local_transport};
use std::io;
use std::path::Path;

pub(super) fn bind_private_listener(
    resource_path: &Path,
    callback_path: &Path,
) -> Result<LocalListener, String> {
    let bound = lease_authority::reservation::bind_endpoint(
        callback_path,
        |path: &Path| {
            local_transport::bind_exclusive(path)
                .map_err(|error| format!("bind private mount callback endpoint: {error}"))
        },
        |_| {
            // Without a bound handle, this attempt owns only its empty directory.
            let _ = std::fs::remove_dir(resource_path);
        },
    );
    let (listener, ()) = lease_authority::reservation::prepare_publication(
        bound,
        callback_path,
        |path: &Path| {
            cfg_select! {
                unix => validate_private_listener(path),
                windows => { let _ = path; Ok(()) },
            }
        },
        |listener| rollback_private_listener(listener, resource_path, callback_path),
    )?;
    Ok(listener)
}

#[cfg(unix)]
fn validate_private_listener(callback_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    let metadata = std::fs::symlink_metadata(callback_path)
        .map_err(|error| format!("inspect private mount callback socket: {error}"))?;
    if !metadata.file_type().is_socket() {
        return Err("private mount callback path is not a socket".to_owned());
    }
    if metadata.uid() != nix::unistd::getuid().as_raw() {
        return Err("private mount callback socket is foreign-owned".to_owned());
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err("private mount callback socket is not owner-only".to_owned());
    }
    astrid_core::platform_fs::validate_no_extended_acl(callback_path)
        .map_err(|error| format!("validate private mount callback ACL: {error}"))?;
    let parent = callback_path
        .parent()
        .ok_or_else(|| "private mount callback socket has no parent".to_owned())?;
    astrid_core::platform_fs::validate_private_directory(parent)
        .map_err(|error| format!("validate private mount callback parent: {error}"))?;
    Ok(())
}

#[cfg(any(unix, windows))]
pub(super) fn rollback_private_listener(
    listener: LocalListener,
    resource_path: &Path,
    callback_path: &Path,
) {
    lease_authority::retirement::close_before_release(
        listener,
        (resource_path, callback_path),
        drop,
        |(root, endpoint), ()| cleanup_resource(root, endpoint),
    );
}

pub(super) fn attempt_mount_rollback(
    resource_path: &Path,
    callback_path: &Path,
) -> lease_authority::retirement::MountRollbackOutcomes<io::Error> {
    let prepare = cfg_select! {
        windows => |root: &Path| {
            if let Err(error) = astrid_core::platform_fs::retire_private_file_transaction_lock(root) {
                tracing::warn!(directory = %root.display(), %error, "storage mount transaction lock retirement deferred");
                return false;
            }
            true
        },
        _ => |_: &Path| true,
    };
    lease_authority::retirement::rollback_mount_paths(
        resource_path,
        callback_path,
        local_transport::remove_endpoint,
        prepare,
        |root| std::fs::remove_file(root.join(LEASE_MANIFEST_NAME)),
        std::fs::remove_dir,
    )
}

pub(super) fn cleanup_resource(resource_path: &Path, callback_path: &Path) {
    let (endpoint, directory) = attempt_mount_rollback(resource_path, callback_path);
    let report = |path: &Path, result: io::Result<()>| {
        if let Err(error) = result
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(path = %path.display(), %error, "storage mount rollback failed");
        }
    };
    report(callback_path, endpoint);
    if let Some((manifest, root)) = directory {
        report(&resource_path.join(LEASE_MANIFEST_NAME), manifest);
        report(resource_path, root);
    }
    // The parent is shared across leases (and Unix daemon processes). Another
    // creator may already hold it open before creating its UUID directory;
    // unlinking the empty parent here would make that mkdirat fail with ENOENT.
}
