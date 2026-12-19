use super::{LocalListener, lease_authority, local_transport, rollback_private_listener};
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
