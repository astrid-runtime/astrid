//! `FSKit`'s sandbox permits Unix IPC inside its own application container.
//! A security-scoped resource URL grants file access, not Unix socket access.

use std::path::{Path, PathBuf};

use crate::fskit_name::{
    fskit_durable_filename_bytes, fskit_uuid_filename_bytes, verify_fskit_endpoint,
};
use crate::storage_provider::StorageMountId;
#[cfg(test)]
use base64::Engine as _;

/// Resolve the registered extension container endpoint for this mount.
///
/// # Errors
/// Returns an error for missing account/container state, aliases, nonprivate
/// directories, or paths exceeding the native socket limit.
pub fn callback_path(mount_id: StorageMountId) -> Result<PathBuf, String> {
    let user = nix::unistd::User::from_uid(nix::unistd::getuid())
        .map_err(|error| format!("resolve FSKit container owner: {error}"))?
        .ok_or_else(|| "FSKit container owner has no account record".to_owned())?;
    socket_in_home(&user.dir, mount_id)
}

fn socket_in_home(home: &Path, mount_id: StorageMountId) -> Result<PathBuf, String> {
    let directory = home.join("Library/Containers/org.astrid.runtime.fs.AppEx/Data/tmp");
    // macOS creates this container when the installed extension is registered.
    // Do not imitate container provisioning or fall back to an inaccessible socket.
    let canonical = directory.canonicalize().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            format!("FSKIT_EXTENSION_UNAVAILABLE: FSKit container is unavailable; enable AstridFS first: {error}")
        } else {
            format!("inspect FSKit callback container: {error}")
        }
    })?;
    if canonical != directory {
        return Err("FSKit callback container must not contain symlink aliases".to_owned());
    }
    crate::platform_fs::validate_private_directory(&directory)
        .map_err(|error| format!("validate private FSKit callback container: {error}"))?;
    // Preserve all UUID bits while fitting more home-directory names into sun_path.
    let socket = directory.join(callback_filename(mount_id));
    let address = nix::libc::sockaddr_un {
        sun_len: 0,
        sun_family: 0,
        sun_path: [0; _],
    };
    if socket.as_os_str().as_encoded_bytes().len() >= address.sun_path.len() {
        return Err("FSKit callback container path exceeds the Unix socket path limit".to_owned());
    }
    Ok(socket)
}

fn callback_filename(mount_id: StorageMountId) -> String {
    let uuid = mount_id.as_uuid();
    let id = uuid.as_u128();
    let name = if uuid.get_version_num() == 8 {
        fskit_durable_filename_bytes(id)
    } else {
        fskit_uuid_filename_bytes(id)
    };
    name.into_iter().map(char::from).collect()
}

/// Validate the exact managed endpoint, including its native socket type and owner.
///
/// # Errors
/// Rejects unavailable containers, a different mount endpoint, redirects,
/// non-sockets, foreign owners, or permissions other than 0600.
pub fn validate_callback_path(mount_id: StorageMountId, path: &Path) -> Result<(), String> {
    validate_endpoint(&callback_path(mount_id)?, path)
}

fn validate_endpoint(expected: &Path, path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    verify_fskit_endpoint(
        expected,
        path,
        nix::unistd::getuid().as_raw(),
        |expected: &Path, path: &Path| path.as_os_str() == expected.as_os_str(),
        |path: &Path| {
            let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
            Ok((
                metadata.file_type().is_socket(),
                metadata.uid(),
                metadata.mode() & 0o777,
            ))
        },
        || "FSKit callback path is not the managed mount endpoint".to_owned(),
        || "FSKit callback endpoint must be an owner-private socket".to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_is_inside_private_container_and_retains_mount_identity() {
        let home = tempfile::tempdir_in("/private/tmp").unwrap();
        let directory = home
            .path()
            .join("Library/Containers/org.astrid.runtime.fs.AppEx/Data/tmp");
        crate::platform_fs::ensure_private_directory(&directory).unwrap();
        let id = StorageMountId::new();
        let path = socket_in_home(home.path(), id).unwrap();
        assert_eq!(path.parent(), Some(directory.as_path()));
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(path.file_name().unwrap().to_str().unwrap())
            .unwrap();
        assert_eq!(bytes, id.as_uuid().as_bytes());
        assert_ne!(
            path,
            socket_in_home(home.path(), StorageMountId::new()).unwrap()
        );
    }

    #[test]
    fn callback_filenames_preserve_existing_base64_spelling() {
        for bit in 0..128 {
            for value in [1_u128 << bit, !(1_u128 << bit)] {
                let id = StorageMountId::from_uuid(uuid::Uuid::from_u128(value));
                assert_eq!(
                    fskit_uuid_filename_bytes(value),
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(id.as_uuid().as_bytes())
                        .into_bytes(),
                );
            }
        }
    }

    #[test]
    fn durable_callback_name_round_trips_with_case_folding() {
        let base = (8_u128 << 76) | (2_u128 << 62);
        for bit in (0..128).filter(|bit| !matches!(bit, 62 | 63 | 76..=79)) {
            let id = base | (1_u128 << bit);
            let name = callback_filename(StorageMountId::from_uuid(uuid::Uuid::from_u128(id)));
            assert_eq!(name.len(), 26);
            assert_eq!(name, name.to_ascii_lowercase());
            assert_eq!(u128::from_str_radix(&name, 32).unwrap(), id);
        }
    }

    #[test]
    fn missing_container_does_not_get_created() {
        let home = tempfile::tempdir_in("/private/tmp").unwrap();
        assert!(
            socket_in_home(home.path(), StorageMountId::new())
                .unwrap_err()
                .contains("FSKIT_EXTENSION_UNAVAILABLE")
        );
        assert!(!home.path().join("Library").exists());
    }

    #[test]
    fn aliased_or_nonprivate_container_is_rejected() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let home = tempfile::tempdir_in("/private/tmp").unwrap();
        let parent = home
            .path()
            .join("Library/Containers/org.astrid.runtime.fs.AppEx/Data");
        let actual = parent.join("actual");
        crate::platform_fs::ensure_private_directory(&actual).unwrap();
        symlink(&actual, parent.join("tmp")).unwrap();
        assert!(socket_in_home(home.path(), StorageMountId::new()).is_err());
        std::fs::remove_file(parent.join("tmp")).unwrap();
        std::fs::rename(&actual, parent.join("tmp")).unwrap();
        std::fs::set_permissions(parent.join("tmp"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(socket_in_home(home.path(), StorageMountId::new()).is_err());
    }

    #[test]
    fn overlong_socket_fails_before_binding() {
        let root = tempfile::tempdir_in("/private/tmp").unwrap();
        let home = root.path().join("long-account-name-for-socket-limit");
        let directory = home.join("Library/Containers/org.astrid.runtime.fs.AppEx/Data/tmp");
        crate::platform_fs::ensure_private_directory(&directory).unwrap();
        assert!(
            socket_in_home(&home, StorageMountId::new())
                .unwrap_err()
                .contains("path limit")
        );
    }

    #[test]
    fn endpoint_requires_exact_identity_private_mode_and_socket_type() {
        use std::os::unix::{
            fs::{PermissionsExt as _, symlink},
            net::UnixListener,
        };
        let root = tempfile::tempdir_in("/private/tmp").unwrap();
        let socket = root.path().join("socket");
        let aliased_spelling = root.path().join("./socket");
        let _listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_endpoint(&socket, &socket).is_ok());
        assert_eq!(socket, aliased_spelling);
        assert!(validate_endpoint(&socket, &aliased_spelling).is_err());
        assert!(validate_endpoint(&root.path().join("wrong-mount"), &socket).is_err());
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(validate_endpoint(&socket, &socket).is_err());
        let alias = root.path().join("alias");
        symlink(&socket, &alias).unwrap();
        assert!(validate_endpoint(&alias, &alias).is_err());
        let regular = root.path().join("regular");
        std::fs::write(&regular, b"not a socket").unwrap();
        std::fs::set_permissions(&regular, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_endpoint(&regular, &regular).is_err());
    }
}
