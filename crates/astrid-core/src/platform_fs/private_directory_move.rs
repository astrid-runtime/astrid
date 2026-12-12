//! Relocation and empty-directory removal under a captured private parent.

use super::{
    DirectoryIdentity, MountBoundary, directory_identity_of_unix, nix_io_error,
    open_existing_directory_no_follow, validate_open_private_directory_unix,
};
use nix::{
    fcntl::{OFlag, openat},
    sys::stat::Mode,
};
use std::{
    fs::File,
    io,
    path::{Component, Path},
};

/// Move a recorded private child to an unoccupied sibling and sync the parent.
///
/// The caller serializes mutations to the private namespace. The implementation
/// checks the opened child before renaming and verifies the new name still
/// denotes that child before acknowledging the parent flush.
///
/// # Errors
/// Returns an error for unexpected identities, mounts, redirects, an existing
/// destination, or a native rename, validation, or sync failure.
pub fn move_private_child_directory(
    parent: &Path,
    parent_id: DirectoryIdentity,
    source: &str,
    destination: &str,
    child_id: DirectoryIdentity,
) -> io::Result<()> {
    validate_leaf(source)?;
    validate_leaf(destination)?;
    let directory = open_existing_directory_no_follow(parent)?;
    validate_open_private_directory_unix(&directory, parent)?;
    if directory_identity_of_unix(&directory)? != parent_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "relocation parent changed",
        ));
    }
    let boundary = MountBoundary::new(&directory)?;
    let open_child = |name| {
        let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_RDONLY;
        let child =
            File::from(openat(&directory, name, flags, Mode::empty()).map_err(nix_io_error)?);
        boundary.validate(&child)?;
        validate_open_private_directory_unix(&child, &parent.join(name))?;
        if directory_identity_of_unix(&child)? != child_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relocation child changed",
            ));
        }
        Ok(child)
    };
    let child = open_child(source)?;
    rustix::fs::renameat_with(
        &directory,
        source,
        &directory,
        destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    let moved = open_child(destination)?;
    if directory_identity_of_unix(&moved)? != directory_identity_of_unix(&child)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "relocation did not preserve the captured child",
        ));
    }
    directory.sync_all()
}

fn validate_leaf(name: &str) -> io::Result<()> {
    let mut parts = Path::new(name).components();
    if !matches!(parts.next(), Some(Component::Normal(leaf)) if leaf == name)
        || parts.next().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private child component",
        ));
    }
    Ok(())
}

/// Remove an empty private child by recorded directory identity and flush its parent.
///
/// The caller serializes mutations to this private namespace. An absent child
/// is accepted for replay only beneath the expected parent, which is then flushed.
///
/// # Errors
/// Returns an error on changed identity, a mount boundary, a nonempty child,
/// an unsafe entry, or a failed removal or flush.
pub fn remove_recorded_empty_private_child(
    parent: &Path,
    parent_id: DirectoryIdentity,
    name: &str,
    child_id: DirectoryIdentity,
) -> io::Result<()> {
    use nix::errno::Errno;
    use nix::unistd::{UnlinkatFlags, unlinkat};

    validate_leaf(name)?;
    let directory = open_existing_directory_no_follow(parent)?;
    validate_open_private_directory_unix(&directory, parent)?;
    if directory_identity_of_unix(&directory)? != parent_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "removal parent changed",
        ));
    }

    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_RDONLY;
    match openat(&directory, name, flags, Mode::empty()) {
        Ok(handle) => {
            let child = File::from(handle);
            MountBoundary::new(&directory)?.validate(&child)?;
            validate_open_private_directory_unix(&child, &parent.join(name))?;
            if directory_identity_of_unix(&child)? != child_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "removal child changed",
                ));
            }
            unlinkat(&directory, name, UnlinkatFlags::RemoveDir).map_err(nix_io_error)?;
            if !matches!(
                openat(&directory, name, flags, Mode::empty()),
                Err(Errno::ENOENT)
            ) {
                return Err(io::Error::other(
                    "recorded child absence was not established",
                ));
            }
        },
        Err(Errno::ENOENT) => {},
        Err(error) => return Err(nix_io_error(error)),
    }
    directory.sync_all()
}

/// Check that every supplied child name is absent under the exact private parent.
///
/// # Errors
/// Returns an error for invalid names, a changed parent, or a failed lookup.
pub fn private_child_names_absent(
    parent: &Path,
    parent_id: DirectoryIdentity,
    names: &[&str],
) -> io::Result<bool> {
    use nix::{errno::Errno, fcntl::AtFlags, sys::stat::fstatat};

    let directory = open_existing_directory_no_follow(parent)?;
    validate_open_private_directory_unix(&directory, parent)?;
    if directory_identity_of_unix(&directory)? != parent_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "absence parent changed",
        ));
    }
    for name in names {
        validate_leaf(name)?;
        match fstatat(&directory, *name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Err(Errno::ENOENT) => {},
            Err(error) => return Err(nix_io_error(error)),
            Ok(_) => return Ok(false),
        }
    }
    Ok(true)
}

/// Remove a private regular file with exact recorded contents and flush its parent.
///
/// The caller serializes live access to this private namespace. Only an absent
/// leaf is accepted as an already completed removal.
///
/// # Errors
/// Returns an error on changed parent, file identity, contents, permissions,
/// a mount boundary, or a failed removal or sync.
pub fn remove_matching_private_file(
    parent: &Path,
    parent_id: DirectoryIdentity,
    name: &str,
    expected: &[u8],
) -> io::Result<()> {
    use nix::{
        errno::Errno,
        fcntl::AtFlags,
        sys::stat::{fstat, fstatat},
        unistd::{UnlinkatFlags, unlinkat},
    };

    validate_leaf(name)?;
    let directory = open_existing_directory_no_follow(parent)?;
    validate_open_private_directory_unix(&directory, parent)?;
    if directory_identity_of_unix(&directory)? != parent_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "receipt parent changed",
        ));
    }

    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    let mut file = match openat(&directory, name, flags, Mode::empty()) {
        Ok(handle) => File::from(handle),
        Err(Errno::ENOENT) => return directory.sync_all(),
        Err(error) => return Err(nix_io_error(error)),
    };
    MountBoundary::new(&directory)?.validate(&file)?;
    super::validate_open_private_file_unix(&file, &parent.join(name))?;
    if super::read_private_bounded(&mut file, expected.len() as u64)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recorded receipt contents changed",
        ));
    }
    let held = fstat(&file).map_err(nix_io_error)?;
    let named = fstatat(&directory, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(nix_io_error)?;
    if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recorded receipt identity changed",
        ));
    }
    unlinkat(&directory, name, UnlinkatFlags::NoRemoveDir).map_err(nix_io_error)?;
    match fstatat(&directory, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(Errno::ENOENT) => directory.sync_all(),
        Err(error) => Err(nix_io_error(error)),
        Ok(_) => Err(io::Error::other("receipt absence was not established")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform_fs::{ensure_private_directory, private_directory_identity};

    #[test]
    fn matching_receipt_removal_preserves_changed_bytes_and_accepts_absent_retry() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        ensure_private_directory(&parent).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        let receipt = parent.join("receipt");
        super::super::atomic_write_private_file(&receipt, b"changed").unwrap();
        let remove =
            |bytes: &[u8]| remove_matching_private_file(&parent, parent_id, "receipt", bytes);
        assert_eq!(
            remove(b"initial").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(std::fs::read(&receipt).unwrap(), b"changed");
        remove(b"changed").unwrap();
        remove(b"changed").unwrap();
        assert!(!receipt.exists());
    }

    #[test]
    fn matching_receipt_removal_refuses_a_replaced_parent() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        let retained = temporary.path().join("retained");
        let bytes = b"same receipt in both parents";
        ensure_private_directory(&parent).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        super::super::atomic_write_private_file(&parent.join("receipt"), bytes).unwrap();

        std::fs::rename(&parent, &retained).unwrap();
        ensure_private_directory(&parent).unwrap();
        let replacement = parent.join("receipt");
        super::super::atomic_write_private_file(&replacement, bytes).unwrap();
        assert_ne!(private_directory_identity(&parent).unwrap(), parent_id);

        let error = remove_matching_private_file(&parent, parent_id, "receipt", bytes).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "receipt parent changed");
        assert_eq!(std::fs::read(replacement).unwrap(), bytes);
        assert_eq!(std::fs::read(retained.join("receipt")).unwrap(), bytes);

        remove_matching_private_file(&retained, parent_id, "receipt", bytes).unwrap();
        assert!(!retained.join("receipt").exists());
        assert_eq!(std::fs::read(parent.join("receipt")).unwrap(), bytes);
    }

    #[test]
    fn recorded_removal_refuses_nonempty_and_different_directories() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        let child = parent.join("child");
        ensure_private_directory(&child).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        let child_id = private_directory_identity(&child).unwrap();
        let remove = |id| remove_recorded_empty_private_child(&parent, parent_id, "child", id);
        let payload = child.join("payload");
        std::fs::write(&payload, b"preserve").unwrap();
        assert!(remove(child_id).is_err());
        assert_eq!(std::fs::read(&payload).unwrap(), b"preserve");
        std::fs::remove_file(payload).unwrap();
        assert!(remove(parent_id).is_err());
        assert!(child.is_dir());
        remove(child_id).unwrap();
        remove(child_id).unwrap();
        assert!(!child.exists());
    }

    #[test]
    fn relocation_preserves_both_an_occupied_destination_and_the_recorded_identity() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        let original = parent.join("original");
        let retired = parent.join("retired");
        ensure_private_directory(&original).unwrap();
        ensure_private_directory(&retired).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        let original_id = private_directory_identity(&original).unwrap();
        let other_id = private_directory_identity(&retired).unwrap();
        let retire =
            |id| move_private_child_directory(&parent, parent_id, "original", "retired", id);
        assert_eq!(
            retire(original_id).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(private_directory_identity(&original).unwrap(), original_id);
        assert_eq!(private_directory_identity(&retired).unwrap(), other_id);
        std::fs::remove_dir(&retired).unwrap();
        assert!(retire(other_id).is_err());
        assert!(original.is_dir());
        retire(original_id).unwrap();
        assert!(!original.exists());
        assert_eq!(private_directory_identity(&retired).unwrap(), original_id);
    }
}
