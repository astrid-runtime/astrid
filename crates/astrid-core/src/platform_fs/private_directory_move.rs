//! No-replace relocation under a captured private parent.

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
    for name in [source, destination] {
        let mut parts = Path::new(name).components();
        if !matches!(parts.next(), Some(Component::Normal(leaf)) if leaf == name)
            || parts.next().is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relocation component",
            ));
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform_fs::{ensure_private_directory, private_directory_identity};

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
