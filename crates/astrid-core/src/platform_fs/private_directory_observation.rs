//! Read an exact private directory identity or inventory from a native handle.

use std::{io, path::Path};

use super::DirectoryIdentity;
#[cfg(windows)]
use super::windows;
#[cfg(unix)]
use super::{
    mount_boundary, nix_io_error, open_existing_directory_no_follow,
    validate_open_private_directory_unix,
};

/// Read the identity of the same directory handle used to validate privacy.
///
/// # Errors
///
/// Returns an error when the directory cannot be opened or validated.
#[cfg(any(unix, windows))]
pub fn private_directory_identity(path: &Path) -> io::Result<DirectoryIdentity> {
    #[cfg(unix)]
    {
        let directory = open_existing_directory_no_follow(path)?;
        validate_open_private_directory_unix(&directory, path)?;
        directory_identity_of_unix(&directory)
    }
    #[cfg(windows)]
    {
        windows::private_directory_identity(path)
    }
}

/// Compare a private child directory under an observed parent with its recorded identity.
///
/// # Errors
///
/// Returns an error if validation, the relative open, or the mount boundary
/// check fails, or if the parent no longer has the supplied identity.
#[cfg(any(unix, windows))]
pub fn observe_private_child_directory(
    parent: &Path,
    parent_identity: DirectoryIdentity,
    name: &str,
    child_identity: DirectoryIdentity,
) -> io::Result<bool> {
    #[cfg(unix)]
    {
        let child = open_private_child_directory_unix(parent, parent_identity, name)?;
        Ok(directory_identity_of_unix(&child)? == child_identity)
    }
    #[cfg(windows)]
    {
        windows::observe_private_child_directory(parent, parent_identity, name, child_identity)
    }
}

#[cfg(unix)]
fn open_private_child_directory_unix(
    parent: &Path,
    parent_identity: DirectoryIdentity,
    name: &str,
) -> io::Result<std::fs::File> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;
    use std::path::Component;

    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(leaf)) if leaf == name)
        || components.next().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private child name",
        ));
    }

    let directory = open_existing_directory_no_follow(parent)?;
    validate_open_private_directory_unix(&directory, parent)?;
    if directory_identity_of_unix(&directory)? != parent_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private parent identity changed",
        ));
    }

    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let child =
        std::fs::File::from(openat(&directory, name, flags, Mode::empty()).map_err(nix_io_error)?);
    mount_boundary::MountBoundary::new(&directory)?.validate(&child)?;
    validate_open_private_directory_unix(&child, &parent.join(name))?;
    Ok(child)
}

#[cfg(unix)]
pub(super) fn directory_identity_of_unix(
    directory: &std::fs::File,
) -> io::Result<DirectoryIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = directory.metadata()?;
    Ok(DirectoryIdentity::from_unix_inode(
        metadata.dev(),
        metadata.ino(),
    ))
}

/// Check that the private directory has exactly the expected entry names.
/// The directory identity and entries are read from the same native handle.
/// # Errors
/// Returns an error if the directory cannot be opened, validated, or read.
#[cfg(any(unix, windows))]
pub fn observe_private_directory_inventory(
    path: &Path,
    expected_identity: DirectoryIdentity,
    names: &[&str],
) -> io::Result<bool> {
    #[cfg(unix)]
    {
        let directory = open_existing_directory_no_follow(path)?;
        validate_open_private_directory_unix(&directory, path)?;
        if directory_identity_of_unix(&directory)? != expected_identity {
            return Ok(false);
        }
        unix_directory_names_match(&directory, names)
    }
    #[cfg(windows)]
    {
        windows::observe_private_directory_inventory(path, expected_identity, names)
    }
}

/// Check whether the exact recorded child is empty through the validated handle.
///
/// Missing or replaced directories do not supply positive evidence.
/// # Errors
/// Returns an error if the child cannot be opened, validated, or listed.
#[cfg(any(unix, windows))]
pub fn observe_empty_private_child_directory(
    parent: &Path,
    parent_identity: DirectoryIdentity,
    name: &str,
    child_identity: DirectoryIdentity,
) -> io::Result<bool> {
    #[cfg(unix)]
    {
        observe_empty_private_child_directory_unix(parent, parent_identity, name, child_identity)
    }
    #[cfg(windows)]
    {
        windows::observe_empty_private_child_directory(
            parent,
            parent_identity,
            name,
            child_identity,
        )
    }
}

#[cfg(unix)]
fn observe_empty_private_child_directory_unix(
    parent: &Path,
    parent_identity: DirectoryIdentity,
    name: &str,
    child_identity: DirectoryIdentity,
) -> io::Result<bool> {
    let child = open_private_child_directory_unix(parent, parent_identity, name)?;
    if directory_identity_of_unix(&child)? != child_identity {
        return Ok(false);
    }
    unix_directory_names_match(&child, &[])
}

#[cfg(unix)]
fn unix_directory_names_match(directory: &std::fs::File, names: &[&str]) -> io::Result<bool> {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;

    let mut entries = nix::dir::Dir::openat(
        directory,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(nix_io_error)?;
    let mut missing = names.to_vec();
    for entry in entries.iter() {
        let entry = entry.map_err(nix_io_error)?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let Some(index) = missing
            .iter()
            .position(|candidate| candidate.as_bytes() == name)
        else {
            return Ok(false);
        };
        missing.swap_remove(index);
    }
    Ok(missing.is_empty())
}
