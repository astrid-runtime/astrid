//! Relocation and empty-directory removal under a captured private parent.

use super::{
    DirectoryIdentity, MountBoundary, directory_identity_of_unix, nix_io_error,
    open_existing_directory_no_follow, validate_open_private_directory_unix,
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, openat},
    sys::stat::Mode,
    unistd::{UnlinkatFlags, unlinkat},
};
use std::{
    fs::File,
    io,
    path::{Component, Path},
};

/// Points at which a test can change the namespace around a verified child.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum MutationStep {
    /// The child descriptor is verified and its leaf has not been rechecked.
    ChildVerified,
    /// The leaf is rechecked and the rename has not been issued.
    LeafChecked,
    /// The rename carried a directory that is not the verified child.
    ReplacementCarried,
}

/// A test's pending action for one step.
#[cfg(test)]
type MutationProbe = (MutationStep, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    static MUTATION_PROBES: std::cell::RefCell<Vec<MutationProbe>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Run the probe a test installed for `step`.
#[cfg(test)]
fn mutation_probe(step: MutationStep) {
    MUTATION_PROBES.with(|probes| {
        let mut probes = probes.borrow_mut();
        if let Some(index) = probes.iter().position(|(expected, _)| *expected == step) {
            let (_, run) = probes.swap_remove(index);
            run();
        }
    });
}

/// Move a recorded private child to an unoccupied sibling and sync the parent.
///
/// The caller serializes mutations to the private namespace. The implementation
/// checks the opened child, compares its leaf with that descriptor immediately
/// before renaming, and verifies the new name still denotes that child before
/// acknowledging the parent flush. A rename that carried another directory
/// returns it to the source while the destination still names that directory
/// and the source is absent.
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
        let flags = directory_flags();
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
    #[cfg(test)]
    mutation_probe(MutationStep::ChildVerified);
    rename_verified_child(&directory, &child, source, destination)?;
    let moved = open_child(destination)?;
    if directory_identity_of_unix(&moved)? != directory_identity_of_unix(&child)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "relocation did not preserve the captured child",
        ));
    }
    directory.sync_all()
}

/// Flags for opening a private child directory without following its leaf.
fn directory_flags() -> OFlag {
    OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_RDONLY
}

/// Rename the verified `child` from `source` to the unoccupied `destination`.
///
/// Linux and macOS rename a directory by name only, so the leaf is compared
/// with that descriptor immediately before the rename. Windows renames through
/// its captured handle in `windows/captured_directory.rs` instead. The
/// destination is then compared again, and a rename that carried another
/// directory is undone under the conditions [`undo_relocation`] checks.
fn rename_verified_child(
    directory: &File,
    child: &File,
    source: &str,
    destination: &str,
) -> io::Result<()> {
    let child_id = directory_identity_of_unix(child)?;
    if named_identity(directory, source)? != Some(child_id) {
        return Err(invalid("relocation child changed"));
    }
    #[cfg(test)]
    mutation_probe(MutationStep::LeafChecked);
    rename(directory, source, destination)?;
    let carried = named_identity(directory, destination)?;
    if carried == Some(child_id) {
        return Ok(());
    }
    if let Some(carried) = carried {
        #[cfg(test)]
        mutation_probe(MutationStep::ReplacementCarried);
        undo_relocation(directory, carried, source, destination).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("relocation did not preserve the captured child: {error}"),
            )
        })?;
    }
    Err(invalid("relocation did not preserve the captured child"))
}

/// Return the directory a rejected rename carried back to `source`.
///
/// The return rename is issued only after the destination is observed to name
/// the directory the first rename carried and the source is observed to be
/// absent, so it cannot overwrite an entry. The directory moved is the one
/// observed at the destination: one that arrives there after that observation
/// is moved as well, and the identity check after the rename reports it.
fn undo_relocation(
    directory: &File,
    carried: DirectoryIdentity,
    source: &str,
    destination: &str,
) -> io::Result<()> {
    if named_identity(directory, destination)? != Some(carried)
        || named_identity(directory, source)?.is_some()
    {
        return Err(invalid(
            "relocated directory changed before it could be returned",
        ));
    }
    rename(directory, destination, source)?;
    if named_identity(directory, source)? != Some(carried)
        || named_identity(directory, destination)?.is_some()
    {
        return Err(invalid("relocated directory was not returned"));
    }
    Ok(())
}

/// Rename one private leaf onto an absent sibling without replacing it.
fn rename(directory: &File, source: &str, destination: &str) -> io::Result<()> {
    rustix::fs::renameat_with(
        directory,
        source,
        directory,
        destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    Ok(())
}

/// Identity of the directory a leaf names now, or `None` when it is absent.
fn named_identity(directory: &File, name: &str) -> io::Result<Option<DirectoryIdentity>> {
    match openat(directory, name, directory_flags(), Mode::empty()) {
        Ok(handle) => directory_identity_of_unix(&File::from(handle)).map(Some),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(nix_io_error(error)),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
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
/// The leaf is compared with the verified descriptor immediately before the
/// removal, which can only ever remove an empty directory.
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
    validate_leaf(name)?;
    let directory = open_existing_directory_no_follow(parent)?;
    validate_open_private_directory_unix(&directory, parent)?;
    if directory_identity_of_unix(&directory)? != parent_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "removal parent changed",
        ));
    }

    let flags = directory_flags();
    match openat(&directory, name, flags, Mode::empty()) {
        Ok(handle) => {
            let child = File::from(handle);
            MountBoundary::new(&directory)?.validate(&child)?;
            validate_open_private_directory_unix(&child, &parent.join(name))?;
            let child_identity = directory_identity_of_unix(&child)?;
            if child_identity != child_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "removal child changed",
                ));
            }
            #[cfg(test)]
            mutation_probe(MutationStep::ChildVerified);
            if named_identity(&directory, name)? != Some(child_identity) {
                return Err(invalid("removal child changed"));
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

/// Sync the opened private directory only when it matches the recorded identity.
///
/// # Errors
/// Returns an error on redirects, a replacement directory, or an open or sync failure.
pub fn sync_recorded_private_directory(
    parent: &Path,
    expected: DirectoryIdentity,
) -> io::Result<()> {
    let directory = open_existing_directory_no_follow(parent)?;
    validate_open_private_directory_unix(&directory, parent)?;
    if directory_identity_of_unix(&directory)? != expected {
        return Err(invalid("sync directory identity changed"));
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

    struct ProbeGuard;

    impl Drop for ProbeGuard {
        fn drop(&mut self) {
            MUTATION_PROBES.with(|probes| probes.borrow_mut().clear());
        }
    }

    fn probe_at(step: MutationStep, run: impl FnOnce() + 'static) -> ProbeGuard {
        MUTATION_PROBES.with(|probes| probes.borrow_mut().push((step, Box::new(run))));
        ProbeGuard
    }

    /// Replace the verified leaf with another private directory, the way a
    /// writer in the same private namespace would.
    fn replace_leaf(parent: &Path, leaf: &str, replacement: &str, moved: &str) {
        std::fs::rename(parent.join(leaf), parent.join(moved)).unwrap();
        std::fs::rename(parent.join(replacement), parent.join(leaf)).unwrap();
    }

    /// Install a probe that replaces `leaf` with `replacement` at `step`.
    fn replacement_probe(parent: &Path, step: MutationStep, leaf: &'static str) -> ProbeGuard {
        let parent = parent.to_path_buf();
        probe_at(step, move || {
            replace_leaf(&parent, leaf, "replacement", "moved");
        })
    }

    /// Install a probe that moves `arrived` onto `target` once a replacement
    /// has been carried.
    fn arrival_probe(arrived: &Path, target: &Path) -> ProbeGuard {
        let (arrived, target) = (arrived.to_path_buf(), target.to_path_buf());
        probe_at(MutationStep::ReplacementCarried, move || {
            std::fs::rename(&arrived, &target).unwrap();
        })
    }

    #[test]
    fn recorded_directory_sync_refuses_replacement() {
        let scratch = tempfile::tempdir().unwrap();
        let parent = scratch.path().join("parent");
        let retained = scratch.path().join("retained");
        ensure_private_directory(&parent).unwrap();
        let recorded = private_directory_identity(&parent).unwrap();
        sync_recorded_private_directory(&parent, recorded).unwrap();

        std::fs::rename(&parent, &retained).unwrap();
        ensure_private_directory(&parent).unwrap();
        let error = sync_recorded_private_directory(&parent, recorded).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        sync_recorded_private_directory(&retained, recorded).unwrap();
    }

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
    fn recorded_removal_refuses_a_replacement_named_after_verification() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        let child = parent.join("child");
        let replacement = parent.join("replacement");
        ensure_private_directory(&child).unwrap();
        ensure_private_directory(&replacement).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        let child_id = private_directory_identity(&child).unwrap();
        let replacement_id = private_directory_identity(&replacement).unwrap();
        let _probe = replacement_probe(&parent, MutationStep::ChildVerified, "child");
        assert_eq!(
            remove_recorded_empty_private_child(&parent, parent_id, "child", child_id)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            private_directory_identity(&parent.join("child")).unwrap(),
            replacement_id
        );
        assert_eq!(
            private_directory_identity(&parent.join("moved")).unwrap(),
            child_id
        );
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

    #[test]
    fn relocation_refuses_a_replacement_named_after_verification() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        let original = parent.join("original");
        let retired = parent.join("retired");
        let replacement = parent.join("replacement");
        ensure_private_directory(&original).unwrap();
        ensure_private_directory(&replacement).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        let original_id = private_directory_identity(&original).unwrap();
        let replacement_id = private_directory_identity(&replacement).unwrap();
        let _probe = replacement_probe(&parent, MutationStep::ChildVerified, "original");
        // The recheck refuses before any rename, which the undo path cannot.
        let error =
            move_private_child_directory(&parent, parent_id, "original", "retired", original_id)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error.to_string().contains("relocation child changed"),
            "{error}"
        );
        assert!(!retired.exists());
        assert_eq!(
            private_directory_identity(&parent.join("original")).unwrap(),
            replacement_id
        );
        assert_eq!(
            private_directory_identity(&parent.join("moved")).unwrap(),
            original_id
        );
    }

    #[test]
    fn relocation_returns_a_replacement_carried_after_the_leaf_check() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        let original = parent.join("original");
        let retired = parent.join("retired");
        let replacement = parent.join("replacement");
        ensure_private_directory(&original).unwrap();
        ensure_private_directory(&replacement).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        let original_id = private_directory_identity(&original).unwrap();
        let replacement_id = private_directory_identity(&replacement).unwrap();
        let _probe = replacement_probe(&parent, MutationStep::LeafChecked, "original");
        assert_eq!(
            move_private_child_directory(&parent, parent_id, "original", "retired", original_id)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(!retired.exists());
        assert_eq!(
            private_directory_identity(&parent.join("original")).unwrap(),
            replacement_id
        );
        assert_eq!(
            private_directory_identity(&parent.join("moved")).unwrap(),
            original_id
        );
    }

    #[test]
    fn relocation_keeps_a_carried_replacement_when_the_source_is_occupied() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("private");
        let original = parent.join("original");
        let retired = parent.join("retired");
        let replacement = parent.join("replacement");
        let arrived = parent.join("arrived");
        ensure_private_directory(&original).unwrap();
        ensure_private_directory(&replacement).unwrap();
        ensure_private_directory(&arrived).unwrap();
        let parent_id = private_directory_identity(&parent).unwrap();
        let original_id = private_directory_identity(&original).unwrap();
        let replacement_id = private_directory_identity(&replacement).unwrap();
        let arrived_id = private_directory_identity(&arrived).unwrap();
        let _probe = replacement_probe(&parent, MutationStep::LeafChecked, "original");
        let _probe = arrival_probe(&arrived, &original);
        let error =
            move_private_child_directory(&parent, parent_id, "original", "retired", original_id)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .contains("changed before it could be returned"),
            "{error}"
        );
        assert_eq!(
            private_directory_identity(&retired).unwrap(),
            replacement_id
        );
        assert_eq!(private_directory_identity(&original).unwrap(), arrived_id);
        assert_eq!(
            private_directory_identity(&parent.join("moved")).unwrap(),
            original_id
        );
    }
}
