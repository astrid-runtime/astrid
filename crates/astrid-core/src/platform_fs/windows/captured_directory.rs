//! Captured Windows directory handle used as rename and empty-delete authority.
//!
//! The source parent [`TrustedPathGuard`] is dropped after the directory file is
//! captured. The retained [`File`] is `Send` and remains the owner across await
//! points. This is not a durable MOVE receipt or resume journal.

use super::error::with_context;
use super::io::{open_guarded_child_with_options, rename_guarded_handle};
use super::path::{
    OwnedHandle, TrustedPathGuard, mark_handle_for_deletion,
    open_directory_identity_relative_with_access,
};
use super::prelude::*;
use crate::platform_fs::DirectoryIdentity;
use std::os::windows::io::BorrowedHandle;
use windows_sys::Win32::Foundation::{DuplicateHandle, ERROR_FILE_NOT_FOUND};

/// Windows directory opened with delete access and without delete sharing.
///
/// `open` captures an existing child of a trusted parent. `rename_to` moves that
/// same object into a trusted destination parent without replacing an occupant.
/// `remove_empty` deletes only an empty captured directory through the retained
/// handle. Cloning the directory file duplicates the native object; it does not
/// reopen a path and does not restore pathname authority if ancestors move.
pub struct CapturedDirectory {
    file: File,
    identity: DirectoryIdentity,
    parent: File,
    name: OsString,
}

impl CapturedDirectory {
    /// Capture an existing directory as rename and empty-delete authority.
    ///
    /// The path must have a parent and a file name. The parent is captured as a
    /// [`TrustedPathGuard`] only long enough to open the child with `DELETE` and
    /// `FILE_LIST_DIRECTORY` while denying `FILE_SHARE_DELETE`. Identity is the
    /// 128-bit `FileIdInfo` of that handle. Failure leaves the source tree
    /// uncaptured.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is missing a parent or name, the parent
    /// cannot be captured, the child cannot be opened as a directory, or
    /// `FileIdInfo` cannot be queried.
    pub fn open(path: &Path) -> io::Result<Self> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "captured Windows directory has no parent: {}",
                    path.display()
                ),
            )
        })?;
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("captured Windows directory has no name: {}", path.display()),
            )
        })?;
        let source_parent = TrustedPathGuard::capture(parent).map_err(|error| {
            with_context(error, format!("capture parent of {}", path.display()))
        })?;
        Self::open_relative(&source_parent, name)
            .map_err(|error| {
                with_context(error, format!("open captured directory {}", path.display()))
            })?
            .ok_or_else(|| {
                with_context(
                    io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND.cast_signed()),
                    format!("open captured directory {}", path.display()),
                )
            })
    }

    /// Open a retired directory beneath its exact private parent. An absent
    /// retired name is reported only after proving the original name absent
    /// through the same retained parent.
    ///
    /// # Errors
    /// Returns an error on a different parent, an occupied original name,
    /// an unsafe retired entry, or any failure other than name absence.
    pub fn open_retired(
        parent: &Path,
        expected_parent: DirectoryIdentity,
        original: &OsStr,
        retired: &OsStr,
    ) -> io::Result<Option<Self>> {
        let guard = TrustedPathGuard::capture(parent)?;
        guard.verify_contract(super::path::BoundaryContract::ExactPrivateDirectory)?;
        if guarded_directory_identity(&guard)? != expected_parent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "captured reclaim parent identity changed",
            ));
        }
        let original = super::directory_capability::validate_relative_component(original)?;
        let retired = super::directory_capability::validate_relative_component(retired)?;
        require_absent_child(guard.authority_handle(), original)?;
        Self::open_relative(&guard, retired)
    }

    fn open_relative(parent: &TrustedPathGuard, name: &OsStr) -> io::Result<Option<Self>> {
        let handle = match open_directory_identity_relative_with_access(
            parent.authority_handle(),
            name,
            true,
            DELETE | FILE_LIST_DIRECTORY,
        ) {
            Ok((handle, _)) => handle,
            Err(error) if child_name_absent(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let parent = duplicate_directory_handle(parent.authority_handle())?;
        let file = into_std_file(handle);
        let identity = query_directory_identity(&file)?;
        Ok(Some(Self {
            file,
            identity,
            parent,
            name: name.to_os_string(),
        }))
    }

    /// Duplicate the captured native directory object.
    ///
    /// The returned file duplicates the same object with only
    /// `FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE`. It cannot
    /// rename or delete the captured directory. It is not a second pathname
    /// open and remains bound to the object if ancestors later move.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle cannot be duplicated.
    pub fn try_clone_directory_file(&self) -> io::Result<File> {
        let mut duplicate = null_mut();
        // SAFETY: the source File and current process handles remain live.
        // The output is a new, non-inheritable handle with traversal rights;
        // omitting DUPLICATE_SAME_ACCESS excludes the owner's DELETE authority.
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.file.as_raw_handle().cast(),
                GetCurrentProcess(),
                &raw mut duplicate,
                FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                0,
            )
        } == 0
        {
            return Err(with_context(
                io::Error::last_os_error(),
                "duplicate captured directory",
            ));
        }
        // SAFETY: successful DuplicateHandle creates one owned handle. No
        // other owner is constructed for it, and File closes it exactly once.
        Ok(unsafe { File::from_raw_handle(duplicate.cast()) })
    }

    /// Validate a legacy tree while retaining this directory's deletion fence.
    ///
    /// Reuses the ordinary redirect, ACL, regular-entry and filesystem-boundary
    /// checks. Path guards reuse this native object only after matching its full
    /// identity; they never reopen its name with incompatible delete sharing.
    ///
    /// # Errors
    /// Returns an error on replacement, unsafe access, redirects or invalid entries.
    pub fn validate_legacy_source_tree(&self, path: &Path) -> io::Result<()> {
        crate::dirs::validate_captured_legacy_source_tree(path, &|entry| {
            super::path::verify_captured_no_redirects(entry, path, &self.file)
        })
    }

    /// Return the captured 128-bit directory identity.
    #[must_use]
    pub fn identity(&self) -> DirectoryIdentity {
        self.identity
    }

    /// Open a paired NTFS flush capability for mutating captured trees.
    ///
    /// Uses the retained parent handle + component with this directory file as
    /// authority (`open_flush_relative_bound_to_authority`). Does not ambient-open
    /// the path and does not escalate routine readonly clones.
    pub fn open_paired_flush(
        &self,
    ) -> io::Result<super::directory_capability::DirectoryFlushCapability> {
        use std::os::windows::io::AsHandle as _;
        super::directory_capability::open_directory_flush_relative(
            self.parent.as_handle(),
            &self.name,
            self.file.as_handle(),
        )
    }

    /// Move the captured directory into `destination` without replacement.
    ///
    /// The destination parent is captured for the native call and retained
    /// for the eventual handle-relative removal check. The destination must be
    /// a direct child of that parent. The source file remains open through return. This does not establish a durable MOVE
    /// receipt.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination has no parent, the parent cannot be
    /// captured, the destination is not a direct child, or the no-replace rename
    /// fails. Failure leaves the captured source unmoved.
    pub fn rename_to(&mut self, destination: &Path) -> io::Result<()> {
        let parent = destination.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "captured rename destination has no parent: {}",
                    destination.display()
                ),
            )
        })?;
        let destination_parent = TrustedPathGuard::capture(parent).map_err(|error| {
            with_context(
                error,
                format!("capture destination parent of {}", destination.display()),
            )
        })?;
        let parent = duplicate_directory_handle(destination_parent.authority_handle())?;
        let name = destination
            .file_name()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "captured destination has no name",
                )
            })?
            .to_os_string();
        rename_guarded_handle(&self.file, &destination_parent, destination, false)?;
        self.parent = parent;
        self.name = name;
        Ok(())
    }

    /// Delete the captured directory if it is empty, consuming the handle.
    ///
    /// Uses classic `FileDispositionInformation` so a nonempty directory is
    /// refused and POSIX unlink-while-open is not applied. Callers must empty
    /// contents through a cloned directory file and drop that clone first. This
    /// does not recurse. Success also requires proving the child name absent
    /// through the retained parent. An outstanding duplicate may delay actual
    /// deletion: that returns an error, never completed retirement. Because
    /// `self` is consumed, errors still close the captured handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory is not empty or the delete disposition
    /// is refused.
    pub fn remove_empty(self) -> io::Result<()> {
        let Self {
            file, parent, name, ..
        } = self;
        remove_empty_relative(file, &parent, &name)
    }

    /// Compare the entry names through the captured private directory handle.
    ///
    /// # Errors
    /// Returns an error on a non-private root or failed native enumeration.
    pub fn private_inventory_matches(&self, names: &[&str]) -> io::Result<bool> {
        super::acl::validate_private_acl_handle(
            self.file.as_raw_handle().cast(),
            true,
            "captured directory",
        )?;
        super::retirement_support::directory_names_match(&self.file, names)
    }

    /// Remove an empty direct child only if it has the recorded native identity.
    /// A missing name is accepted for retry. The retained root and child handles
    /// deny delete sharing while the name and identity are checked.
    /// # Errors
    /// Returns an error on replacement, redirects, unsafe ACLs, nonempty
    /// directories, or a native error other than a missing child name.
    pub fn remove_recorded_empty_child(
        &self,
        name: &OsStr,
        expected: DirectoryIdentity,
    ) -> io::Result<()> {
        let name = super::directory_capability::validate_relative_component(name)?;
        super::acl::validate_private_acl_handle(
            self.file.as_raw_handle().cast(),
            true,
            "reclaim root",
        )?;
        let handle = match open_directory_identity_relative_with_access(
            self.file.as_raw_handle().cast(),
            name,
            true,
            DELETE | FILE_LIST_DIRECTORY,
        ) {
            Ok((handle, _)) => handle,
            Err(error) if child_name_absent(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        super::acl::validate_private_acl_handle(handle.0, true, "reclaim mountpoint")?;
        let child = into_std_file(handle);
        if query_directory_identity(&child)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim mountpoint identity changed",
            ));
        }
        remove_empty_relative(child, &self.file, name)
    }
    /// Remove a direct private file only if its contents match the recorded bytes.
    /// A missing name is accepted for retry.
    ///
    /// # Errors
    /// Returns an error on a content mismatch, a redirect, an unsafe ACL, or
    /// when removal cannot be proven through the captured directory.
    pub fn remove_matching_private_file(&self, name: &OsStr, expected: &[u8]) -> io::Result<()> {
        let parent = self.file.as_raw_handle().cast();
        remove_matching_private_child(parent, name, expected)
    }

    /// Remove a matching private file under the recorded, captured parent.
    ///
    /// # Errors
    /// Returns an error if the parent changed or the file fails exact private
    /// byte comparison or disposition. Only a missing leaf permits retry.
    pub fn remove_matching_private_file_under(
        parent: &Path,
        expected_parent: DirectoryIdentity,
        name: &OsStr,
        expected: &[u8],
    ) -> io::Result<()> {
        let guard = TrustedPathGuard::capture(parent)?;
        guard.verify_contract(super::path::BoundaryContract::ExactPrivateDirectory)?;
        if guarded_directory_identity(&guard)? != expected_parent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "captured reclaim parent identity changed",
            ));
        }
        remove_matching_private_child(guard.authority_handle(), name, expected)
    }
}

fn remove_matching_private_child(parent: HANDLE, name: &OsStr, expected: &[u8]) -> io::Result<()> {
    let name = super::directory_capability::validate_relative_component(name)?;
    super::acl::validate_private_acl_handle(parent, true, "reclaim parent")?;
    let handle = match open_guarded_child_with_options(
        parent,
        name,
        DELETE | GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ,
        FILE_OPEN,
    ) {
        Ok(handle) => handle,
        Err(error) if child_name_absent(&error) => return Ok(()),
        Err(error) => return Err(error),
    };
    super::acl::validate_private_acl_handle(handle.0, false, "reclaim receipt")?;
    // The same handle denies write and delete sharing from comparison
    // through disposition, so replacement cannot change the deletion target.
    let mut file = into_std_file(handle);
    if crate::platform_fs::read_private_bounded(&mut file, expected.len() as u64)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim receipt contents changed",
        ));
    }
    mark_handle_for_deletion(file.as_raw_handle().cast())?;
    drop(file);
    match open_guarded_child_with_options(
        parent,
        name,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
    ) {
        Err(error) if child_name_absent(&error) => Ok(()),
        Err(error) => Err(with_context(error, "reclaim receipt removal not proven")),
        Ok(_) => Err(io::Error::other(
            "reclaim receipt name still exists after removal",
        )),
    }
}

fn require_absent_child(parent: HANDLE, name: &OsStr) -> io::Result<()> {
    match open_directory_identity_relative_with_access(parent, name, false, 0) {
        Err(error) if child_name_absent(&error) => Ok(()),
        Err(error) => Err(with_context(error, "child name absence not proven")),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "child name exists",
        )),
    }
}

fn remove_empty_relative(file: File, parent: &File, name: &OsStr) -> io::Result<()> {
    delete_empty_directory(&file)?;
    drop(file);
    // A duplicate can leave the directory delete-pending. Only an actual
    // missing name under the retained parent proves namespace removal.
    match open_directory_identity_relative_with_access(
        parent.as_raw_handle().cast(),
        name,
        false,
        0,
    ) {
        Err(error) if child_name_absent(&error) => Ok(()),
        Err(error) => Err(with_context(error, "captured directory removal not proven")),
        Ok(_) => Err(io::Error::other(
            "captured directory name still exists after removal",
        )),
    }
}

pub(super) fn child_name_absent(error: &io::Error) -> bool {
    // A retained parent and one relative child need an actual missing name.
    // Rust also classifies invalid drives/network paths as NotFound; those
    // failures cannot prove that the captured entry has been removed.
    error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.cast_signed())
}

pub(in crate::platform_fs) fn observe_private_child_directory(
    parent: &Path,
    parent_identity: DirectoryIdentity,
    name: &str,
    child_identity: DirectoryIdentity,
) -> io::Result<bool> {
    inspect_private_child_directory(parent, parent_identity, name, 0, |child| {
        Ok(query_directory_identity(child)? == child_identity)
    })
}

pub(in crate::platform_fs) fn observe_empty_private_child_directory(
    parent: &Path,
    parent_identity: DirectoryIdentity,
    name: &str,
    child_identity: DirectoryIdentity,
) -> io::Result<bool> {
    inspect_private_child_directory(
        parent,
        parent_identity,
        name,
        FILE_LIST_DIRECTORY,
        |child| {
            if query_directory_identity(child)? != child_identity {
                return Ok(false);
            }
            super::retirement_support::directory_names_match(child, &[])
        },
    )
}

fn inspect_private_child_directory(
    parent: &Path,
    parent_identity: DirectoryIdentity,
    name: &str,
    access: u32,
    inspect: impl FnOnce(&File) -> io::Result<bool>,
) -> io::Result<bool> {
    let leaf = super::directory_capability::validate_relative_component(OsStr::new(name))?;
    let guard = TrustedPathGuard::capture(parent)?;
    guard.verify_contract(super::path::BoundaryContract::ExactPrivateDirectory)?;
    if guarded_directory_identity(&guard)? != parent_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private parent identity changed",
        ));
    }
    let (handle, _) =
        open_directory_identity_relative_with_access(guard.authority_handle(), leaf, true, access)?;
    super::acl::validate_private_acl_handle(
        handle.0,
        true,
        &parent.join(name).display().to_string(),
    )?;
    let child = into_std_file(handle);
    let observed = inspect(&child)?;
    guard.verify_contract(super::path::BoundaryContract::ExactPrivateDirectory)?;
    Ok(observed)
}

pub(in crate::platform_fs) fn observe_private_directory_inventory(
    path: &Path,
    expected_identity: DirectoryIdentity,
    names: &[&str],
) -> io::Result<bool> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("private directory has no parent"))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| io::Error::other("private directory has no name"))?;
    let guard = TrustedPathGuard::capture(parent)?;
    let leaf = super::directory_capability::validate_relative_component(leaf)?;
    let (handle, _) = open_directory_identity_relative_with_access(
        guard.authority_handle(),
        leaf,
        true,
        FILE_LIST_DIRECTORY,
    )?;
    super::acl::validate_private_acl_handle(handle.0, true, &path.display().to_string())?;
    let directory = into_std_file(handle);
    if query_directory_identity(&directory)? != expected_identity {
        return Ok(false);
    }
    super::retirement_support::directory_names_match(&directory, names)
}

pub(in crate::platform_fs) fn private_directory_identity(
    path: &Path,
) -> io::Result<DirectoryIdentity> {
    let guard = TrustedPathGuard::capture(path)?;
    guard.verify_contract(super::path::BoundaryContract::ExactPrivateDirectory)?;
    guarded_directory_identity(&guard)
}

pub(super) fn guarded_directory_identity(
    guard: &TrustedPathGuard,
) -> io::Result<DirectoryIdentity> {
    query_directory_identity(&duplicate_directory_handle(guard.authority_handle())?)
}

fn duplicate_directory_handle(handle: HANDLE) -> io::Result<File> {
    // SAFETY: the caller retains its TrustedPathGuard through this duplication.
    // The borrowed view does not take ownership; try_clone_to_owned duplicates
    // the same native file object and File owns that duplicate exactly once.
    let borrowed = unsafe { BorrowedHandle::borrow_raw(handle.cast()) };
    borrowed.try_clone_to_owned().map(File::from)
}

pub(super) fn query_directory_identity(file: &impl AsRawHandle) -> io::Result<DirectoryIdentity> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `file` owns a live handle and `info` is a valid output buffer.
    let succeeded = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle().cast(),
            FileIdInfo,
            (&raw mut info).cast(),
            u32::try_from(size_of::<FILE_ID_INFO>()).expect("FILE_ID_INFO fits in u32"),
        )
    };
    if succeeded == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(DirectoryIdentity::from_windows_file_id(
        info.VolumeSerialNumber,
        info.FileId.Identifier,
    ))
}

fn into_std_file(handle: OwnedHandle) -> File {
    let raw = handle.0;
    std::mem::forget(handle);
    // SAFETY: ownership transfers from OwnedHandle exactly once.
    unsafe { File::from_raw_handle(raw.cast()) }
}

fn delete_empty_directory(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the captured directory file holds DELETE access, and the
    // disposition and status buffers remain live for the native call.
    let result = unsafe {
        NtSetInformationFile(
            file.as_raw_handle().cast(),
            &raw mut status,
            (&raw const disposition).cast(),
            u32::try_from(size_of::<FILE_DISPOSITION_INFORMATION>())
                .expect("FILE_DISPOSITION_INFORMATION fits in u32"),
            FileDispositionInformation,
        )
    };
    if result < 0 {
        // SAFETY: conversion is defined for the NTSTATUS returned by the call.
        let code = unsafe { RtlNtStatusToDosError(result) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    Ok(())
}
