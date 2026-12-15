#[cfg(test)]
use super::StateOwner;
use super::{
    AstridFilesystem, FilesystemEntry, FilesystemError, FilesystemPath, OwnerSubtreeFilesystem,
    STORAGE_FILESYSTEM_MAX_IO_BYTES, StorageFilesystemEntryKindV1, StorageFilesystemOperationV1,
    StorageFilesystemSuccessV1, entry,
};
use astrid_storage::content::{ContentDescriptor, PrincipalContentReadHandle};
use astrid_storage::engine::PrincipalProjectionEngine;
use astrid_storage::storage_model::ObjectId;
use std::io::Read;

pub(super) trait MountedFile {
    fn descriptor(&self) -> ContentDescriptor;
    fn read_range(&self, offset: u64, length: u64) -> Result<Vec<u8>, FilesystemError>;
}

impl<P: Clone + Ord, E: PrincipalProjectionEngine<P>> MountedFile
    for PrincipalContentReadHandle<P, E>
{
    fn descriptor(&self) -> ContentDescriptor {
        PrincipalContentReadHandle::descriptor(self)
    }
    fn read_range(&self, offset: u64, length: u64) -> Result<Vec<u8>, FilesystemError> {
        Ok(PrincipalContentReadHandle::read_range(
            self, offset, length,
        )?)
    }
}

mod range;

pub(super) trait CallbackFilesystem {
    type File: MountedFile;
    fn open_read(&self, path: &FilesystemPath) -> Result<Self::File, FilesystemError>;
    fn stat(&self, path: &FilesystemPath) -> Result<FilesystemEntry, FilesystemError>;
    fn read_dir(&self, path: &FilesystemPath) -> Result<Vec<FilesystemEntry>, FilesystemError>;
    fn read(
        &self,
        path: &FilesystemPath,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FilesystemError>;
    fn write(&self, path: &FilesystemPath, bytes: &[u8]) -> Result<(), FilesystemError>;
    fn try_append(
        &self,
        _path: &FilesystemPath,
        _expected: ContentDescriptor,
        _bytes: &[u8],
    ) -> Result<bool, FilesystemError> {
        Ok(false)
    }
    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<(), FilesystemError>;
    fn create_dir(&self, path: &FilesystemPath) -> Result<(), FilesystemError>;
    fn remove(&self, path: &FilesystemPath) -> Result<(), FilesystemError>;
    fn rename(
        &self,
        from: &FilesystemPath,
        to: &FilesystemPath,
        replace: bool,
    ) -> Result<(), FilesystemError>;
    fn sync(&self) -> Result<(), FilesystemError>;
}

impl<P, E> CallbackFilesystem for AstridFilesystem<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: astrid_storage::engine::PrincipalProjectionEngine<P>,
{
    type File = PrincipalContentReadHandle<P, E>;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::File, FilesystemError> {
        AstridFilesystem::open_read(self, path)
    }

    fn stat(&self, path: &FilesystemPath) -> Result<FilesystemEntry, FilesystemError> {
        AstridFilesystem::stat(self, path)
    }

    fn read_dir(&self, path: &FilesystemPath) -> Result<Vec<FilesystemEntry>, FilesystemError> {
        AstridFilesystem::read_dir(self, path)
    }

    fn read(
        &self,
        path: &FilesystemPath,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FilesystemError> {
        AstridFilesystem::read(self, path, offset, length)
    }

    fn write(&self, path: &FilesystemPath, bytes: &[u8]) -> Result<(), FilesystemError> {
        AstridFilesystem::write(self, path, bytes)
    }

    fn try_append(
        &self,
        path: &FilesystemPath,
        expected: ContentDescriptor,
        bytes: &[u8],
    ) -> Result<bool, FilesystemError> {
        AstridFilesystem::try_append_expected(self, path, expected, bytes)
    }

    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<(), FilesystemError> {
        AstridFilesystem::replace_streaming(self, path, expected, source)
    }

    fn create_dir(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        AstridFilesystem::create_dir(self, path)
    }

    fn remove(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        AstridFilesystem::remove(self, path)
    }

    fn rename(
        &self,
        from: &FilesystemPath,
        to: &FilesystemPath,
        replace: bool,
    ) -> Result<(), FilesystemError> {
        if replace {
            AstridFilesystem::rename_replacing(self, from, to)
        } else {
            AstridFilesystem::rename(self, from, to)
        }
    }

    fn sync(&self) -> Result<(), FilesystemError> {
        AstridFilesystem::sync(self)
    }
}

impl<P, E> CallbackFilesystem for astrid_storage::WorkspaceFilesystem<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: astrid_storage::engine::PrincipalProjectionEngine<P>,
{
    type File = PrincipalContentReadHandle<P, E>;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::File, FilesystemError> {
        self.open_read(path).map_err(map_workspace_error)
    }

    fn stat(&self, path: &FilesystemPath) -> Result<FilesystemEntry, FilesystemError> {
        self.stat(path).map_err(map_workspace_error)
    }

    fn read_dir(&self, path: &FilesystemPath) -> Result<Vec<FilesystemEntry>, FilesystemError> {
        self.read_dir(path).map_err(map_workspace_error)
    }

    fn read(
        &self,
        path: &FilesystemPath,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FilesystemError> {
        self.read(path, offset, length).map_err(map_workspace_error)
    }

    fn write(&self, path: &FilesystemPath, bytes: &[u8]) -> Result<(), FilesystemError> {
        self.write(path, bytes).map_err(map_workspace_error)
    }

    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<(), FilesystemError> {
        self.replace_streaming(path, expected, source)
            .map_err(map_workspace_error)
    }

    fn create_dir(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        self.create_dir(path).map_err(map_workspace_error)
    }

    fn remove(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        self.remove(path).map_err(map_workspace_error)
    }

    fn rename(
        &self,
        from: &FilesystemPath,
        to: &FilesystemPath,
        replace: bool,
    ) -> Result<(), FilesystemError> {
        if replace {
            astrid_storage::WorkspaceFilesystem::rename_replacing(self, from, to)
                .map_err(map_workspace_error)
        } else {
            astrid_storage::WorkspaceFilesystem::rename(self, from, to).map_err(map_workspace_error)
        }
    }

    fn sync(&self) -> Result<(), FilesystemError> {
        astrid_storage::WorkspaceFilesystem::sync(self).map_err(map_workspace_error)
    }
}

impl<P, E> CallbackFilesystem for OwnerSubtreeFilesystem<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: astrid_storage::engine::PrincipalProjectionEngine<P>,
{
    type File = PrincipalContentReadHandle<P, E>;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::File, FilesystemError> {
        OwnerSubtreeFilesystem::open_read(self, path)
    }

    fn stat(&self, path: &FilesystemPath) -> Result<FilesystemEntry, FilesystemError> {
        OwnerSubtreeFilesystem::stat(self, path)
    }

    fn read_dir(&self, path: &FilesystemPath) -> Result<Vec<FilesystemEntry>, FilesystemError> {
        OwnerSubtreeFilesystem::read_dir(self, path)
    }

    fn read(
        &self,
        path: &FilesystemPath,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FilesystemError> {
        OwnerSubtreeFilesystem::read(self, path, offset, length)
    }

    fn write(&self, path: &FilesystemPath, bytes: &[u8]) -> Result<(), FilesystemError> {
        OwnerSubtreeFilesystem::write(self, path, bytes)
    }

    fn try_append(
        &self,
        path: &FilesystemPath,
        expected: ContentDescriptor,
        bytes: &[u8],
    ) -> Result<bool, FilesystemError> {
        OwnerSubtreeFilesystem::try_append_expected(self, path, expected, bytes)
    }

    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<(), FilesystemError> {
        OwnerSubtreeFilesystem::replace_streaming(self, path, expected, source)
    }

    fn create_dir(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        OwnerSubtreeFilesystem::create_dir(self, path)
    }

    fn remove(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        OwnerSubtreeFilesystem::remove(self, path)
    }

    fn rename(
        &self,
        from: &FilesystemPath,
        to: &FilesystemPath,
        replace: bool,
    ) -> Result<(), FilesystemError> {
        if replace {
            OwnerSubtreeFilesystem::rename_replacing(self, from, to)
        } else {
            OwnerSubtreeFilesystem::rename(self, from, to)
        }
    }

    fn sync(&self) -> Result<(), FilesystemError> {
        OwnerSubtreeFilesystem::sync(self)
    }
}

/// Restrict an owner filesystem to one kernel-selected logical subtree.
/// Callback paths remain relative to the subtree root; the caller cannot
/// escape it by selecting a different prefix in an operation.
pub(super) struct PrefixedFilesystem<F> {
    pub(super) inner: F,
    pub(super) prefix: String,
}

impl<F> PrefixedFilesystem<F> {
    fn path(&self, path: &FilesystemPath) -> Result<FilesystemPath, FilesystemError> {
        let full = if path.as_str().is_empty() {
            self.prefix.clone()
        } else {
            format!("{}/{}", self.prefix, path.as_str())
        };
        FilesystemPath::new(full)
    }
}

impl<F: CallbackFilesystem> CallbackFilesystem for PrefixedFilesystem<F> {
    type File = F::File;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::File, FilesystemError> {
        self.inner.open_read(&self.path(path)?)
    }

    fn try_append(
        &self,
        path: &FilesystemPath,
        expected: ContentDescriptor,
        bytes: &[u8],
    ) -> Result<bool, FilesystemError> {
        self.inner.try_append(&self.path(path)?, expected, bytes)
    }
    fn stat(&self, path: &FilesystemPath) -> Result<FilesystemEntry, FilesystemError> {
        self.inner.stat(&self.path(path)?)
    }

    fn read_dir(&self, path: &FilesystemPath) -> Result<Vec<FilesystemEntry>, FilesystemError> {
        self.inner.read_dir(&self.path(path)?)
    }

    fn read(
        &self,
        path: &FilesystemPath,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FilesystemError> {
        self.inner.read(&self.path(path)?, offset, length)
    }

    fn write(&self, path: &FilesystemPath, bytes: &[u8]) -> Result<(), FilesystemError> {
        self.inner.write(&self.path(path)?, bytes)
    }

    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<(), FilesystemError> {
        self.inner
            .replace_streaming(&self.path(path)?, expected, source)
    }

    fn create_dir(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        self.inner.create_dir(&self.path(path)?)
    }

    fn remove(&self, path: &FilesystemPath) -> Result<(), FilesystemError> {
        self.inner.remove(&self.path(path)?)
    }

    fn rename(
        &self,
        from: &FilesystemPath,
        to: &FilesystemPath,
        replace: bool,
    ) -> Result<(), FilesystemError> {
        self.inner
            .rename(&self.path(from)?, &self.path(to)?, replace)
    }

    fn sync(&self) -> Result<(), FilesystemError> {
        self.inner.sync()
    }
}

pub(super) fn execute_blocking(
    filesystem: &impl CallbackFilesystem,
    operation: StorageFilesystemOperationV1,
) -> Result<StorageFilesystemSuccessV1, FilesystemError> {
    match operation {
        StorageFilesystemOperationV1::VolumeInfo => Err(FilesystemError::Staging(
            "volume info requires the hosted backing store".to_owned(),
        )),
        StorageFilesystemOperationV1::Stat { path } => {
            let path = FilesystemPath::new(path)?;
            Ok(StorageFilesystemSuccessV1::Entry(entry(
                &filesystem.stat(&path)?,
            )))
        },
        StorageFilesystemOperationV1::ReadDirectory { path } => {
            let path = FilesystemPath::new(path)?;
            Ok(StorageFilesystemSuccessV1::Entries(
                filesystem.read_dir(&path)?.iter().map(entry).collect(),
            ))
        },
        StorageFilesystemOperationV1::Read {
            path,
            offset,
            length,
        } => {
            if length > STORAGE_FILESYSTEM_MAX_IO_BYTES {
                return Err(FilesystemError::InvalidPath(path));
            }
            let path = FilesystemPath::new(path)?;
            let stat = filesystem.stat(&path)?;
            let available = stat.logical_bytes().saturating_sub(offset);
            let length = length.min(available);
            Ok(StorageFilesystemSuccessV1::Data(
                filesystem.read(&path, offset, length)?,
            ))
        },
        StorageFilesystemOperationV1::Write { path, offset, data } => {
            write_range(filesystem, path, offset, &data)
        },
        StorageFilesystemOperationV1::SetLength { path, length } => {
            if length > i64::MAX as u64 {
                return Err(FilesystemError::InvalidPath(path));
            }
            let path = FilesystemPath::new(path)?;
            let original = filesystem.open_read(&path)?;
            let current_length = original.descriptor().logical_bytes();
            if current_length == length {
                return Ok(StorageFilesystemSuccessV1::Written(length));
            }
            range::replace(filesystem, &path, &original, length, length, &[])?;
            Ok(StorageFilesystemSuccessV1::Written(length))
        },
        StorageFilesystemOperationV1::Create { path, kind } => {
            let path = FilesystemPath::new(path)?;
            match kind {
                StorageFilesystemEntryKindV1::File => {
                    match filesystem.stat(&path) {
                        Ok(_) => return Err(FilesystemError::AlreadyExists(path)),
                        Err(FilesystemError::NotFound(_)) => {},
                        Err(error) => return Err(error),
                    }
                    filesystem.write(&path, &[])?;
                },
                StorageFilesystemEntryKindV1::Directory => filesystem.create_dir(&path)?,
            }
            Ok(StorageFilesystemSuccessV1::Done)
        },
        StorageFilesystemOperationV1::Remove { path } => {
            filesystem.remove(&FilesystemPath::new(path)?)?;
            Ok(StorageFilesystemSuccessV1::Done)
        },
        StorageFilesystemOperationV1::Rename { from, to, replace } => {
            let from = FilesystemPath::new(from)?;
            let to = FilesystemPath::new(to)?;
            filesystem.rename(&from, &to, replace)?;
            Ok(StorageFilesystemSuccessV1::Done)
        },
        StorageFilesystemOperationV1::Sync => {
            filesystem.sync()?;
            Ok(StorageFilesystemSuccessV1::Done)
        },
    }
}

fn write_range(
    filesystem: &impl CallbackFilesystem,
    path: String,
    offset: u64,
    data: &[u8],
) -> Result<StorageFilesystemSuccessV1, FilesystemError> {
    let data_length = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if data_length > STORAGE_FILESYSTEM_MAX_IO_BYTES {
        return Err(FilesystemError::InvalidPath(path));
    }
    let path = FilesystemPath::new(path)?;
    let original = filesystem.open_read(&path)?;
    let descriptor = original.descriptor();
    let current_length = descriptor.logical_bytes();
    if data.is_empty() {
        return Ok(StorageFilesystemSuccessV1::Written(current_length));
    }
    let end_offset = offset
        .checked_add(data_length)
        .ok_or_else(|| FilesystemError::InvalidPath(path.as_str().to_owned()))?;
    if current_length.max(end_offset) > i64::MAX as u64 {
        return Err(FilesystemError::InvalidPath(path.as_str().to_owned()));
    }
    if offset == current_length && filesystem.try_append(&path, descriptor, data)? {
        return Ok(StorageFilesystemSuccessV1::Written(end_offset));
    }
    range::replace(
        filesystem,
        &path,
        &original,
        current_length.max(end_offset),
        offset,
        data,
    )?;
    Ok(StorageFilesystemSuccessV1::Written(
        current_length.max(end_offset),
    ))
}

fn map_workspace_error(error: astrid_storage::WorkspaceBranchError) -> FilesystemError {
    match error {
        astrid_storage::WorkspaceBranchError::Filesystem(error) => error,
        other => FilesystemError::Staging(other.to_string()),
    }
}
