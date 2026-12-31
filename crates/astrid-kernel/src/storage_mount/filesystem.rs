#[cfg(test)]
use super::StateOwner;
use super::{
    AstridFilesystem, FilesystemEntry, FilesystemError, FilesystemPath, OwnerSubtreeFilesystem,
    STORAGE_FILESYSTEM_MAX_IO_BYTES, StorageFilesystemEntryKindV1, StorageFilesystemOperationV1,
    StorageFilesystemSuccessV1, entry,
};
use astrid_storage::storage_model::{ObjectId, RootState};
use std::io::Read;

mod range;

pub(super) trait MountedReadSource {
    fn object(&self) -> ObjectId;
    fn logical_bytes(&self) -> u64;
    fn read_range(&self, offset: u64, length: u64) -> Result<Vec<u8>, FilesystemError>;
}

impl<P, E> MountedReadSource for astrid_storage::PrincipalContentReadHandle<P, E>
where
    P: Clone + Ord,
    E: astrid_storage::engine::PrincipalProjectionEngine<P>,
{
    fn object(&self) -> ObjectId {
        self.descriptor().file()
    }

    fn logical_bytes(&self) -> u64 {
        self.descriptor().logical_bytes()
    }

    fn read_range(&self, offset: u64, length: u64) -> Result<Vec<u8>, FilesystemError> {
        Ok(astrid_storage::PrincipalContentReadHandle::read_range(
            self, offset, length,
        )?)
    }
}

pub(super) trait CallbackFilesystem {
    type ReadSource: MountedReadSource;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::ReadSource, FilesystemError>;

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
        _expected: ObjectId,
        _expected_length: u64,
        _bytes: &[u8],
    ) -> Result<Option<RootState>, FilesystemError> {
        Ok(None)
    }
    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<RootState, FilesystemError>;
    fn replace_streaming_with_journal_offset(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<(RootState, Option<u64>), FilesystemError> {
        self.replace_streaming(path, expected, source)
            .map(|root| (root, None))
    }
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
    type ReadSource = astrid_storage::PrincipalContentReadHandle<P, E>;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::ReadSource, FilesystemError> {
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
        expected: ObjectId,
        expected_length: u64,
        bytes: &[u8],
    ) -> Result<Option<RootState>, FilesystemError> {
        AstridFilesystem::try_append_held(self, path, expected, expected_length, bytes)
    }

    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<RootState, FilesystemError> {
        AstridFilesystem::replace_streaming(self, path, expected, source)
    }

    fn replace_streaming_with_journal_offset(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<(RootState, Option<u64>), FilesystemError> {
        AstridFilesystem::replace_streaming_with_journal_offset(self, path, expected, source)
            .map(|(published, offset)| (published.principal_root(), offset))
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
    type ReadSource = astrid_storage::PrincipalContentReadHandle<P, E>;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::ReadSource, FilesystemError> {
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
    ) -> Result<RootState, FilesystemError> {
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
    type ReadSource = astrid_storage::PrincipalContentReadHandle<P, E>;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::ReadSource, FilesystemError> {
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
        expected: ObjectId,
        expected_length: u64,
        bytes: &[u8],
    ) -> Result<Option<RootState>, FilesystemError> {
        OwnerSubtreeFilesystem::try_append_held(self, path, expected, expected_length, bytes)
    }

    fn replace_streaming(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        source: impl Read,
    ) -> Result<RootState, FilesystemError> {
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
    inner: F,
    prefix: FilesystemPath,
}

impl<F> PrefixedFilesystem<F> {
    pub(super) fn principal_home(inner: F) -> Self {
        Self {
            inner,
            prefix: FilesystemPath::new(super::Subtree::PrincipalHome.prefix())
                .expect("canonical principal home prefix"),
        }
    }

    fn path(&self, path: &FilesystemPath) -> Result<FilesystemPath, FilesystemError> {
        self.prefix.join(path.as_str())
    }
}

impl<F: CallbackFilesystem> CallbackFilesystem for PrefixedFilesystem<F> {
    type ReadSource = F::ReadSource;

    fn open_read(&self, path: &FilesystemPath) -> Result<Self::ReadSource, FilesystemError> {
        self.inner.open_read(&self.path(path)?)
    }

    fn try_append(
        &self,
        path: &FilesystemPath,
        expected: ObjectId,
        expected_length: u64,
        bytes: &[u8],
    ) -> Result<Option<RootState>, FilesystemError> {
        self.inner
            .try_append(&self.path(path)?, expected, expected_length, bytes)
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
    ) -> Result<RootState, FilesystemError> {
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
    execute_blocking_with_write_receipt(filesystem, operation, |_, _| {})
}

pub(super) fn execute_blocking_with_write_receipt(
    filesystem: &impl CallbackFilesystem,
    operation: StorageFilesystemOperationV1,
    observe_write: impl FnOnce(RootState, Option<u64>),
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
            super::lease_authority::callback::read_selected(
                &path,
                offset,
                length,
                |path| filesystem.stat(path).map(|entry| entry.logical_bytes()),
                |path, offset, length| filesystem.read(path, offset, length),
            )
            .map(StorageFilesystemSuccessV1::Data)
        },
        StorageFilesystemOperationV1::Write { path, offset, data } => {
            write_range(filesystem, path, offset, &data, observe_write)
        },
        StorageFilesystemOperationV1::SetLength { path, length } => {
            if length > i64::MAX as u64 {
                return Err(FilesystemError::InvalidPath(path));
            }
            let path = FilesystemPath::new(path)?;
            let original = filesystem.open_read(&path)?;
            let current_length = original.logical_bytes();
            if current_length == length {
                return Ok(StorageFilesystemSuccessV1::Written(length));
            }
            super::lease_authority::callback::acknowledge_write(
                range::replace(filesystem, &path, &original, length, length, &[]),
                length,
                |_, length| StorageFilesystemSuccessV1::Written(length),
            )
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
    observe_write: impl FnOnce(RootState, Option<u64>),
) -> Result<StorageFilesystemSuccessV1, FilesystemError> {
    let data_length = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if data_length > STORAGE_FILESYSTEM_MAX_IO_BYTES {
        return Err(FilesystemError::InvalidPath(path));
    }
    let path = FilesystemPath::new(path)?;
    let original = filesystem.open_read(&path)?;
    let current_length = original.logical_bytes();
    if data.is_empty() {
        return Ok(StorageFilesystemSuccessV1::Written(current_length));
    }
    let (end_offset, updated_length) =
        super::lease_authority::callback::write_extent(current_length, offset, data_length)
            .ok_or_else(|| FilesystemError::InvalidPath(path.as_str().to_owned()))?;
    if offset == current_length
        && let Some(reply) = super::lease_authority::callback::acknowledge_append(
            filesystem.try_append(&path, original.object(), current_length, data),
            end_offset,
            |_, length| StorageFilesystemSuccessV1::Written(length),
        )?
    {
        return Ok(reply);
    }
    super::lease_authority::callback::acknowledge_write(
        range::replace(filesystem, &path, &original, updated_length, offset, data),
        updated_length,
        |(root, journal_offset), length| {
            observe_write(root, journal_offset);
            StorageFilesystemSuccessV1::Written(length)
        },
    )
}

fn map_workspace_error(error: astrid_storage::WorkspaceBranchError) -> FilesystemError {
    match error {
        astrid_storage::WorkspaceBranchError::Filesystem(error) => error,
        other => FilesystemError::Staging(other.to_string()),
    }
}
