//! Stream replacement bytes without treating the RPC payload ceiling as a file limit.
use super::{
    CallbackFilesystem, FilesystemError, FilesystemPath, Read, STORAGE_FILESYSTEM_MAX_IO_BYTES,
};

#[cfg(test)]
use super::{AstridFilesystem, StateOwner, StorageFilesystemOperationV1, execute_blocking};

pub(super) fn replace(
    filesystem: &impl CallbackFilesystem,
    path: &FilesystemPath,
    old_length: u64,
    new_length: u64,
    offset: u64,
    data: &[u8],
) -> Result<(), FilesystemError> {
    // Gaps are currently materialized, not sparse. Bound generated zeros by the
    // per-callback byte budget: a tiny resize must not hold the shared mutation
    // lock while generating unbounded bytes. This is not a total file-size cap.
    super::super::lease_authority::callback::publish_replacement(
        path,
        (old_length, new_length, offset),
        data,
        STORAGE_FILESYSTEM_MAX_IO_BYTES,
        || FilesystemError::InvalidPath(path.as_str().to_owned()),
        |path, old_length, new_length, offset, data| {
            filesystem.write_streaming(
                path,
                Replacement {
                    filesystem,
                    path,
                    old_length,
                    new_length,
                    offset,
                    data,
                    position: 0,
                },
            )
        },
    )
}

struct Replacement<'a, F> {
    filesystem: &'a F,
    path: &'a FilesystemPath,
    old_length: u64,
    new_length: u64,
    offset: u64,
    data: &'a [u8],
    position: u64,
}

impl<F: CallbackFilesystem> Read for Replacement<'_, F> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        use super::super::lease_authority::callback::{
            ReplacementSpan, advance_replacement_cursor, patch_bytes, read_original_span,
            replacement_span,
        };

        let capacity = output
            .len()
            .min(usize::try_from(STORAGE_FILESYSTEM_MAX_IO_BYTES).unwrap_or(usize::MAX));
        let count = match replacement_span(
            self.old_length,
            self.new_length,
            self.offset,
            self.data.len(),
            self.position,
            capacity,
        ) {
            ReplacementSpan::Done => return Ok(0),
            ReplacementSpan::Patch(start, count) => {
                output[..count].copy_from_slice(patch_bytes(self.data, start, count));
                count
            },
            ReplacementSpan::Original(count) => {
                let bytes = read_original_span(
                    &(self.filesystem, self.path),
                    self.position,
                    count,
                    |(filesystem, path), offset, length| filesystem.read(path, offset, length),
                )
                .map_err(|error| std::io::Error::other(error.to_string()))?
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "original mount file returned a short or oversized span",
                    )
                })?;
                output[..count].copy_from_slice(&bytes);
                count
            },
            ReplacementSpan::Zero(count) => {
                output[..count].fill(0);
                count
            },
        };
        self.position = advance_replacement_cursor(self.position, count, self.new_length)
            .ok_or_else(|| std::io::Error::other("replacement cursor exceeds file extent"))?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_span_requires_the_exact_read_length() {
        use super::super::super::lease_authority::callback::read_original_span;

        for (bytes, expected) in [
            (b"ab".as_slice(), Some(b"ab".to_vec())),
            (b"a".as_slice(), None),
            (b"abc".as_slice(), None),
        ] {
            let result = read_original_span(&bytes, 7, 2, |source, position, length| {
                assert_eq!((position, length), (7, 2));
                Ok::<_, std::io::Error>(source.to_vec())
            });
            assert_eq!(result.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn mounted_materialized_gaps_reject_before_publication() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let store = kernel.principal_store.clone().unwrap();
        let fs = AstridFilesystem::new(
            store.content(),
            StateOwner::Principal(
                kernel
                    .principal_directory
                    .uid_for(&astrid_core::PrincipalId::default())
                    .unwrap(),
            ),
        );
        let path = FilesystemPath::new("gap.bin").unwrap();
        fs.write(&path, b"seed").unwrap();
        assert_gap_refusal_preserves_file(&fs, &path);
        assert_exact_gap_allows_replacement(&fs, &path);
    }

    fn assert_gap_refusal_preserves_file(
        filesystem: &impl CallbackFilesystem,
        path: &FilesystemPath,
    ) {
        for length in [4 + STORAGE_FILESYSTEM_MAX_IO_BYTES + 1, i64::MAX as u64] {
            for operation in [
                StorageFilesystemOperationV1::SetLength {
                    path: path.as_str().into(),
                    length,
                },
                StorageFilesystemOperationV1::Write {
                    path: path.as_str().into(),
                    offset: length,
                    data: vec![1],
                },
            ] {
                assert!(matches!(
                    execute_blocking(filesystem, operation),
                    Err(FilesystemError::InvalidPath(_))
                ));
                assert_eq!(filesystem.stat(path).unwrap().logical_bytes(), 4);
                assert_eq!(filesystem.read(path, 0, 4).unwrap(), b"seed");
            }
        }
    }

    fn assert_exact_gap_allows_replacement(
        filesystem: &impl CallbackFilesystem,
        path: &FilesystemPath,
    ) {
        let offset = 4 + STORAGE_FILESYSTEM_MAX_IO_BYTES;
        execute_blocking(
            filesystem,
            StorageFilesystemOperationV1::Write {
                path: path.as_str().into(),
                offset,
                data: vec![0x7f],
            },
        )
        .unwrap();
        assert_eq!(filesystem.stat(path).unwrap().logical_bytes(), offset + 1);
        assert_eq!(filesystem.read(path, offset - 1, 2).unwrap(), [0, 0x7f]);
        for length in [4, offset, 0] {
            execute_blocking(
                filesystem,
                StorageFilesystemOperationV1::SetLength {
                    path: path.as_str().into(),
                    length,
                },
            )
            .unwrap();
            assert_eq!(filesystem.stat(path).unwrap().logical_bytes(), length);
        }
    }

    fn assert_replacement_byte_cursor(
        filesystem: &impl CallbackFilesystem,
        path: &FilesystemPath,
        old_length: u64,
    ) {
        let mut stream = Replacement {
            filesystem,
            path,
            old_length,
            new_length: 5,
            offset: 1,
            data: b"123",
            position: 0,
        };
        let mut byte = [0];
        for expected in b"s123\0" {
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            assert_eq!(byte[0], *expected);
        }
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    }

    #[tokio::test]
    async fn mounted_large_file_range_writes_resize_and_sync() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let store = kernel.principal_store.clone().unwrap();
        let fs = AstridFilesystem::new(
            store.content(),
            StateOwner::Principal(
                kernel
                    .principal_directory
                    .uid_for(&astrid_core::PrincipalId::default())
                    .unwrap(),
            ),
        );
        let path = FilesystemPath::new("large.bin").unwrap();
        fs.write(&path, b"seed").unwrap();
        let offset = STORAGE_FILESYSTEM_MAX_IO_BYTES + 1;
        execute_blocking(
            &fs,
            StorageFilesystemOperationV1::Write {
                path: path.as_str().into(),
                offset,
                data: b"tail".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(fs.stat(&path).unwrap().logical_bytes(), offset + 4);
        assert_eq!(fs.read(&path, 0, 4).unwrap(), b"seed");
        assert_eq!(fs.read(&path, offset - 1, 5).unwrap(), b"\0tail");
        execute_blocking(
            &fs,
            StorageFilesystemOperationV1::Write {
                path: path.as_str().into(),
                offset: 1,
                data: b"XY".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(fs.read(&path, 0, 4).unwrap(), b"sXYd");
        assert_eq!(fs.read(&path, offset, 4).unwrap(), b"tail");

        assert_replacement_byte_cursor(&fs, &path, offset + 4);
        for length in [offset + 8, offset + 2, 0] {
            execute_blocking(
                &fs,
                StorageFilesystemOperationV1::SetLength {
                    path: path.as_str().into(),
                    length,
                },
            )
            .unwrap();
            assert_eq!(fs.stat(&path).unwrap().logical_bytes(), length);
            if length == offset + 8 {
                assert_eq!(fs.read(&path, offset, 8).unwrap(), b"tail\0\0\0\0");
            }
        }
        execute_blocking(&fs, StorageFilesystemOperationV1::Sync).unwrap();
    }
}
