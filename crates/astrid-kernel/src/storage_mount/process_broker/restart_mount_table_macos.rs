//! Nonblocking Darwin mount-table snapshot in caller-owned storage.

#![allow(unsafe_code)]

use std::{io, mem::MaybeUninit};

use nix::libc::{MNT_NOWAIT, getfsstat, statfs};

use super::super::restart_snapshot::{
    MountRowError, decode_darwin_mount_row, observe_projected_snapshot, read_darwin_snapshot,
};
use super::MountRow;

pub(super) fn mount_rows() -> io::Result<Vec<MountRow>> {
    // A full buffer can be a truncated table. Retry the native observation
    // before exposing rows as evidence to restart recovery.
    observe_projected_snapshot(
        |_| snapshot(),
        decode_row,
        || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "macOS mount snapshot is empty or kept growing during enumeration",
            )
        },
    )
}

/// Rows reserved beyond the count reported before a read.
///
/// A read that runs out of buffer reports exactly the buffer's capacity, so
/// only a count that reaches the capacity can hide a mount. With `MNT_NOWAIT`
/// the kernel skips a mount without reporting an error only once its unmount
/// has completed, and it does not refresh mount statistics on that flag, so
/// a busy filesystem cannot be omitted. Every other mount the read reaches
/// is written, so a count below the capacity is a complete read of the table
/// it walked: the buffer cut nothing. A count that reaches the capacity means
/// the table grew to fill the reserve, and the table is read again.
///
/// Rows of one complete table read, or `None` when the table changed size.
fn snapshot() -> io::Result<Option<Vec<MaybeUninit<statfs>>>> {
    // SAFETY: a null buffer and zero size request only the row count.
    let count = unsafe { getfsstat(std::ptr::null_mut(), 0, MNT_NOWAIT) };
    if count <= 0 {
        return Err(io::Error::last_os_error());
    }
    read_darwin_snapshot(
        count,
        size_of::<statfs>(),
        |capacity, size| {
            let mut rows = Vec::<MaybeUninit<statfs>>::new();
            rows.try_reserve_exact(capacity).map_err(io::Error::other)?;
            // SAFETY: the checked caller derives size from capacity and statfs.
            // The allocation is aligned and lives across the native write.
            let written = unsafe { getfsstat(rows.as_mut_ptr().cast(), size, MNT_NOWAIT) };
            if written < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((rows, written))
        },
        |mut rows, written| {
            // SAFETY: the checked caller passes the exact native count only
            // when it is positive and strictly below the reserved capacity.
            unsafe { rows.set_len(written) };
            rows
        },
        || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "macOS mount snapshot size is out of range",
            )
        },
    )
}

fn decode_row(entry: &MaybeUninit<statfs>) -> io::Result<MountRow> {
    // SAFETY: snapshot includes only rows initialized by getfsstat.
    let entry = unsafe { entry.assume_init_ref() };
    decode_darwin_mount_row(
        &entry.f_mntonname,
        &entry.f_mntfromname,
        &entry.f_fstypename,
    )
    .map_err(|error| {
        let message = match error {
            MountRowError::UnterminatedField => "unterminated macOS mount field",
            MountRowError::InvalidPath => "invalid macOS mount path",
        };
        io::Error::new(io::ErrorKind::InvalidData, message)
    })
}

#[cfg(test)]
mod tests {
    use super::super::super::restart_snapshot::{accepted_native_rows, darwin_snapshot_buffer};
    use super::*;

    #[test]
    fn native_reservation_and_byte_count_describe_the_same_buffer() {
        assert_eq!(darwin_snapshot_buffer(3, 8), Some((5, 40)));
        assert_eq!(darwin_snapshot_buffer(0, 8), None);
        assert_eq!(darwin_snapshot_buffer(-1, 8), None);
        assert_eq!(darwin_snapshot_buffer(3, 0), None);
        assert_eq!(darwin_snapshot_buffer(3, usize::MAX), None);
        assert_eq!(darwin_snapshot_buffer(i32::MAX, 1), None);
    }

    #[test]
    fn only_the_exact_fitting_native_prefix_is_admitted() {
        for (reported, capacity, expected) in [
            (-1, 4, None),
            (0, 4, None),
            (1, 4, Some(1)),
            (3, 4, Some(3)),
            (4, 4, None),
            (5, 4, None),
            (i32::MAX, 4, None),
        ] {
            assert_eq!(accepted_native_rows(reported, capacity), expected);
        }
    }

    #[test]
    fn read_admits_only_the_exact_prefix_of_the_buffer_returned_by_native_read() {
        let observe = |count| {
            read_darwin_snapshot(
                3,
                8,
                |capacity, size| {
                    assert_eq!((capacity, size), (5, 40));
                    Ok(([10, 11, 12, 13, 14], count))
                },
                |buffer, len| buffer[..len].to_vec(),
                || io::Error::from(io::ErrorKind::InvalidData),
            )
            .unwrap()
        };
        assert_eq!(observe(3).as_deref(), Some(&[10, 11, 12][..]));
        assert_eq!(observe(5), None);
    }

    #[test]
    fn raw_darwin_fields_bind_the_recovery_row() {
        // SAFETY: statfs consists of integer fields and fixed-size integer arrays.
        let mut entry: statfs = unsafe { std::mem::zeroed() };
        entry.f_mntonname[..4].copy_from_slice(&[47, -1, 0, 90]);
        entry.f_mntfromname[..3].copy_from_slice(&[47, 82, 0]);
        entry.f_fstypename[..8].copy_from_slice(&[97, 115, 116, 114, 105, 100, 102, 115]);
        let row = decode_row(&MaybeUninit::new(entry)).unwrap();
        assert_eq!(row.path, [47, 255]);
        assert_eq!(row.fskit_source.as_deref(), Some(b"/R".as_slice()));

        entry.f_mntfromname.fill(-1);
        let error = decode_row(&MaybeUninit::new(entry)).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "unterminated macOS mount field");
    }

    #[test]
    fn native_snapshot_read_error_is_preserved_without_retry() {
        let read = |attempt| -> io::Result<Option<Vec<MaybeUninit<statfs>>>> {
            match attempt {
                0 => Ok(None),
                1 => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                _ => panic!("snapshot read retried after a native read error"),
            }
        };
        let error = observe_projected_snapshot(read, decode_row, || io::Error::other("incomplete"))
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn malformed_native_row_withholds_the_snapshot() {
        let read = |attempt| {
            // SAFETY: statfs consists of integer fields and fixed-size integer arrays.
            let mut first: statfs = unsafe { std::mem::zeroed() };
            // The zeroed path field is terminated but lacks the required root slash.
            let invalid = first;
            first.f_mntonname[0] = b'/'.cast_signed();
            Ok((attempt == 1).then(|| vec![MaybeUninit::new(first), MaybeUninit::new(invalid)]))
        };
        let error = observe_projected_snapshot(read, decode_row, || io::Error::other("incomplete"))
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
