//! Nonblocking Darwin mount-table snapshot in caller-owned storage.

#![allow(unsafe_code)]

use std::{ffi::c_int, io, mem::MaybeUninit};

use nix::libc::{MNT_NOWAIT, getfsstat, statfs};

use super::super::restart_snapshot::{
    classify_row, complete_count, observe_projected_snapshot, terminated_mount_bytes,
};
use super::MountRow;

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
const RESERVED_ROWS: usize = 2;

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

/// Rows of one complete table read, or `None` when the table changed size.
fn snapshot() -> io::Result<Option<Vec<MaybeUninit<statfs>>>> {
    // SAFETY: a null buffer and zero size request only the row count.
    let count = unsafe { getfsstat(std::ptr::null_mut(), 0, MNT_NOWAIT) };
    if count <= 0 {
        return Err(io::Error::last_os_error());
    }
    let capacity = usize::try_from(count)
        .map_err(io::Error::other)?
        .saturating_add(RESERVED_ROWS);
    let size =
        c_int::try_from(capacity.saturating_mul(size_of::<statfs>())).map_err(io::Error::other)?;
    let mut rows = Vec::<MaybeUninit<statfs>>::new();
    rows.try_reserve_exact(capacity).map_err(io::Error::other)?;
    // SAFETY: the allocated buffer is aligned, writable for size bytes, and
    // kept alive across the call. The OS initializes only the reported rows.
    let written = unsafe { getfsstat(rows.as_mut_ptr().cast(), size, MNT_NOWAIT) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    let written = usize::try_from(written).map_err(io::Error::other)?;
    if !complete_count(written, capacity) {
        return Ok(None);
    }
    // SAFETY: the OS reported fewer initialized rows than the reserved capacity.
    unsafe { rows.set_len(written) };
    Ok(Some(rows))
}

fn decode_row(entry: &MaybeUninit<statfs>) -> io::Result<MountRow> {
    // SAFETY: snapshot includes only rows initialized by getfsstat.
    let entry = unsafe { entry.assume_init_ref() };
    let path = terminated_bytes(&entry.f_mntonname)?;
    let source = terminated_bytes(&entry.f_mntfromname)?;
    let filesystem = terminated_bytes(&entry.f_fstypename)?;
    let fskit = classify_row(&path, &source, &filesystem)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid macOS mount path"))?;
    Ok(MountRow {
        path,
        #[cfg(test)]
        linux_attachment: None,
        #[cfg(test)]
        fuse_source: None,
        fskit_source: fskit.then_some(source),
    })
}

fn terminated_bytes(field: &[std::ffi::c_char]) -> io::Result<Vec<u8>> {
    terminated_mount_bytes(field)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unterminated macOS mount field"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_field_extraction_preserves_high_bytes_and_stops_at_nul() {
        assert_eq!(terminated_bytes(&[47, -1, 0, 90]).unwrap(), [47, 255]);
        assert_eq!(
            terminated_bytes(&[47, -1]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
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
