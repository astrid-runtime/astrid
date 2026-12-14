//! Nonblocking Darwin mount-table snapshot in caller-owned storage.

#![allow(unsafe_code)]

use std::{ffi::c_int, io, mem::MaybeUninit};

use nix::libc::{MNT_NOWAIT, getfsstat, statfs};

use super::MountRow;

/// Reads attempted before a mount table that keeps changing size is refused.
const SNAPSHOT_ATTEMPTS: usize = 4;

pub(super) fn mount_rows() -> io::Result<Vec<MountRow>> {
    // A mount that appears between the size query and the enumeration fills
    // the reserved row. Read the table again instead of reporting a boundary
    // from a snapshot the OS could not return in full.
    for _ in 1..SNAPSHOT_ATTEMPTS {
        if let Some(rows) = snapshot()? {
            return observed_rows(rows);
        }
    }
    let rows = snapshot()?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "macOS mount snapshot is empty or kept growing during enumeration",
        )
    })?;
    observed_rows(rows)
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
        .saturating_add(1);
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
    if written == 0 || written >= capacity {
        return Ok(None);
    }
    // SAFETY: the OS reported fewer initialized rows than the reserved capacity.
    unsafe { rows.set_len(written) };
    Ok(Some(rows))
}

fn observed_rows(rows: Vec<MaybeUninit<statfs>>) -> io::Result<Vec<MountRow>> {
    rows.into_iter()
        .map(|entry| {
            // SAFETY: only initialized rows were included in the vector length.
            let entry = unsafe { entry.assume_init() };
            let path = terminated_bytes(&entry.f_mntonname)?;
            if !path.starts_with(b"/") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid macOS mount path",
                ));
            }
            let source = terminated_bytes(&entry.f_mntfromname)?;
            let filesystem = terminated_bytes(&entry.f_fstypename)?;
            Ok(MountRow {
                path,
                #[cfg(test)]
                linux_attachment: None,
                #[cfg(test)]
                fuse_source: None,
                fskit_source: (filesystem == b"astridfs" && source.starts_with(b"/"))
                    .then_some(source),
            })
        })
        .collect()
}

fn terminated_bytes(field: &[std::ffi::c_char]) -> io::Result<Vec<u8>> {
    let end = field.iter().position(|unit| *unit == 0).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "unterminated macOS mount field")
    })?;
    Ok(field[..end]
        .iter()
        .map(|unit| unit.to_ne_bytes()[0])
        .collect())
}
