//! Nonblocking Darwin mount-table snapshot in caller-owned storage.

#![allow(unsafe_code)]

use std::{ffi::c_int, io, mem::MaybeUninit};

use nix::libc::{MNT_NOWAIT, getfsstat, statfs};

pub(super) fn mount_paths() -> io::Result<Vec<Vec<u8>>> {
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "macOS mount snapshot is empty or grew during enumeration",
        ));
    }
    // SAFETY: the OS reported fewer initialized rows than the reserved capacity.
    unsafe { rows.set_len(written) };
    rows.into_iter()
        .map(|entry| {
            // SAFETY: only initialized rows were included in the vector length.
            let entry = unsafe { entry.assume_init() };
            let end = entry
                .f_mntonname
                .iter()
                .position(|unit| *unit == 0)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "unterminated macOS mount path")
                })?;
            let path: Vec<u8> = entry.f_mntonname[..end]
                .iter()
                .map(|unit| unit.to_ne_bytes()[0])
                .collect();
            if !path.starts_with(b"/") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid macOS mount path",
                ));
            }
            Ok(path)
        })
        .collect()
}
