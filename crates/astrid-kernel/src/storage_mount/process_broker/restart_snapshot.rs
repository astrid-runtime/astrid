//! Admit only a complete, bounded mount-table observation for restart recovery.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
use super::restart_mount_lookup::MountRow;
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
use super::restart_identity::record_bytes_equal;
#[cfg(verus_keep_ghost)]
use crate::process_restart_identity::record_bytes_equal;

verus! {

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) const SNAPSHOT_ATTEMPTS: u8 = 4;

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn complete_count(written: usize, capacity: usize) -> (complete: bool)
    ensures complete == (0 < written && written < capacity),
{
    written != 0 && written < capacity
}

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) const DARWIN_RESERVED_ROWS: usize = 2;

/// Derive the reservation and C byte count from the same native row size.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn darwin_snapshot_buffer(reported: i32, row_size: usize)
    -> (out: Option<(usize, i32)>)
    ensures out matches Some((rows, bytes)) ==>
        reported > 0 && row_size > 0
        && rows as int == reported as int + DARWIN_RESERVED_ROWS as int
        && bytes as int == rows as int * row_size as int && bytes > 0,
{
    if reported <= 0 || row_size == 0 {
        return None;
    }
    #[expect(clippy::cast_sign_loss, reason = "the positive count check precedes conversion")]
    let initial = reported as usize;
    let rows = initial.checked_add(DARWIN_RESERVED_ROWS)?;
    let bytes = rows.checked_mul(row_size)?;
    if bytes == 0 || bytes > i32::MAX as usize {
        return None;
    }
    #[expect(clippy::cast_possible_truncation, clippy::cast_possible_wrap, reason = "the C signed size bound is checked")]
    let native_bytes = bytes as i32;
    Some((rows, native_bytes))
}

/// Admit only the exact nonempty native prefix that fits below the supplied capacity.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn accepted_native_rows(reported: i32, capacity: usize) -> (out: Option<usize>)
    ensures match out {
        Some(written) => written as int == reported as int && 0 < written < capacity,
        None => reported <= 0 || reported as int >= capacity as int,
    },
{
    if reported <= 0 {
        return None;
    }
    #[expect(clippy::cast_sign_loss, reason = "only positive native row counts reach conversion")]
    let written = reported as usize;
    if complete_count(written, capacity) {
        Some(written)
    } else {
        None
    }
}

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) open spec fn exact_darwin_read<B, R, E, Read, Prefix>(
    reported: i32, row_size: usize, read: Read, prefix: Prefix, rows: Vec<R>,
) -> bool
    where Read: FnOnce(usize, i32) -> Result<(B, i32), E>,
        Prefix: FnOnce(B, usize) -> Vec<R>,
{
    exists|buffer: B, capacity: usize, bytes: i32, count: i32|
        #[trigger] read.ensures((capacity, bytes), Ok((buffer, count)))
        && #[trigger] prefix.ensures((buffer, rows@.len() as usize), rows)
        && capacity as int == reported as int + DARWIN_RESERVED_ROWS as int
        && bytes as int == capacity as int * row_size as int
        && rows@.len() == count as int && 0 < rows@.len() < capacity
}

/// Read into the exact reservation and expose only the admitted native prefix.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn read_darwin_snapshot<B, R, E, Read, Prefix, Invalid>(
    reported: i32, row_size: usize, read: Read, prefix: Prefix, invalid: Invalid,
) -> (out: Result<Option<Vec<R>>, E>)
    where Read: FnOnce(usize, i32) -> Result<(B, i32), E>,
        Prefix: FnOnce(B, usize) -> Vec<R>,
        Invalid: FnOnce() -> E,
    requires
        invalid.requires(()),
        forall|capacity: usize, bytes: i32| 0 < capacity && 0 < bytes
            ==> read.requires((capacity, bytes)),
        forall|buffer: B, capacity: usize, bytes: i32, count: i32|
            #[trigger] read.ensures((capacity, bytes), Ok((buffer, count)))
                && 0 < count && (count as int) < capacity as int
            ==> prefix.requires((buffer, count as usize)),
        forall|buffer: B, len: usize, rows: Vec<R>|
            #[trigger] prefix.ensures((buffer, len), rows) ==> rows@.len() == len,
    ensures match out {
        Ok(Some(rows)) => exact_darwin_read(reported, row_size, read, prefix, rows),
        _ => true,
    },
{
    let Some((capacity, bytes)) = darwin_snapshot_buffer(reported, row_size) else {
        return Err(invalid());
    };
    let observed = read(capacity, bytes);
    assert(read.ensures((capacity, bytes), observed));
    let (buffer, count) = observed?;
    let Some(len) = accepted_native_rows(count, capacity) else {
        return Ok(None);
    };
    let ghost native_buffer = buffer;
    let rows = prefix(buffer, len);
    proof {
        assert(observed == Ok((native_buffer, count)));
        assert(read.ensures((capacity, bytes), Ok((native_buffer, count))));
        assert(prefix.ensures((native_buffer, len), rows));
        assert(rows@.len() == len);
        assert(exact_darwin_read(reported, row_size, read, prefix, rows)) by {
            assert(prefix.ensures((native_buffer, rows@.len() as usize), rows));
        }
    }
    Ok(Some(rows))
}

/// Return the first terminating byte without reading past the supplied field.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn field_end(bytes: &[i8]) -> (end: Option<usize>)
    ensures match end {
        Some(i) => i < bytes.len() && bytes@[i as int] == 0
            && forall|j: int| 0 <= j < i ==> #[trigger] bytes@[j] != 0,
        None => forall|i: int| 0 <= i < bytes.len() ==> #[trigger] bytes@[i] != 0,
    },
{
    let mut index = 0usize;
    while index < bytes.len()
        invariant index <= bytes.len(),
            forall|i: int| 0 <= i < index ==> #[trigger] bytes@[i] != 0,
        decreases bytes.len() - index,
    {
        if bytes[index] == 0 {
            return Some(index);
        }
        index = index.saturating_add(1);
    }
    None
}

pub(super) open spec fn native_field(raw: Seq<i8>, decoded: Seq<u8>) -> bool {
    &&& decoded.len() < raw.len()
    &&& raw[decoded.len() as int] == 0
    &&& forall|i: int| 0 <= i < decoded.len() ==>
        (#[trigger] raw[i]) != 0 && decoded[i] == raw[i] as u8
}

/// Copy the exact bytes preceding the first NUL in the native field.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn terminated_mount_bytes(field: &[i8]) -> (out: Option<Vec<u8>>)
    ensures match out {
        Some(bytes) => native_field(field@, bytes@),
        None => forall|i: int| 0 <= i < field.len() ==> #[trigger] field@[i] != 0,
    },
{
    let end = field_end(field)?;
    let mut bytes = Vec::with_capacity(end);
    let mut i = 0usize;
    while i < end
        invariant i <= end < field.len(), bytes@.len() == i,
            field@[end as int] == 0,
            forall|j: int| 0 <= j < end ==> #[trigger] field@[j] != 0,
            forall|j: int| 0 <= j < i ==> #[trigger] bytes@[j] == field@[j] as u8,
        decreases end - i,
    {
        #[expect(clippy::cast_sign_loss, reason = "the checked contract preserves the native byte bits")]
        let byte = field[i] as u8;
        bytes.push(byte);
        i = i.saturating_add(1);
    }
    Some(bytes)
}

/// Classify the decoded mount row before it can carry an `FSKit` source.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
#[allow(clippy::byte_char_slices, reason = "retain the explicit Verus proof terms")]
pub(super) fn classify_row(
    path: &[u8], source: &[u8], filesystem: &[u8],
) -> (out: Option<bool>)
    ensures out == if path@.len() > 0 && path@[0] == b'/' {
        Some(filesystem@ == seq![97u8,115u8,116u8,114u8,105u8,100u8,102u8,115u8]
            && source@.len() > 0 && source@[0] == b'/')
    } else {
        None
    },
{
    if path.first() != Some(&b'/') {
        return None;
    }
    let kind = [b'a', b's', b't', b'r', b'i', b'd', b'f', b's'];
    assert(kind@ =~= seq![97u8,115u8,116u8,114u8,105u8,100u8,102u8,115u8]);
    Some(record_bytes_equal(filesystem, &kind) && source.first() == Some(&b'/'))
}

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) enum MountRowError {
    UnterminatedField,
    InvalidPath,
}

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) open spec fn darwin_row(
    path: Seq<i8>, source: Seq<i8>, filesystem: Seq<i8>, observed: MountRow,
) -> bool {
    native_field(path, observed.path@)
        && observed.path@.len() > 0 && observed.path@[0] == b'/'
        && exists|source_bytes: Seq<u8>, kind: Seq<u8>|
            #[trigger] native_field(source, source_bytes)
            && #[trigger] native_field(filesystem, kind)
            && match observed.fskit_source {
                Some(exact) => exact@ == source_bytes && fskit_resource(source_bytes, kind),
                None => !fskit_resource(source_bytes, kind),
            }
}

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) open spec fn fskit_resource(source: Seq<u8>, filesystem: Seq<u8>) -> bool {
    filesystem == seq![97u8,115u8,116u8,114u8,105u8,100u8,102u8,115u8]
        && source.len() > 0 && source[0] == b'/'
}

/// Project the three native fields into one recovery observation.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn decode_darwin_mount_row(path: &[i8], source: &[i8], filesystem: &[i8])
    -> (out: Result<MountRow, MountRowError>)
    ensures out matches Ok(row) ==> darwin_row(path@, source@, filesystem@, row),
{
    let decoded_path = terminated_mount_bytes(path).ok_or(MountRowError::UnterminatedField)?;
    let decoded_source = terminated_mount_bytes(source).ok_or(MountRowError::UnterminatedField)?;
    let decoded_kind = terminated_mount_bytes(filesystem).ok_or(MountRowError::UnterminatedField)?;
    let fskit = classify_row(&decoded_path, &decoded_source, &decoded_kind)
        .ok_or(MountRowError::InvalidPath)?;
    let ghost source_bytes = decoded_source@;
    let row = MountRow {
        path: decoded_path,
        #[cfg(any(test, verus_keep_ghost))]
        linux_attachment: None,
        #[cfg(any(test, verus_keep_ghost))]
        fuse_source: None,
        fskit_source: if fskit { Some(decoded_source) } else { None },
    };
    proof {
        assert(native_field(source@, source_bytes));
        assert(native_field(filesystem@, decoded_kind@));
        assert(fskit == fskit_resource(source_bytes, decoded_kind@));
        assert(darwin_row(path@, source@, filesystem@, row));
    }
    Ok(row)
}

/// Only the mount namespace root of an exact FUSE kind carries source evidence.
#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
#[allow(clippy::byte_char_slices, reason = "retain the explicit Verus proof terms")]
pub(super) fn linux_fuse_root(root: &[u8], filesystem: &[u8]) -> (out: bool)
    ensures out == (root@ == seq![47u8] && (
        filesystem@ == seq![102u8,117u8,115u8,101u8]
        || filesystem@ == seq![102u8,117u8,115u8,101u8,46u8,97u8,115u8,116u8,114u8,105u8,100u8])),
{
    let slash = [b'/'];
    let fuse = [b'f', b'u', b's', b'e'];
    let astrid = [b'f', b'u', b's', b'e', b'.', b'a', b's', b't', b'r', b'i', b'd'];
    assert(slash@ =~= seq![47u8]);
    assert(fuse@ =~= seq![102u8,117u8,115u8,101u8]);
    assert(astrid@ =~= seq![102u8,117u8,115u8,101u8,46u8,97u8,115u8,116u8,114u8,105u8,100u8]);
    record_bytes_equal(root, &slash) &&
        (record_bytes_equal(filesystem, &fuse) || record_bytes_equal(filesystem, &astrid))
}

/// Stop at the first complete observation or observation error.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn observe_snapshot<T, E, Read: Fn(u8) -> Result<Option<T>, E>>(
    read: Read,
) -> (out: Result<Option<T>, E>)
    requires forall|i: u8| i < SNAPSHOT_ATTEMPTS ==> read.requires((i,)),
    ensures match out {
        Ok(None) => forall|i: u8| i < SNAPSHOT_ATTEMPTS ==> #[trigger] read.ensures((i,), Ok(None)),
        _ => exists|i: u8| i < SNAPSHOT_ATTEMPTS && #[trigger] read.ensures((i,), out)
            && forall|j: u8| j < i ==> #[trigger] read.ensures((j,), Ok(None)),
    },
{
    let mut attempt = 0;
    while attempt < SNAPSHOT_ATTEMPTS
        invariant attempt <= SNAPSHOT_ATTEMPTS,
            forall|i: u8| i < SNAPSHOT_ATTEMPTS ==> read.requires((i,)),
            forall|j: u8| j < attempt ==> #[trigger] read.ensures((j,), Ok(None)),
        decreases SNAPSHOT_ATTEMPTS - attempt,
    {
        let observed = read(attempt);
        if !matches!(observed, Ok(None)) {
            assert(read.ensures((attempt,), observed));
            return observed;
        }
        assert(read.ensures((attempt,), Ok(None)));
        attempt = attempt.saturating_add(1);
    }
    Ok(None)
}

/// Identify the first native read that was not an incomplete observation.
pub(super) open spec fn first_snapshot_result<T, E, Read: Fn(u8) -> Result<Option<T>, E>>(
    read: Read, attempt: u8, outcome: Result<Option<T>, E>,
) -> bool {
    attempt < SNAPSHOT_ATTEMPTS && read.ensures((attempt,), outcome)
        && forall|j: u8| j < attempt ==> #[trigger] read.ensures((j,), Ok(None))
}

/// Project every native row in order, withholding the snapshot on a decode error.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn project_snapshot<T, R, E, Decode: Fn(&T) -> Result<R, E>>(
    rows: &[T], decode: Decode,
) -> (out: Result<Vec<R>, E>)
    requires forall|i: int| 0 <= i < rows.len() ==> decode.requires((&(#[trigger] rows@[i]),)),
    ensures match out {
        Ok(projected) => projected.len() == rows.len() &&
            forall|i: int| 0 <= i < rows.len() ==>
                #[trigger] decode.ensures((&rows@[i],), Ok(projected@[i])),
        Err(error) => exists|i: int| 0 <= i < rows.len() &&
            #[trigger] decode.ensures((&rows@[i],), Err(error)),
    },
{
    let mut projected = Vec::with_capacity(rows.len());
    let mut index = 0usize;
    while index < rows.len()
        invariant index <= rows.len(), projected.len() == index,
            forall|i: int| 0 <= i < rows.len() ==> decode.requires((&(#[trigger] rows@[i]),)),
            forall|i: int| 0 <= i < index ==>
                #[trigger] decode.ensures((&rows@[i],), Ok(projected@[i])),
        decreases rows.len() - index,
    {
        let row = decode(&rows[index])?;
        projected.push(row);
        index = index.saturating_add(1);
    }
    Ok(projected)
}

/// Use the first complete snapshot as the sole input to native row projection.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn observe_projected_snapshot<T, R, E, Read, Decode, Incomplete>(
    read: Read, decode: Decode, incomplete: Incomplete,
) -> (out: Result<Vec<R>, E>)
    where Read: Copy + Fn(u8) -> Result<Option<Vec<T>>, E>, Decode: Fn(&T) -> Result<R, E>,
        Incomplete: FnOnce() -> E,
    requires
        forall|i: u8| i < SNAPSHOT_ATTEMPTS ==> read.requires((i,)),
        incomplete.requires(()),
        forall|attempt: u8, rows: Vec<T>|
            attempt < SNAPSHOT_ATTEMPTS && #[trigger] read.ensures((attempt,), Ok(Some(rows))) ==>
                forall|i: int| 0 <= i < rows.len() ==> decode.requires((&(#[trigger] rows@[i]),)),
    ensures match out {
        Ok(projected) => exists|attempt: u8, rows: Vec<T>|
            #[trigger] first_snapshot_result(read, attempt, Ok(Some(rows)))
            && projected.len() == rows.len()
            && forall|i: int| 0 <= i < rows.len() ==>
                #[trigger] decode.ensures((&rows@[i],), Ok(projected@[i])),
        Err(error) => (exists|attempt: u8|
                #[trigger] first_snapshot_result(read, attempt, Err(error)))
            || (incomplete.ensures((), error)
                && forall|i: u8| i < SNAPSHOT_ATTEMPTS ==>
                    #[trigger] read.ensures((i,), Ok(None)))
            || (exists|attempt: u8, rows: Vec<T>|
                #[trigger] first_snapshot_result(read, attempt, Ok(Some(rows)))
                && exists|i: int| 0 <= i < rows.len() &&
                    #[trigger] decode.ensures((&rows@[i],), Err(error))),
    },
{
    let rows = match observe_snapshot(read) {
        Ok(Some(rows)) => rows,
        Ok(None) => return Err(incomplete()),
        Err(error) => {
            proof {
                let attempt = choose|i: u8| i < SNAPSHOT_ATTEMPTS
                    && #[trigger] read.ensures((i,), Err(error))
                    && forall|j: u8| j < i ==> #[trigger] read.ensures((j,), Ok(None));
                assert(first_snapshot_result(read, attempt, Err(error)));
            }
            return Err(error);
        }
    };
    let ghost attempt = choose|attempt: u8|
        attempt < SNAPSHOT_ATTEMPTS && #[trigger] read.ensures((attempt,), Ok(Some(rows)))
            && forall|j: u8| j < attempt ==> #[trigger] read.ensures((j,), Ok(None));
    assert forall|i: int| 0 <= i < rows.len() implies
        decode.requires((&(#[trigger] rows@[i]),)) by {
        assert(read.ensures((attempt,), Ok(Some(rows))));
    }
    assert(first_snapshot_result(read, attempt, Ok(Some(rows))));
    project_snapshot(rows.as_slice(), decode)
}

}
