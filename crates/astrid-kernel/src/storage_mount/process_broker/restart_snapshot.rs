//! Admit only a complete, bounded mount-table observation for restart recovery.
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

/// Only the mount namespace root of an exact FUSE kind carries source evidence.
#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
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
    ensures out matches Ok(projected) ==> exists|attempt: u8, rows: Vec<T>|
        attempt < SNAPSHOT_ATTEMPTS && #[trigger] read.ensures((attempt,), Ok(Some(rows)))
        && (forall|j: u8| j < attempt ==> #[trigger] read.ensures((j,), Ok(None)))
        && projected.len() == rows.len()
        && forall|i: int| 0 <= i < rows.len() ==>
            #[trigger] decode.ensures((&rows@[i],), Ok(projected@[i])),
{
    let Some(rows) = observe_snapshot(read)? else {
        return Err(incomplete());
    };
    let ghost attempt = choose|attempt: u8|
        attempt < SNAPSHOT_ATTEMPTS && #[trigger] read.ensures((attempt,), Ok(Some(rows)))
            && forall|j: u8| j < attempt ==> #[trigger] read.ensures((j,), Ok(None));
    assert forall|i: int| 0 <= i < rows.len() implies
        decode.requires((&(#[trigger] rows@[i]),)) by {
        assert(read.ensures((attempt,), Ok(Some(rows))));
    }
    let projected = project_snapshot(rows.as_slice(), decode)?;
    Ok(projected)
}

}
