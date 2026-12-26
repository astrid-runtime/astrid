//! Decode one Linux mountinfo row into restart observations.
use super::{
    restart_mount_framing::{field_separator, prefix_boundaries, read_rows, suffix_boundaries},
    restart_mount_lookup::{LinuxAttachment, MountRow},
    restart_mount_number::parse_mount_number,
    restart_mount_optional::scan_optional_fields,
    restart_mount_path::decode_path,
    restart_snapshot::linux_fuse_root,
};
#[cfg(verus_keep_ghost)]
use super::{
    restart_mount_framing::{fixed_fields, framed, row_bounds, separator_at, start, suffix_fields},
    restart_mount_number::decimal,
    restart_mount_optional::optional_evidence,
    restart_mount_path::decode,
};
use std::num::NonZeroU64;
use vstd::{
    prelude::*,
    slice::{slice_subrange, slice_to_vec},
};

verus! {

pub(super) struct DecodedMountRow {
    pub(super) id: u64,
    pub(super) parent: u64,
    pub(super) shared: bool,
    pub(super) path: Vec<u8>,
    pub(super) fuse_source: Option<Vec<u8>>,
}

pub(super) open spec fn device_pair(bytes: Seq<u8>, colon: int) -> bool {
    0 < colon && colon + 1 < bytes.len() && bytes[colon] == b':'
        && forall|i: int| 0 <= i < bytes.len() && i != colon ==>
            b'0' <= #[trigger] bytes[i] <= b'9'
}

/// Linux supplies two nonempty decimal components separated by one colon.
fn device_number(bytes: &[u8]) -> (valid: bool)
    ensures valid == (exists|colon: int| #[trigger] device_pair(bytes@, colon)),
{
    let mut cursor = 0usize;
    let mut colon: Option<usize> = None;
    while cursor < bytes.len()
        invariant
            cursor <= bytes.len(),
            colon matches Some(index) ==> 0 < index < cursor && index + 1 < bytes.len()
                && bytes@[index as int] == b':',
            forall|i: int| 0 <= i < cursor && colon != Some(i as usize) ==>
                b'0' <= #[trigger] bytes@[i] <= b'9',
        decreases bytes.len() - cursor,
    {
        let byte = bytes[cursor];
        if byte == b':' && colon.is_none() && cursor > 0 && cursor.saturating_add(1) < bytes.len() {
            colon = Some(cursor);
        } else if byte.wrapping_sub(b'0') > 9 {
            proof {
                assert forall|c: int| device_pair(bytes@, c) implies false by {
                    assert(c == cursor as int);
                    if let Some(prior) = colon {
                        assert(bytes@[prior as int] == b':');
                    }
                }
            }
            return false;
        }
        cursor = cursor.saturating_add(1);
    }
    proof {
        if let Some(index) = colon {
            assert(device_pair(bytes@, index as int));
        } else {
            assert forall|c: int| device_pair(bytes@, c) implies false by {
                assert(bytes@[c] == b':');
            }
        }
    }
    colon.is_some()
}

pub(super) open spec fn binds_row(
    bytes: Seq<u8>, row: DecodedMountRow, ends: Seq<usize>, sep: int, first: int, second: int,
) -> bool {
    let tail = bytes.skip(ends[5] as int + 1);
    let suffix = tail.skip(sep + 2);
    let filesystem = suffix.take(first);
    let source = suffix.subrange(first + 1, second);
    let device = bytes.subrange(ends[1] as int + 1, ends[2] as int);
    let root = bytes.subrange(ends[2] as int + 1, ends[3] as int);
    let path = bytes.subrange(ends[3] as int + 1, ends[4] as int);
    &&& fixed_fields(bytes, ends)
    &&& separator_at(tail, sep)
    &&& forall|j: int| 0 <= j < sep ==> !#[trigger] separator_at(tail, j)
    &&& suffix_fields(suffix, first, second)
    &&& row.id > 0 && decimal(bytes.take(ends[0] as int)) == Some(row.id as nat)
    &&& row.parent > 0 && decimal(bytes.subrange(ends[0] as int + 1, ends[1] as int))
        == Some(row.parent as nat)
    &&& exists|colon: int| #[trigger] device_pair(device, colon)
    &&& root.len() > 0 && root[0] == b'/' && decode(root).is_some()
    &&& path.len() > 0 && path[0] == b'/' && decode(path) == Some(row.path@)
    &&& if sep == 0 { !row.shared } else { optional_evidence(tail.take(sep - 1), row.shared) }
    &&& match row.fuse_source {
        Some(fuse) => fuse@ == source && fuse_root_at(root, filesystem),
        None => !fuse_root_at(root, filesystem),
    }
}

pub(super) open spec fn fuse_root_at(root: Seq<u8>, filesystem: Seq<u8>) -> bool {
    decode(root) == Some(seq![47u8]) && (
        filesystem == seq![102u8,117u8,115u8,101u8]
        || filesystem == seq![102u8,117u8,115u8,101u8,46u8,97u8,115u8,116u8,114u8,105u8,100u8])
}

/// The production decoder binds every observation to its exact field in the row.
pub(super) fn decode_mount_row(line: &[u8]) -> (out: Option<DecodedMountRow>)
    ensures out matches Some(row) ==> exists|ends: Seq<usize>, sep: int, first: int, second: int|
        #[trigger] binds_row(line@, row, ends, sep, first, second),
{
    let ends = prefix_boundaries(line)?;
    let id_end = ends[0];
    let parent_end = ends[1];
    let device_end = ends[2];
    let root_end = ends[3];
    let path_end = ends[4];
    let options_end = ends[5];
    let tail = slice_subrange(line, options_end.saturating_add(1), line.len());
    assert(tail@ =~= line@.skip(options_end as int + 1));
    let sep = field_separator(tail)?;
    let id = parse_mount_number(line, 0, id_end)?;
    let parent = parse_mount_number(line, id_end.saturating_add(1), parent_end)?;
    let device = slice_subrange(line, parent_end.saturating_add(1), device_end);
    if !device_number(device) {
        return None;
    }
    let root_field = slice_subrange(line, device_end.saturating_add(1), root_end);
    let path_field = slice_subrange(line, root_end.saturating_add(1), path_end);
    let root = decode_path(root_field)?;
    let path = decode_path(path_field)?;
    let shared = if sep == 0 {
        false
    } else {
        let optional = slice_subrange(tail, 0, sep.saturating_sub(1));
        assert(optional@ =~= tail@.take(sep as int - 1));
        scan_optional_fields(optional)?
    };
    let suffix = slice_subrange(tail, sep.saturating_add(2), tail.len());
    assert(suffix@ =~= tail@.skip(sep as int + 2));
    let (first, second) = suffix_boundaries(suffix)?;
    let filesystem = slice_subrange(suffix, 0, first);
    assert(filesystem@ =~= suffix@.take(first as int));
    let fuse_source = if linux_fuse_root(&root, filesystem) {
        let source = slice_subrange(suffix, first.saturating_add(1), second);
        Some(slice_to_vec(source))
    } else {
        None
    };
    let decoded = DecodedMountRow { id, parent, shared, path, fuse_source };
    assert(line@.take(id_end as int) =~= line@.subrange(0, id_end as int));
    assert(binds_row(line@, decoded, ends@, sep as int, first as int, second as int));
    Some(decoded)
}

pub(super) open spec fn row_observations(
    bytes: Seq<u8>, row: MountRow, ends: Seq<usize>, sep: int, first: int, second: int,
) -> bool {
    row.linux_attachment matches Some(attachment) && binds_row(bytes, DecodedMountRow {
        id: attachment.id.get(), parent: attachment.parent.get(), shared: attachment.shared,
        path: row.path, fuse_source: row.fuse_source,
    }, ends, sep, first, second)
}

pub(super) open spec fn parsed_row(bytes: Seq<u8>, row: MountRow) -> bool {
    exists|ends: Seq<usize>, sep: int, first: int, second: int|
        #[trigger] row_observations(bytes, row, ends, sep, first, second)
}

pub(super) fn parse_row(line: &[u8]) -> (out: Option<MountRow>)
    ensures out matches Some(row) ==> parsed_row(line@, row),
{
    let decoded = decode_mount_row(line)?;
    let id = NonZeroU64::new(decoded.id)?;
    let parent = NonZeroU64::new(decoded.parent)?;
    let ghost original = decoded;
    let row = MountRow {
        linux_attachment: Some(LinuxAttachment { id, parent, shared: decoded.shared }),
        path: decoded.path,
        fuse_source: decoded.fuse_source,
        #[cfg(any(target_os = "macos", verus_keep_ghost))]
        fskit_source: None,
    };
    proof {
        let (ends, sep, first, second) = choose|ends: Seq<usize>, sep: int, first: int, second: int|
            #[trigger] binds_row(line@, original, ends, sep, first, second);
        assert(row_observations(line@, row, ends, sep, first, second));
        assert(parsed_row(line@, row));
    }
    Some(row)
}

pub(super) open spec fn exact_table(
    bytes: Seq<u8>, rows: Seq<MountRow>, ends: Seq<usize>,
) -> bool {
    &&& bytes.len() > 0 && bytes.last() == b'\n'
    &&& framed(bytes, ends, bytes.len() as usize)
    &&& rows.len() == ends.len()
    &&& forall|i: int| 0 <= i < ends.len() ==>
        #[trigger] parsed_row(bytes.subrange(start(ends, i), ends[i] as int), rows[i])
}

/// Decode all rows from the same complete native table read.
pub(super) fn decode_mount_table<E, Invalid: Copy + Fn() -> E>(bytes: &[u8], invalid: Invalid)
    -> (out: Result<Vec<MountRow>, E>)
    requires invalid.requires(()),
    ensures out matches Ok(rows) ==> exists|ends: Seq<usize>| #[trigger] exact_table(bytes@, rows@, ends),
        out matches Err(error) ==> invalid.ensures((), error),
{
    let row_error = invalid;
    let parse = |table: &[u8], lo: usize, hi: usize| -> (row: Result<MountRow, E>)
        requires lo <= hi <= table.len(), row_error.requires(()),
        ensures row matches Ok(value) ==> parsed_row(table@.subrange(lo as int, hi as int), value),
            row matches Err(error) ==> row_error.ensures((), error),
    {
        match parse_row(slice_subrange(table, lo, hi)) {
            Some(row) => Ok(row),
            None => Err(row_error()),
        }
    };
    let rows = read_rows(bytes, parse, invalid)?;
    proof {
        let ends = choose|ends: Seq<usize>| framed(bytes@, ends, bytes.len()) && ends.len() == rows@.len()
            && forall|i: int| 0 <= i < ends.len() ==>
                #[trigger] parse.ensures((bytes, start(ends,i) as usize, ends[i]), Ok(rows@[i]));
        assert forall|i: int| 0 <= i < ends.len() implies
            #[trigger] parsed_row(bytes@.subrange(start(ends, i), ends[i] as int), rows@[i]) by {
            row_bounds(bytes@, ends, bytes.len(), i);
            assert(parse.ensures((bytes, start(ends,i) as usize, ends[i]), Ok(rows@[i])));
        }
        assert(exact_table(bytes@, rows@, ends));
    }
    Ok(rows)
}

/// Read the current process mount namespace and decode that exact observation.
#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) fn read_mount_snapshot<E, Read, Invalid>(read: Read, invalid: Invalid)
    -> (out: Result<Vec<MountRow>, E>)
    where Read: FnOnce(&str) -> Result<Vec<u8>, E>, Invalid: Copy + Fn() -> E,
    requires read.requires(("/proc/self/mountinfo",)), invalid.requires(()),
    ensures match out {
        Ok(rows) => exists|bytes: Vec<u8>, ends: Seq<usize>|
            #[trigger] read.ensures(("/proc/self/mountinfo",), Ok(bytes))
            && #[trigger] exact_table(bytes@, rows@, ends),
        Err(error) => read.ensures(("/proc/self/mountinfo",), Err(error))
            || (exists|bytes: Vec<u8>|
                #[trigger] read.ensures(("/proc/self/mountinfo",), Ok(bytes)))
                && invalid.ensures((), error),
    },
{
    let bytes = read("/proc/self/mountinfo")?;
    let ghost observed = bytes;
    let rows = decode_mount_table(&bytes, invalid)?;
    proof {
        let ends = choose|ends: Seq<usize>| #[trigger] exact_table(observed@, rows@, ends);
        assert(read.ensures(("/proc/self/mountinfo",), Ok(observed)));
        assert(exact_table(observed@, rows@, ends));
    }
    Ok(rows)
}

}
