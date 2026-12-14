//! Decode one Linux mountinfo row into restart observations.
use super::{
    restart_mount_framing::{field_separator, prefix_boundaries, suffix_boundaries},
    restart_mount_number::parse_mount_number,
    restart_mount_optional::scan_optional_fields,
    restart_mount_path::decode_path,
    restart_snapshot::linux_fuse_root,
};
#[cfg(verus_keep_ghost)]
use super::{
    restart_mount_framing::{fixed_fields, separator_at, suffix_fields},
    restart_mount_number::decimal,
    restart_mount_optional::optional_evidence,
    restart_mount_path::decode,
};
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

}
