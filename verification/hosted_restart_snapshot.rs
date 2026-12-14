//! Compose native mount-table count admission with bounded restart observation.
use crate::restart_snapshot;
use vstd::prelude::*;

verus! {

fn require_mount_field(bytes: &[i8]) -> (end: Option<usize>)
    ensures match end {
        Some(i) => i < bytes.len() && bytes@[i as int] == 0
            && forall|j: int| 0 <= j < i ==> #[trigger] bytes@[j] != 0,
        None => forall|i: int| 0 <= i < bytes.len() ==> #[trigger] bytes@[i] != 0,
    },
{
    restart_snapshot::field_end(bytes)
}

fn require_exact_native_mount_bytes(raw: &[i8]) -> (out: Option<Vec<u8>>)
    ensures out matches Some(bytes) ==> restart_snapshot::native_field(raw@, bytes@),
{
    restart_snapshot::terminated_mount_bytes(raw)
}

fn require_darwin_mount_row(path: &[i8], source: &[i8], filesystem: &[i8])
    -> (out: Result<crate::restart_mount_lookup::MountRow, restart_snapshot::MountRowError>)
    ensures out matches Ok(row) ==> restart_snapshot::darwin_row(path@, source@, filesystem@, row),
{
    restart_snapshot::decode_darwin_mount_row(path, source, filesystem)
}

fn require_exact_fskit_row(
    path: &[u8], source: &[u8], filesystem: &[u8],
) -> (out: Option<bool>)
    ensures out.is_some() <==> path@.len() > 0 && path@[0] == b'/',
        out == Some(true) ==> filesystem@ == seq![97u8,115u8,116u8,114u8,105u8,100u8,102u8,115u8]
            && source@.len() > 0 && source@[0] == b'/',
{
    restart_snapshot::classify_row(path, source, filesystem)
}

fn require_native_fuse_root(root: &[u8], filesystem: &[u8]) -> (out: bool)
    ensures out ==> root@ == seq![47u8],
        out ==> filesystem@ == seq![102u8,117u8,115u8,101u8]
            || filesystem@ == seq![102u8,117u8,115u8,101u8,46u8,97u8,115u8,116u8,114u8,105u8,100u8],
{
    restart_snapshot::linux_fuse_root(root, filesystem)
}

fn require_decoded_mount_path(encoded: &[u8]) -> (out: Option<Vec<u8>>)
    ensures match out {
        Some(path) => encoded@.len() > 0 && encoded@[0] == b'/'
            && crate::restart_mount_path::decode(encoded@) == Some(path@),
        None => encoded@.len() == 0 || encoded@[0] != b'/'
            || crate::restart_mount_path::decode(encoded@).is_none(),
    },
{
    crate::restart_mount_path::decode_path(encoded)
}

fn require_exact_mount_number(bytes: &[u8]) -> (out: Option<u64>)
    ensures match out {
        Some(value) => value > 0 && crate::restart_mount_number::decimal(bytes@) == Some(value as nat),
        None => match crate::restart_mount_number::decimal(bytes@) {
            Some(value) => value == 0 || value > u64::MAX,
            None => true,
        },
    },
{
    assert(bytes@.subrange(0,bytes@.len() as int) =~= bytes@);
    crate::restart_mount_number::parse_mount_number(bytes,0,bytes.len())
}

fn require_complete_mount_rows(bytes: &[u8]) -> (out: Result<Vec<(usize,usize)>,()>)
    ensures out matches Ok(rows) ==> bytes@.len() > 0 && bytes@.last() == b'\n'
        && exists|ends: Seq<usize>| crate::restart_mount_framing::framed(bytes@, ends, bytes.len())
            && ends.len() == rows@.len()
            && (forall|i: int| 0 <= i < bytes.len() && #[trigger] bytes@[i] == b'\n' ==> ends.contains(i as usize))
            && forall|j: int| 0 <= j < ends.len() ==>
                (#[trigger] rows@[j]) == (crate::restart_mount_framing::start(ends,j) as usize, ends[j]),
{
    use crate::restart_mount_framing;
    let parse = |_: &[u8], lo: usize, hi: usize| -> (out: Result<(usize,usize),()>)
        ensures out == Ok((lo,hi)),
    { Ok((lo,hi)) };
    let out = restart_mount_framing::read_rows(bytes, parse, || ());
    proof {
        if let Ok(rows) = &out {
            let ends = choose|ends: Seq<usize>| restart_mount_framing::framed(bytes@,ends,bytes.len())
                && ends.len() == rows@.len()
                && forall|j: int| 0 <= j < ends.len() ==>
                    #[trigger] parse.ensures((bytes,restart_mount_framing::start(ends,j) as usize,ends[j]),Ok(rows@[j]));
            assert forall|i: int| 0 <= i < bytes.len() && #[trigger] bytes@[i] == b'\n'
                implies ends.contains(i as usize) by {
                restart_mount_framing::covers_newline(bytes@, ends, bytes.len(), i);
            }
            assert forall|j: int| 0 <= j < ends.len() implies
                (#[trigger] rows@[j]) == (restart_mount_framing::start(ends,j) as usize,ends[j]) by {
                assert(parse.ensures((bytes,restart_mount_framing::start(ends,j) as usize,ends[j]),Ok(rows@[j])));
            }
        }
    }
    out
}

fn require_first_mount_separator(row: &[u8]) -> (out: Option<usize>)
    ensures out matches Some(i) ==> crate::restart_mount_framing::separator_at(row@, i as int)
        && forall|j: int| 0 <= j < i ==> !#[trigger] crate::restart_mount_framing::separator_at(row@, j),
{
    crate::restart_mount_framing::field_separator(row)
}

fn require_mount_source_bounds(suffix: &[u8]) -> (out: Option<(usize,usize)>)
    ensures out matches Some((first,second)) ==>
        crate::restart_mount_framing::suffix_fields(suffix@, first as int, second as int),
{
    crate::restart_mount_framing::suffix_boundaries(suffix)
}

fn require_linux_mount_prefix(row: &[u8]) -> (out: Option<[usize;6]>)
    ensures out matches Some(ends) ==> crate::restart_mount_framing::fixed_fields(row@, ends@),
{
    crate::restart_mount_framing::prefix_boundaries(row)
}

fn require_exact_shared_field(bytes: &[u8], lo: usize, hi: usize) -> (out: Option<bool>)
    requires lo <= hi <= bytes.len(),
    ensures out matches Some(shared) ==> lo < hi
        && shared == crate::restart_mount_optional::shared_prefix_at(bytes@, lo as int, hi as int)
        && (shared ==> match crate::restart_mount_number::decimal(bytes@.subrange(lo as int + 7, hi as int)) {
            Some(value) => 0 < value <= u64::MAX,
            None => false,
        }),
{
    crate::restart_mount_optional::shared_field(bytes,lo,hi)
}

fn require_complete_optional_mount_evidence(bytes: &[u8]) -> (out: Option<bool>)
    ensures match out {
        Some(shared) => crate::restart_mount_optional::optional_evidence(bytes@, shared),
        None => crate::restart_mount_optional::invalid_optional_evidence(bytes@),
    },
{
    crate::restart_mount_optional::scan_optional_fields(bytes)
}

fn require_linux_row_binding(bytes: &[u8]) -> (out: Option<crate::restart_mount_row::DecodedMountRow>)
    ensures out matches Some(row) ==> exists|ends: Seq<usize>, sep: int, first: int, second: int|
        #[trigger] crate::restart_mount_row::binds_row(bytes@, row, ends, sep, first, second),
{
    crate::restart_mount_row::decode_mount_row(bytes)
}

fn require_unique_linux_projection(
    rows: &[crate::restart_mount_lookup::MountRow], path: &[u8], source: &[u8],
) -> (out: Option<(core::num::NonZeroU64, usize)>)
    ensures out matches Some((id, selected)) ==>
        crate::restart_mount_lookup::binds_source(rows@, path@, source@, id.get(), selected as int),
{
    crate::restart_mount_lookup::projection_id(rows, path, source)
}

fn require_unique_nonshared_parent(
    rows: &[crate::restart_mount_lookup::MountRow], id: core::num::NonZeroU64,
) -> (allowed: bool)
    ensures allowed ==> exists|child: int, parent: int|
        #[trigger] crate::restart_mount_lookup::nonshared_parent(rows@, id, child, parent),
{
    crate::restart_mount_lookup::has_nonshared_parent(rows, id)
}

fn require_complete_subtree_ownership(
    rows: &[crate::restart_mount_lookup::MountRow], shared_path: &[u8],
) -> (accepted: bool)
    ensures accepted ==> forall|i: int| 0 <= i < rows.len()
        ==> (#[trigger] rows@[i]).path@ != shared_path@,
{
    use crate::process_restart_identity::record_bytes_equal;
    let inside = |row: &crate::restart_mount_lookup::MountRow| -> (matched: bool)
        ensures matched == (row.path@ == shared_path@),
    {
        record_bytes_equal(row.path.as_slice(), shared_path)
    };
    let no_owner = |_row: &crate::restart_mount_lookup::MountRow| -> (owned: bool)
        ensures !owned,
    {
        false
    };
    let accepted = crate::restart_mount_lookup::subtree_has_only_owned_mounts(rows, inside, no_owner);
    proof {
        if accepted {
            assert forall|i: int| 0 <= i < rows.len()
                implies (#[trigger] rows@[i]).path@ != shared_path@ by {
                assert(inside.ensures((&rows@[i],), false) || no_owner.ensures((&rows@[i],), true));
            }
        }
    }
    accepted
}

fn require_clear_reclaim_paths<Inside>(
    rows: &[crate::restart_mount_lookup::MountRow], intent: &[u8],
    original: &[u8], moved: &[u8], inside: Inside,
) -> (clear: bool)
    where Inside: Copy + Fn(&crate::restart_mount_lookup::MountRow, &[u8]) -> bool,
    requires forall|i: int| 0 <= i < rows.len() ==>
        inside.requires((&(#[trigger] rows@[i]), original))
        && inside.requires((&rows@[i], moved)),
    ensures clear ==> forall|i: int| 0 <= i < rows.len() ==>
        (#[trigger] rows@[i]).path@ != intent@
        && inside.ensures((&rows@[i], original), false)
        && inside.ensures((&rows@[i], moved), false),
{
    crate::restart_mount_lookup::reclaim_paths_clear(rows, intent, original, moved, inside)
}

fn require_reclaim_mount_boundary<Inside>(
    rows: &[crate::restart_mount_lookup::MountRow],
    parent: &[u8], intent: &[u8], original: &[u8], moved: &[u8], checkpoint: &[u8], inside: Inside,
) -> (boundary: (bool, bool, bool))
    where Inside: Copy + Fn(&crate::restart_mount_lookup::MountRow, &[u8]) -> bool,
    requires forall|i: int| 0 <= i < rows.len() ==>
        inside.requires((&(#[trigger] rows@[i]), original))
        && inside.requires((&rows@[i], moved)),
    ensures
        boundary.0 ==> forall|i: int| !#[trigger] crate::restart_mount_lookup::at_path(rows@, parent@, i),
        boundary.1 ==> forall|i: int| 0 <= i < rows.len() ==>
            (#[trigger] rows@[i]).path@ != intent@
            && inside.ensures((&rows@[i], original), false)
            && inside.ensures((&rows@[i], moved), false),
        boundary.2 ==> forall|i: int| !#[trigger] crate::restart_mount_lookup::at_path(rows@, checkpoint@, i),
{
    crate::restart_mount_lookup::reclaim_mount_boundary(
        rows, parent, intent, original, moved, checkpoint, inside,
    )
}

fn require_fresh_reclaim_snapshot<E, Read, Inside, Changed>(
    paths: &crate::restart_mount_lookup::ReclaimPaths<&[u8]>, read: Read, inside: Inside, changed: Changed,
) -> (out: Result<(), E>)
    where Read: FnOnce() -> Result<Vec<crate::restart_mount_lookup::MountRow>, E>,
        Inside: Copy + Fn(&crate::restart_mount_lookup::MountRow, &[u8]) -> bool,
        Changed: FnOnce() -> E,
    requires read.requires(()), changed.requires(()),
        forall|rows: Vec<crate::restart_mount_lookup::MountRow>| #[trigger] read.ensures((), Ok(rows)) ==>
            forall|i: int| 0 <= i < rows.len() ==>
                inside.requires((&(#[trigger] rows@[i]), paths.original))
                && inside.requires((&rows@[i], paths.moved)),
    ensures match out {
        Ok(()) => exists|rows: Vec<crate::restart_mount_lookup::MountRow>| #[trigger] read.ensures((), Ok(rows))
            && forall|i: int| 0 <= i < rows.len() ==>
                (#[trigger] rows@[i]).path@ != paths.parent@
                && rows@[i].path@ != paths.intent@
                && rows@[i].path@ != paths.checkpoint@
                && inside.ensures((&rows@[i], paths.original), false)
                && inside.ensures((&rows@[i], paths.moved), false),
        Err(error) => read.ensures((), Err(error)) || changed.ensures((), error),
    },
{
    crate::restart_mount_lookup::check_fresh_reclaim_snapshot(paths, read, inside, changed)
}

fn require_exact_mount_path_observation(
    rows: &[crate::restart_mount_lookup::MountRow], path: &[u8],
) -> (out: crate::restart_mount_lookup::MountObservation)
    ensures crate::restart_mount_lookup::describes_mount_path(rows@, path@, out),
{
    crate::restart_mount_lookup::observe_mount_path(rows, path)
}

fn require_unstacked_fskit_resource(
    rows: &[crate::restart_mount_lookup::MountRow], path: &[u8], resource: &[u8],
) -> (out: Option<usize>)
    ensures out matches Some(selected) ==>
        crate::restart_mount_lookup::binds_fskit_source(rows@, path@, resource@, selected as int),
{
    crate::restart_mount_lookup::fskit_resource_row(rows, path, resource)
}

fn require_exact_linux_mount_table(
    bytes: &[u8],
) -> (out: Result<Vec<crate::restart_mount_lookup::MountRow>, ()>)
    ensures out matches Ok(rows) ==> exists|ends: Seq<usize>|
        #[trigger] crate::restart_mount_row::exact_table(bytes@, rows@, ends),
{
    crate::restart_mount_row::decode_mount_table(bytes, || ())
}

fn require_native_linux_snapshot<E, Read, Invalid>(read: Read, invalid: Invalid)
    -> (out: Result<Vec<crate::restart_mount_lookup::MountRow>, E>)
    where Read: FnOnce(&str) -> Result<Vec<u8>, E>, Invalid: Copy + Fn() -> E,
    requires read.requires(("/proc/self/mountinfo",)), invalid.requires(()),
    ensures out matches Ok(rows) ==> exists|bytes: Vec<u8>, ends: Seq<usize>|
        #[trigger] read.ensures(("/proc/self/mountinfo",), Ok(bytes))
        && #[trigger] crate::restart_mount_row::exact_table(bytes@, rows@, ends),
{
    crate::restart_mount_row::read_mount_snapshot(read, invalid)
}

fn require_exact_darwin_buffer(reported: i32, row_size: usize) -> (out: Option<(usize, i32)>)
    ensures out matches Some((rows, bytes)) ==> rows as int == reported as int
        + restart_snapshot::DARWIN_RESERVED_ROWS as int && bytes as int == rows as int * row_size as int,
{
    restart_snapshot::darwin_snapshot_buffer(reported, row_size)
}

fn require_exact_native_prefix(reported: i32, capacity: usize) -> (out: Option<usize>)
    ensures out matches Some(written) ==> written as int == reported as int && 0 < written < capacity,
{
    restart_snapshot::accepted_native_rows(reported, capacity)
}

fn require_exact_darwin_read<B, R, E, Read, Prefix, Invalid>(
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
        Ok(Some(rows)) => restart_snapshot::exact_darwin_read(reported, row_size, read, prefix, rows),
        _ => true,
    },
{
    restart_snapshot::read_darwin_snapshot(reported, row_size, read, prefix, invalid)
}

fn read_first_complete(
    counts: &[(usize, usize); 4],
) -> (out: Result<Option<u8>, u8>)
    ensures match out {
        Ok(None) => forall|i: int| 0 <= i < 4 ==>
            ((#[trigger] counts@[i]).0 == 0 || counts@[i].0 >= counts@[i].1),
        Ok(Some(i)) => i < 4 && 0 < counts@[i as int].0 && counts@[i as int].0 < counts@[i as int].1
            && forall|j: int| 0 <= j < i ==>
                ((#[trigger] counts@[j]).0 == 0 || counts@[j].0 >= counts@[j].1),
        Err(_) => false,
    },
{
    let read = |i: u8| -> (observed: Result<Option<u8>,u8>)
        requires i < 4,
        ensures observed == if 0 < counts@[i as int].0 && counts@[i as int].0 < counts@[i as int].1 {
            Ok(Some(i))
        } else {
            Ok(None)
        },
    {
        let (written, capacity) = counts[i as usize];
        if restart_snapshot::complete_count(written, capacity) {
            Ok(Some(i))
        } else {
            Ok(None)
        }
    };
    let out = restart_snapshot::observe_snapshot(read);
    proof {
        match out {
            Ok(None) => {
                assert forall|i: int| 0 <= i < 4 implies
                    (#[trigger] counts@[i]).0 == 0 || counts@[i].0 >= counts@[i].1 by {
                    assert(read.ensures((i as u8,), Ok(None)));
                }
            },
            _ => {
                let i = choose|i: u8| i < 4 && #[trigger] read.ensures((i,), out)
                    && forall|j: u8| j < i ==> #[trigger] read.ensures((j,), Ok(None));
                assert(out == Ok(Some(i)));
                assert forall|j: int| 0 <= j < i implies
                    (#[trigger] counts@[j]).0 == 0 || counts@[j].0 >= counts@[j].1 by {
                    assert(read.ensures((j as u8,), Ok(None)));
                }
            },
        }
    }
    out
}

}
