//! Exact snapshot lookups used by restart recovery.
#[cfg(not(verus_keep_ghost))]
use super::restart_identity::{
    reclaim_mutation_boundary_clear, reclaim_paths_clear as record_reclaim_paths_clear,
    record_bytes_equal,
};
#[cfg(verus_keep_ghost)]
use crate::process_restart_identity::{
    reclaim_mutation_boundary_clear, reclaim_paths_clear as record_reclaim_paths_clear,
    record_bytes_equal,
};
#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
use std::num::NonZeroU64;
use vstd::prelude::*;

verus! {

pub(super) struct MountRow {
    #[cfg(any(target_os = "linux", test, verus_keep_ghost))]
    pub(super) linux_attachment: Option<LinuxAttachment>,
    pub(super) path: Vec<u8>,
    #[cfg(any(target_os = "linux", test, verus_keep_ghost))]
    pub(super) fuse_source: Option<Vec<u8>>,
    #[cfg(any(target_os = "macos", verus_keep_ghost))]
    pub(super) fskit_source: Option<Vec<u8>>,
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) struct LinuxAttachment {
    pub(super) id: NonZeroU64,
    pub(super) parent: NonZeroU64,
    pub(super) shared: bool,
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) open spec fn row_id(row: MountRow) -> Option<u64> {
    match row.linux_attachment {
        Some(attachment) => Some(attachment.id.get()),
        None => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MountObservation {
    Absent,
    Mounted,
    Stacked,
}

pub(super) open spec fn at_path(rows: Seq<MountRow>, path: Seq<u8>, index: int) -> bool {
    0 <= index < rows.len() && rows[index].path@ == path
}

pub(super) open spec fn describes_mount_path(
    rows: Seq<MountRow>, path: Seq<u8>, observed: MountObservation,
) -> bool {
    match observed {
        MountObservation::Absent => forall|i: int| !#[trigger] at_path(rows, path, i),
        MountObservation::Mounted => exists|i: int| #[trigger] at_path(rows, path, i)
            && forall|j: int| #[trigger] at_path(rows, path, j) ==> j == i,
        MountObservation::Stacked => exists|i: int, j: int|
            #[trigger] at_path(rows, path, i) && #[trigger] at_path(rows, path, j) && i != j,
    }
}

/// Distinguish zero, one and multiple rows at the exact requested path.
pub(super) fn observe_mount_path(rows: &[MountRow], path: &[u8]) -> (out: MountObservation)
    ensures describes_mount_path(rows@, path@, out),
{
    let mut cursor = 0usize;
    let mut first: Option<usize> = None;
    while cursor < rows.len()
        invariant cursor <= rows.len(),
            first matches Some(i) ==> i < cursor && at_path(rows@, path@, i as int),
            forall|i: int| 0 <= i < cursor && #[trigger] at_path(rows@, path@, i)
                ==> first == Some(i as usize),
        decreases rows.len() - cursor,
    {
        let row = &rows[cursor];
        if record_bytes_equal(row.path.as_slice(), path) {
            assert(at_path(rows@, path@, cursor as int));
            if first.is_some() {
                return MountObservation::Stacked;
            }
            first = Some(cursor);
        }
        cursor = cursor.saturating_add(1);
    }
    if first.is_some() {
        MountObservation::Mounted
    } else {
        MountObservation::Absent
    }
}

pub(super) open spec fn only_match<T, F: Fn(&T) -> bool>(rows: &[T], test: F, selected: int) -> bool {
    0 <= selected < rows.len() && test.ensures((&rows@[selected],), true)
        && forall|i: int| 0 <= i < rows.len() && i != selected
            ==> test.ensures((&(#[trigger] rows@[i]),), false)
}

fn unique<T, F: Fn(&T) -> bool>(rows: &[T], test: F) -> (out: Option<usize>)
    requires forall|i: int| 0 <= i < rows.len() ==> test.requires((&(#[trigger] rows@[i]),)),
    ensures match out {
        Some(selected) => only_match(rows, test, selected as int),
        None => (forall|i: int| 0 <= i < rows.len() ==> test.ensures((&(#[trigger] rows@[i]),), false))
            || (exists|i: int, j: int| 0 <= i < j < rows.len()
                && test.ensures((&(#[trigger] rows@[i]),), true)
                && test.ensures((&(#[trigger] rows@[j]),), true)),
    },
{
    let mut cursor = 0usize;
    let mut match_index: Option<usize> = None;
    while cursor < rows.len()
        invariant cursor <= rows.len(),
            forall|i: int| 0 <= i < rows.len() ==> test.requires((&(#[trigger] rows@[i]),)),
            match_index matches Some(found) ==> found < cursor && test.ensures((&rows@[found as int],), true),
            forall|i: int| 0 <= i < cursor && match_index != Some(i as usize)
                ==> test.ensures((&(#[trigger] rows@[i]),), false),
        decreases rows.len() - cursor,
    {
        if test(&rows[cursor]) {
            if match_index.is_some() {
                return None;
            }
            match_index = Some(cursor);
        }
        cursor = cursor.saturating_add(1);
    }
    match_index
}

/// Select the sole row at the requested path, regardless of filesystem type.
fn unique_path(rows: &[MountRow], path: &[u8]) -> (out: Option<usize>)
    ensures out matches Some(selected) ==> exact_path_row(rows@, path@, selected as int),
{
    let test = |row: &MountRow| -> (matched: bool)
        ensures matched == (row.path@ == path@),
    {
        record_bytes_equal(row.path.as_slice(), path)
    };
    let out = unique(rows, test);
    proof {
        if let Some(selected) = out {
            assert forall|i: int| 0 <= i < rows.len() && i != selected
                implies (#[trigger] rows@[i]).path@ != path@ by {
                assert(test.ensures((&rows@[i],), false));
            }
        }
    }
    out
}

pub(super) open spec fn exact_path_row(rows: Seq<MountRow>, path: Seq<u8>, selected: int) -> bool {
    at_path(rows, path, selected)
        && forall|i: int| #[trigger] at_path(rows, path, i) ==> i == selected
}

#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) open spec fn binds_fskit_source(
    rows: Seq<MountRow>, path: Seq<u8>, expected: Seq<u8>, selected: int,
) -> bool {
    exact_path_row(rows, path, selected)
        && (rows[selected].fskit_source matches Some(source) && source@ == expected)
}

/// Attribute an `FSKit` mount only to the matching resource at one unstacked path.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn fskit_resource_row(
    rows: &[MountRow], path: &[u8], expected: &[u8],
) -> (out: Option<usize>)
    ensures out matches Some(selected) ==> binds_fskit_source(rows@, path@, expected@, selected as int),
{
    let selected = unique_path(rows, path)?;
    let source = rows[selected].fskit_source.as_ref()?;
    if record_bytes_equal(source.as_slice(), expected) {
        Some(selected)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) open spec fn only_id(rows: Seq<MountRow>, id: NonZeroU64, selected: int) -> bool {
    0 <= selected < rows.len() && row_id(rows[selected]) == Some(id.get())
        && forall|i: int| 0 <= i < rows.len() && i != selected
            ==> row_id(#[trigger] rows[i]) != Some(id.get())
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
fn find_id(rows: &[MountRow], id: NonZeroU64) -> (out: Option<usize>)
    ensures out matches Some(i) ==> only_id(rows@, id, i as int),
{
    let test = |row: &MountRow| -> (matched: bool)
        ensures matched == (row_id(*row) == Some(id.get())),
    {
        if let Some(attachment) = &row.linux_attachment {
            attachment.id.get() == id.get()
        } else {
            false
        }
    };
    let out = unique(rows, test);
    proof {
        if let Some(i) = out {
            assert forall|j: int| 0 <= j < rows.len() && j != i
                implies row_id(#[trigger] rows@[j]) != Some(id.get()) by {
                assert(test.ensures((&rows@[j],), false));
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) open spec fn nonshared_parent(rows: Seq<MountRow>, id: NonZeroU64, child: int, parent: int) -> bool {
    only_id(rows, id, child) && child != parent
        && rows[child].linux_attachment is Some && rows[parent].linux_attachment is Some
        && only_id(rows, rows[child].linux_attachment.unwrap().parent, parent)
        && !rows[parent].linux_attachment.unwrap().shared
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) fn has_nonshared_parent(rows: &[MountRow], id: NonZeroU64) -> (allowed: bool)
    ensures allowed ==> exists|child: int, parent: int| #[trigger] nonshared_parent(rows@, id, child, parent),
{
    let Some(child) = find_id(rows, id) else { return false };
    let Some(attachment) = &rows[child].linux_attachment else { return false };
    if attachment.parent.get() == id.get() {
        return false;
    }
    let Some(parent) = find_id(rows, attachment.parent) else { return false };
    let Some(parent_attachment) = &rows[parent].linux_attachment else { return false };
    let allowed = !parent_attachment.shared;
    assert(allowed ==> nonshared_parent(rows@, id, child as int, parent as int));
    allowed
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) open spec fn binds_source(
    rows: Seq<MountRow>, path: Seq<u8>, source: Seq<u8>, id: u64, selected: int,
) -> bool {
    exact_path_row(rows, path, selected) && row_id(rows[selected]) == Some(id)
        && (rows[selected].fuse_source matches Some(value) && value@ == source)
}

#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) fn projection_id(rows: &[MountRow], path: &[u8], source: &[u8]) -> (out: Option<(NonZeroU64, usize)>)
    ensures out matches Some((id, selected)) ==> binds_source(rows@, path@, source@, id.get(), selected as int),
{
    let selected = unique_path(rows, path)?;
    let row = &rows[selected];
    let attachment = row.linux_attachment.as_ref()?;
    let observed = row.fuse_source.as_ref()?;
    if !record_bytes_equal(observed.as_slice(), source) {
        return None;
    }
    let id = attachment.id;
    assert(binds_source(rows@, path@, source@, id.get(), selected as int));
    Some((id, selected))
}

/// Quantify over the whole observed snapshot, preserving the native path predicate.
pub(super) fn subtree_has_only_owned_mounts<Inside, Owns>(
    rows: &[MountRow], inside: Inside, owns: Owns,
) -> (accepted: bool)
    where Inside: Fn(&MountRow) -> bool, Owns: Fn(&MountRow) -> bool,
    requires
        forall|i: int| 0 <= i < rows.len() ==> inside.requires((&(#[trigger] rows@[i]),)),
        forall|i: int| 0 <= i < rows.len() && inside.ensures((&(#[trigger] rows@[i]),), true)
            ==> owns.requires((&rows@[i],)),
    ensures
        accepted ==> forall|i: int| 0 <= i < rows.len() ==>
            inside.ensures((&(#[trigger] rows@[i]),), false) || owns.ensures((&rows@[i],), true),
        !accepted ==> exists|i: int| 0 <= i < rows.len() &&
            inside.ensures((&(#[trigger] rows@[i]),), true) && owns.ensures((&rows@[i],), false),
{
    let mut index = 0usize;
    while index < rows.len()
        invariant index <= rows.len(),
            forall|i: int| 0 <= i < rows.len() ==> inside.requires((&(#[trigger] rows@[i]),)),
            forall|i: int| 0 <= i < rows.len() && inside.ensures((&(#[trigger] rows@[i]),), true)
                ==> owns.requires((&rows@[i],)),
            forall|i: int| 0 <= i < index ==>
                inside.ensures((&(#[trigger] rows@[i]),), false) || owns.ensures((&rows@[i],), true),
        decreases rows.len() - index,
    {
        let row = &rows[index];
        if inside(row) && !owns(row) {
            return false;
        }
        index = index.saturating_add(1);
    }
    true
}

/// Use the same snapshot for the intent and both possible projection trees.
pub(super) fn reclaim_paths_clear<Inside>(
    rows: &[MountRow], intent: &[u8], original: &[u8], moved: &[u8], inside: Inside,
) -> (clear: bool)
    where Inside: Copy + Fn(&MountRow, &[u8]) -> bool,
    requires forall|i: int| 0 <= i < rows.len() ==>
        inside.requires((&(#[trigger] rows@[i]), original))
        && inside.requires((&rows@[i], moved)),
    ensures clear ==> forall|i: int| 0 <= i < rows.len() ==>
        (#[trigger] rows@[i]).path@ != intent@
        && inside.ensures((&rows@[i], original), false)
        && inside.ensures((&rows@[i], moved), false),
{
    let intent_clear = matches!(observe_mount_path(rows, intent), MountObservation::Absent);
    let within_original = |row: &MountRow| -> (inside_tree: bool)
        requires inside.requires((row, original)),
        ensures inside.ensures((row, original), inside_tree),
    {
        inside(row, original)
    };
    let within_moved = |row: &MountRow| -> (inside_tree: bool)
        requires inside.requires((row, moved)),
        ensures inside.ensures((row, moved), inside_tree),
    {
        inside(row, moved)
    };
    let no_owner = |_row: &MountRow| -> (owned: bool) ensures !owned { false };
    let original_clear = subtree_has_only_owned_mounts(rows, within_original, no_owner);
    let moved_clear = subtree_has_only_owned_mounts(rows, within_moved, no_owner);
    let clear = record_reclaim_paths_clear(intent_clear, original_clear, moved_clear);
    proof {
        if clear {
            assert forall|i: int| 0 <= i < rows.len() implies
                (#[trigger] rows@[i]).path@ != intent@
                && inside.ensures((&rows@[i], original), false)
                && inside.ensures((&rows@[i], moved), false) by {
                assert(!at_path(rows@, intent@, i));
                assert(no_owner.ensures((&rows@[i],), true) == false);
                assert(within_original.ensures((&rows@[i],), false));
                assert(within_moved.ensures((&rows@[i],), false));
            }
        }
    }
    clear
}

/// Classify every boundary for a reclaim mutation from one observation.
pub(super) fn reclaim_mount_boundary<Inside>(
    rows: &[MountRow], parent: &[u8], intent: &[u8], original: &[u8], moved: &[u8],
    checkpoint: &[u8], inside: Inside,
) -> (boundary: (bool, bool, bool))
    where Inside: Copy + Fn(&MountRow, &[u8]) -> bool,
    requires forall|i: int| 0 <= i < rows.len() ==>
        inside.requires((&(#[trigger] rows@[i]), original))
        && inside.requires((&rows@[i], moved)),
    ensures
        boundary.0 ==> forall|i: int| !#[trigger] at_path(rows@, parent@, i),
        boundary.1 ==> forall|i: int| 0 <= i < rows.len() ==>
            (#[trigger] rows@[i]).path@ != intent@
            && inside.ensures((&rows@[i], original), false)
            && inside.ensures((&rows@[i], moved), false),
        boundary.2 ==> forall|i: int| !#[trigger] at_path(rows@, checkpoint@, i),
{
    (
        matches!(observe_mount_path(rows, parent), MountObservation::Absent),
        reclaim_paths_clear(rows, intent, original, moved, inside),
        matches!(observe_mount_path(rows, checkpoint), MountObservation::Absent),
    )
}

pub(super) struct ReclaimPaths<P> {
    pub(super) parent: P,
    pub(super) intent: P,
    pub(super) original: P,
    pub(super) moved: P,
    pub(super) checkpoint: P,
}

/// Read once and use every boundary decision before permitting mutation.
pub(super) fn check_fresh_reclaim_snapshot<E, Read, Inside, Changed>(
    paths: &ReclaimPaths<&[u8]>, read: Read, inside: Inside, changed: Changed,
) -> (out: Result<(), E>)
    where Read: FnOnce() -> Result<Vec<MountRow>, E>,
        Inside: Copy + Fn(&MountRow, &[u8]) -> bool,
        Changed: FnOnce() -> E,
    requires read.requires(()), changed.requires(()),
        forall|rows: Vec<MountRow>| #[trigger] read.ensures((), Ok(rows)) ==>
            forall|i: int| 0 <= i < rows.len() ==>
                inside.requires((&(#[trigger] rows@[i]), paths.original))
                && inside.requires((&rows@[i], paths.moved)),
    ensures match out {
        Ok(()) => exists|rows: Vec<MountRow>| #[trigger] read.ensures((), Ok(rows))
            && forall|i: int| 0 <= i < rows.len() ==>
                (#[trigger] rows@[i]).path@ != paths.parent@
                && rows@[i].path@ != paths.intent@
                && rows@[i].path@ != paths.checkpoint@
                && inside.ensures((&rows@[i], paths.original), false)
                && inside.ensures((&rows@[i], paths.moved), false),
        Err(error) => read.ensures((), Err(error)) || changed.ensures((), error),
    },
{
    let snapshot = read();
    assert(read.ensures((), snapshot));
    let rows = snapshot?;
    let (parent, projection, checkpoint) =
        reclaim_mount_boundary(&rows, paths.parent, paths.intent, paths.original, paths.moved, paths.checkpoint, inside);
    if !reclaim_mutation_boundary_clear(parent, projection, checkpoint) {
        return Err(changed());
    }
    proof {
        assert forall|i: int| 0 <= i < rows.len() implies
            (#[trigger] rows@[i]).path@ != paths.parent@
            && rows@[i].path@ != paths.intent@
            && rows@[i].path@ != paths.checkpoint@
            && inside.ensures((&rows@[i], paths.original), false)
            && inside.ensures((&rows@[i], paths.moved), false) by {
            assert(!at_path(rows@, paths.parent@, i));
            assert(!at_path(rows@, paths.checkpoint@, i));
        }
        assert(read.ensures((), Ok(rows)));
    }
    Ok(())
}


}
