//! Preserve the folded mount watermark through the production leaf rebuild.
use vstd::prelude::*;
use crate::{ObjectId, checkpoint_branch_writer as branch, checkpoint_coalesce as coalesce, checkpoint_descent::{self as descent, Loaded},
    checkpoint_entries::Row, checkpoint_leaf_rebuild as rebuild, checkpoint_partition as partition,
    checkpoint_window as window, hosted_mount_generation::mount_watermark_address};

verus! {

spec fn leaf_path(path: Seq<Loaded>, leaf: Loaded, root: Loaded) -> bool {
    &&& path.len() > 0 && path.first() == leaf && path.last() == root
    &&& forall|i: int| 0 <= i < path.len() - 1 ==>
        branch::page_children(#[trigger] path[i + 1]).contains(branch::page_pointer_image(path[i]))
}

spec fn watermark_fences(children: Seq<branch::Pointer>, at: int) -> bool {
    &&& 0 <= at < children.len()
    &&& (at > 0 ==> !crate::encoding::below(mount_watermark_address(), children[at].lower_bound@))
    &&& (at + 1 < children.len() ==> crate::encoding::below(mount_watermark_address(), children[at + 1].lower_bound@))
}

/// Physical child pointers name the first row of their subtrees in one
/// ordered stream. The positions determine the key bounds for descent.
spec fn child_row_starts(children: Seq<branch::Pointer>, starts: Seq<int>, keys: Seq<Seq<u8>>) -> bool {
    &&& starts.len() == children.len()
    &&& forall|i: int| 0 <= i < children.len() ==> {
        let row = #[trigger] starts[i];
        &&& 0 <= row < keys.len()
        &&& children[i].lower_bound@ == keys[row]
        &&& i + 1 < children.len() ==> row < starts[i + 1]
    }
}

spec fn child_start(children: Seq<branch::Pointer>, parent_start: int, at: int) -> int {
    parent_start + crate::checkpoint_summary::counts(children, at as nat).0 as int
}

/// The production branch summary counts the entries preceding each child.
/// Positive child counts make these adjacent intervals disjoint.
proof fn child_intervals_from_summary(
    children: Seq<branch::Pointer>, keys: Seq<Seq<u8>>, parent_start: int,
) -> (starts: Seq<int>)
    requires 0 <= parent_start,
        child_start(children, parent_start, children.len() as int) <= keys.len(),
        forall|i: int| 0 <= i < children.len() ==> {
            let child = #[trigger] children[i];
            &&& child.totals.entries > 0
            &&& child.lower_bound@ == keys[child_start(children, parent_start, i)]
        },
    ensures child_row_starts(children, starts, keys),
        forall|i: int| 0 <= i < starts.len() ==>
            #[trigger] starts[i] == child_start(children, parent_start, i),
{
    let starts = Seq::new(children.len(), |i: int| child_start(children, parent_start, i));
    assert forall|i: int| 0 <= i < children.len() implies {
        let row = #[trigger] starts[i];
        &&& 0 <= row < keys.len()
        &&& children[i].lower_bound@ == keys[row]
        &&& i + 1 < children.len() ==> row < starts[i + 1]
    } by {
        let row = starts[i];
        let next = child_start(children, parent_start, i + 1);
        assert(next == row + children[i].totals.entries as int) by {
            reveal_with_fuel(crate::checkpoint_summary::counts, 2);
        };
        crate::checkpoint_summary::entry_count_prefix(children, (i + 1) as nat, children.len());
        assert(next <= keys.len());
        if i + 1 < children.len() {
            assert(starts[i + 1] == next);
        }
    }
    starts
}

proof fn watermark_fences_from_row_starts(
    children: Seq<branch::Pointer>, starts: Seq<int>, keys: Seq<Seq<u8>>, at: int, row: int,
)
    requires child_row_starts(children, starts, keys),
        0 <= at < children.len(), starts[at] <= row < keys.len(),
        at + 1 < children.len() ==> row < starts[at + 1],
        keys[row] == mount_watermark_address(),
        forall|i: int, j: int| 0 <= i < j < keys.len() ==>
            crate::encoding::below(#[trigger] keys[i], #[trigger] keys[j]),
    ensures watermark_fences(children, at),
{
    let lower = starts[at];
    assert(children[at].lower_bound@ == keys[lower]);
    if lower < row {
        assert(crate::encoding::below(keys[lower], keys[row]));
        crate::byte_order::strict_order(keys[lower], keys[row]);
    } else {
        assert(lower == row);
        crate::byte_order::strict_order(keys[row], keys[row]);
        assert(!crate::encoding::below(keys[row], keys[row]));
    }
    if at + 1 < children.len() {
        let upper = starts[at + 1];
        assert(children[at + 1].lower_bound@ == keys[upper]);
        assert(crate::encoding::below(keys[row], keys[upper]));
    }
}

/// A child interval now uses the same entry counts that its encoded branch
/// advertises. Its end is excluded, including for the final child.
proof fn watermark_fences_from_branch_summary(
    children: Seq<branch::Pointer>, keys: Seq<Seq<u8>>, parent_start: int, at: int, row: int,
)
    requires 0 <= parent_start, 0 <= at < children.len(),
        child_start(children, parent_start, children.len() as int) <= keys.len(),
        0 <= row < keys.len(), keys[row] == mount_watermark_address(),
        child_start(children, parent_start, at) <= row < child_start(children, parent_start, at + 1),
        forall|i: int| 0 <= i < children.len() ==> {
            let child = #[trigger] children[i];
            &&& child.totals.entries > 0
            &&& child.lower_bound@ == keys[child_start(children, parent_start, i)]
        },
        forall|i: int, j: int| 0 <= i < j < keys.len() ==>
            crate::encoding::below(#[trigger] keys[i], #[trigger] keys[j]),
    ensures watermark_fences(children, at),
{
    let starts = child_intervals_from_summary(children, keys, parent_start);
    watermark_fences_from_row_starts(children, starts, keys, at, row);
}

spec fn path_row_starts(path: Seq<Loaded>, starts: Seq<Seq<int>>, keys: Seq<Seq<u8>>, row: int) -> bool {
    &&& starts.len() + 1 == path.len()
    &&& forall|i: int| 0 <= i < starts.len() ==> {
        let rows = #[trigger] starts[i];
        &&& path[i + 1].node is Branch
        &&& child_row_starts(path[i + 1].node->Branch_0.children@, rows, keys)
        &&& exists|j: int| 0 <= j < rows.len()
            && crate::checkpoint_cache::pointer(#[trigger] path[i + 1].node->Branch_0.children@[j])
                == branch::page_pointer_image(path[i])
            && rows[j] <= row && (j + 1 < rows.len() ==> row < rows[j + 1])
    }
}

/// Derive key fences for all hops from the physical subtree row ranges.
proof fn watermark_fences_along_path(path: Seq<Loaded>, starts: Seq<Seq<int>>, keys: Seq<Seq<u8>>, row: int)
    requires path_row_starts(path, starts, keys, row),
        0 <= row < keys.len(), keys[row] == mount_watermark_address(),
        forall|i: int, j: int| 0 <= i < j < keys.len() ==>
            crate::encoding::below(#[trigger] keys[i], #[trigger] keys[j]),
    ensures forall|i: int| 0 <= i < path.len() - 1 ==> {
        let parent = #[trigger] path[i + 1];
        &&& parent.node is Branch
        &&& exists|j: int| #[trigger] watermark_fences(parent.node->Branch_0.children@, j)
            && crate::checkpoint_cache::pointer(parent.node->Branch_0.children@[j])
                == branch::page_pointer_image(path[i])
    },
{
    assert forall|i: int| 0 <= i < path.len() - 1 implies {
        let parent = #[trigger] path[i + 1];
        &&& parent.node is Branch
        &&& exists|j: int| #[trigger] watermark_fences(parent.node->Branch_0.children@, j)
            && crate::checkpoint_cache::pointer(parent.node->Branch_0.children@[j])
                == branch::page_pointer_image(path[i])
    } by {
        let rows = starts[i];
        let children = path[i + 1].node->Branch_0.children@;
        assert(child_row_starts(children, rows, keys));
        let at = choose|j: int| 0 <= j < rows.len()
            && crate::checkpoint_cache::pointer(#[trigger] children[j]) == branch::page_pointer_image(path[i])
            && rows[j] <= row && (j + 1 < rows.len() ==> row < rows[j + 1]);
        watermark_fences_from_row_starts(children, rows, keys, at, row);
    }
}

/// Check that production's binary search chooses the fenced child and that
/// the resulting descent address admits the exact rebuilt child page.
fn select_watermark_child(children: &[branch::Pointer], key: &[u8],
    parent_address: descent::Address, parent_level: u16,
    Ghost(at): Ghost<int>, Ghost(child): Ghost<Loaded>,
) -> (selected: usize)
    requires key@ == mount_watermark_address(),
        crate::checkpoint_summary::ordered(children@, children@.len()),
        watermark_fences(children@, at),
        crate::checkpoint_cache::pointer(children@[at]) == branch::page_pointer_image(child),
        descent::level_ok(parent_address, parent_level, children@[at]),
    ensures selected == at, descent::routes(children@, key@, selected as int),
        crate::checkpoint_cache::pointer(children@[selected as int]) == branch::page_pointer_image(child),
        descent::level_ok(parent_address, parent_level, children@[selected as int]),
        crate::checkpoint_page::agrees(crate::checkpoint_range::Page::Child(children@[selected as int]), child),
{
    let selected = crate::checkpoint_point::child(children, key);
    proof {
        if (selected as int) < at {
            assert(crate::encoding::below(key@, children@[at].lower_bound@));
        }
        if at < selected as int {
            assert(!crate::encoding::below(key@, children@[at + 1].lower_bound@));
        }
    }
    selected
}

proof fn parent_in_level(
    level: Seq<Loaded>, count: nat, child: Loaded,
) -> (parent: Loaded)
    requires count <= level.len(),
        branch::level_children(level, count).contains(branch::page_pointer_image(child)),
    ensures level.take(count as int).contains(parent),
        branch::page_children(parent).contains(branch::page_pointer_image(child)),
    decreases count,
{
    reveal_with_fuel(branch::level_children, 2);
    assert(count > 0);
    let last = level[count - 1];
    let key = branch::page_pointer_image(child);
    if branch::page_children(last).contains(key) {
        assert(level.take(count as int)[count - 1] == last);
        last
    } else {
        let prior = branch::level_children(level, (count - 1) as nat);
        let joined = prior + branch::page_children(last);
        assert(joined.contains(key));
        let index = choose|i: int| 0 <= i < joined.len() && joined[i] == key;
        assert(index < prior.len());
        assert(prior[index] == key);
        let parent = parent_in_level(level, (count - 1) as nat, child);
        let prefix = level.take(count - 1);
        let i = choose|i: int| 0 <= i < count - 1 && #[trigger] prefix[i] == parent;
        assert(level[i] == prefix[i]);
        assert(level.take(count as int)[i] == parent);
        parent
    }
}

proof fn path_from_rebuilt_leaf(
    levels: Seq<Seq<Loaded>>, base: Seq<Loaded>, root: Loaded,
    leaf: Loaded, depth: int,
) -> (path: Seq<Loaded>)
    requires branch::rooted(levels, base, root), base.contains(leaf), 0 <= depth < levels.len(),
    ensures leaf_path(path, leaf, path.last()), levels[depth].contains(path.last()),
    decreases depth,
{
    if depth == 0 {
        seq![leaf]
    } else {
        let prior = path_from_rebuilt_leaf(levels, base, root, leaf, depth - 1);
        let child = prior.last();
        let lower = levels[depth - 1];
        let upper = levels[depth];
        let i = choose|i: int| 0 <= i < lower.len() && #[trigger] lower[i] == child;
        let pointers = lower.map(|_: int, p: Loaded| branch::page_pointer_image(p));
        assert(pointers[i] == branch::page_pointer_image(child));
        assert(branch::level_children(upper, upper.len()) == pointers);
        let parent = parent_in_level(upper, upper.len(), child);
        assert(upper.take(upper.len() as int) =~= upper);
        let path = prior.push(parent);
        assert forall|j: int| 0 <= j < path.len() - 1 implies
            branch::page_children(#[trigger] path[j + 1]).contains(branch::page_pointer_image(path[j])) by {
            if j + 1 < prior.len() {
                assert(path[j + 1] == prior[j + 1] && path[j] == prior[j]);
            } else {
                assert(path[j + 1] == parent && path[j] == child);
            }
        }
        path
    }
}

/// A successful production root build supplies the rooted level witness.
/// Starting from the rebuilt leaf's exact slot, retain all pointer hops.
proof fn root_reaches_watermark_leaf(
    levels: Seq<Seq<Loaded>>, base: Seq<Loaded>, root: Loaded, leaf: Loaded,
    local_row: int, bytes: Seq<u8>,
) -> (path: Seq<Loaded>)
    requires branch::rooted(levels, base, root),
        base.contains(leaf), 0 <= local_row < coalesce::leaf_images(leaf).len(),
        coalesce::leaf_images(leaf)[local_row] == (mount_watermark_address(), Ok(bytes)),
    ensures leaf_path(path, leaf, root),
        coalesce::leaf_images(path.first())[local_row] == (mount_watermark_address(), Ok(bytes)),
{
    let path = path_from_rebuilt_leaf(levels, base, root, leaf, levels.len() as int - 1);
    assert(levels.last() == seq![root]);
    assert(path.last() == root);
    path
}

/// The selected slot reaches the same position in the rebuilt leaf stream.
/// Reusing windows, packing new pages and merging pages preserve that order.
fn rebuild_watermark_leaves<S, E, Read, Pack, Fit, Emit>(
    initial: S, rows: Vec<Row>, leaves: &[partition::Boundary], ordinal: usize,
    read: Read, pack: Pack, fits: Fit, emit: Emit, shape: E,
    Ghost(expected): Ghost<Seq<u8>>,
) -> (out: Result<(S, Vec<Loaded>), E>)
    where Read: Fn(S, ObjectId) -> Result<(S, Loaded), E> + Copy,
        Pack: Fn(S, Vec<Row>) -> Result<(S, Vec<Loaded>), E> + Copy,
        Fit: Fn(&[Row]) -> Result<bool, E>,
        Emit: Fn(S, &[Row]) -> Result<(S, Loaded), E>,
    requires !leaves.is_empty(), ordinal < rows.len(),
        window::image(rows@[ordinal as int]) == (mount_watermark_address(), Ok(expected)),
        forall|s: S, id: ObjectId| #[trigger] read.requires((s, id)),
        forall|s: S, input: Vec<Row>| #[trigger] pack.requires((s, input)),
        forall|s: S, input: Vec<Row>, next: S, pages: Vec<Loaded>|
            #[trigger] pack.ensures((s, input), Ok((next, pages))) ==>
                coalesce::row_images(pages@) == window::images(input@),
        forall|candidate: &[Row]| #[trigger] fits.requires((candidate,)),
        forall|s: S, input: &[Row]| #[trigger] emit.requires((s, input)),
        forall|s: S, input: &[Row], next: S, page: Loaded|
            #[trigger] emit.ensures((s, input), Ok((next, page))) ==>
                page.node is Leaf && coalesce::leaf_images(page) == window::images(input@),
    ensures out matches Ok((_, pages)) ==> {
        &&& coalesce::row_images(pages@) == window::images(rows@)
        &&& coalesce::row_images(pages@)[ordinal as int] == (mount_watermark_address(), Ok(expected))
    },
{
    let ghost source = rows@;
    let windows = partition::partition(rows, leaves);
    assert(partition::joined(windows@) == source);
    let (state, rebuilt) = match rebuild::build(initial, leaves, windows, read, pack) {
        Ok(result) => result,
        Err(rebuild::Error::Source(error)) => return Err(error),
        Err(_) => return Err(shape),
    };
    let (state, pages) = match coalesce::coalesce(state, rebuilt, fits, emit) {
        Ok(result) => result,
        Err(coalesce::Error::Source(error)) => return Err(error),
        Err(_) => return Err(shape),
    };
    assert(coalesce::row_images(pages@)[ordinal as int] == window::image(source[ordinal as int]));
    Ok((state, pages))
}

}
