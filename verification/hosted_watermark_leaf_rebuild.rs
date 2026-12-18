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
