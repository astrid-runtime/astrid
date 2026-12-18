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

pub(super) open spec fn watermark_fences(children: Seq<branch::Pointer>, at: int) -> bool {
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

pub(super) open spec fn child_start(children: Seq<branch::Pointer>, parent_start: int, at: int) -> int {
    parent_start + crate::checkpoint_summary::counts(children, at as nat).0 as int
}

pub(super) open spec fn page_row_start(pages: Seq<Loaded>, count: nat) -> int
    decreases count,
{
    if count == 0 { 0 } else {
        page_row_start(pages, (count - 1) as nat) + pages[count - 1].node.summary().entries as int
    }
}

pub(super) proof fn page_rows_monotone(pages: Seq<Loaded>, a: nat, b: nat)
    requires a <= b <= pages.len(),
    ensures 0 <= page_row_start(pages, a) <= page_row_start(pages, b),
    decreases b,
{
    if b > 0 {
        page_rows_monotone(pages, if a < b { a } else { (b - 1) as nat }, (b - 1) as nat);
    }
}

pub(super) proof fn page_rows_step(pages: Seq<Loaded>, i: nat)
    requires i < pages.len(),
    ensures page_row_start(pages, i + 1) == page_row_start(pages, i) + pages[i as int].node.summary().entries,
{
    reveal_with_fuel(page_row_start, 2);
}

pub(super) proof fn child_rows_step(children: Seq<branch::Pointer>, start: int, i: int)
    requires 0 <= i < children.len(),
    ensures child_start(children, start, i + 1) == child_start(children, start, i) + children[i].totals.entries,
{
    reveal_with_fuel(crate::checkpoint_summary::counts, 2);
}

/// Sum the actual ordered child pointers emitted by one parent level.
proof fn sum_built_level_prefix(parents: Seq<Loaded>, count: nat)
    requires count <= parents.len(),
        forall|i: int| 0 <= i < parents.len() ==> {
            let page = #[trigger] parents[i];
            &&& page.node is Branch
            &&& page.node.summary().entries as nat == crate::checkpoint_summary::counts(
                page.node->Branch_0.children@, page.node->Branch_0.children@.len()).0
        },
    ensures page_row_start(parents, count) == pointer_rows(branch::level_children(parents, count),
        branch::level_children(parents, count).len()),
    decreases count,
{
    if count > 0 {
        let prior = (count - 1) as nat;
        sum_built_level_prefix(parents, prior);
        let page = parents[prior as int];
        let children = page.node->Branch_0.children@;
        let earlier = branch::level_children(parents, prior);
        let own = branch::child_images(children);
        sum_child_pointer_prefix(children, children.len());
        append_pointer_counts(earlier, own, own.len());
        reveal_with_fuel(branch::level_children, 2);
    } else {
        reveal_with_fuel(branch::level_children, 2);
    }
}

type PointerImage = (Seq<u8>, ObjectId, u16, crate::checkpoint_totals::NodeTotals);

spec fn pointer_rows(pointers: Seq<PointerImage>, count: nat) -> int
    decreases count,
{
    if count == 0 { 0 } else {
        pointer_rows(pointers, (count - 1) as nat) + pointers[count - 1].3.entries as int
    }
}

proof fn append_pointer_counts(left: Seq<PointerImage>, right: Seq<PointerImage>, count: nat)
    requires count <= right.len(),
    ensures pointer_rows(left + right, left.len() + count) == pointer_rows(left, left.len()) + pointer_rows(right, count),
    decreases count,
{
    if count > 0 {
        append_pointer_counts(left, right, (count - 1) as nat);
        assert((left + right)[left.len() + count - 1] == right[count - 1]);
    } else {
        assert((left + right).take(left.len() as int) =~= left);
        assert(left.take(left.len() as int) =~= left);
        pointer_counts_same_prefix(left + right, left, left.len());
    }
}

proof fn pointer_counts_same_prefix(left: Seq<PointerImage>, right: Seq<PointerImage>, count: nat)
    requires count <= left.len(), count <= right.len(), left.take(count as int) == right.take(count as int),
    ensures pointer_rows(left, count) == pointer_rows(right, count),
    decreases count,
{
    if count > 0 {
        let prior = (count - 1) as nat;
        assert(left.take(prior as int) =~= right.take(prior as int));
        assert(left.take(count as int)[count - 1] == left[count - 1]);
        assert(right.take(count as int)[count - 1] == right[count - 1]);
        assert(left[count - 1] == right[count - 1]);
        pointer_counts_same_prefix(left, right, prior);
    }
}

proof fn sum_child_pointer_prefix(children: Seq<branch::Pointer>, count: nat)
    requires count <= children.len(),
    ensures pointer_rows(branch::child_images(children), count) == crate::checkpoint_summary::counts(children, count).0,
    decreases count,
{
    if count > 0 {
        sum_child_pointer_prefix(children, (count - 1) as nat);
        assert(branch::child_images(children)[count - 1].3 == children[count - 1].totals);
    }
}

proof fn sum_page_pointer_prefix(pages: Seq<Loaded>, count: nat)
    requires count <= pages.len(),
    ensures pointer_rows(pages.map(|_: int, p: Loaded| branch::page_pointer_image(p)), count)
        == page_row_start(pages, count),
    decreases count,
{
    if count > 0 {
        sum_page_pointer_prefix(pages, (count - 1) as nat);
        let images = pages.map(|_: int, p: Loaded| branch::page_pointer_image(p));
        assert(images[count - 1] == branch::page_pointer_image(pages[count - 1]));
    }
}

/// A builder level's j-th child names the same first row in both the
/// parent-relative encoded interval and the flattened lower-level inventory.
pub(super) proof fn first_row_at_built_child(
    parents: Seq<Loaded>, lower: Seq<Loaded>, parent: int, child: int, keys: Seq<Seq<u8>>,
)
    requires 0 <= parent < parents.len(), parents[parent].node is Branch,
        0 <= child < parents[parent].node->Branch_0.children.len(),
        branch::level_children(parents, parents.len()) == lower.map(|_: int, p: Loaded| branch::page_pointer_image(p)),
        forall|i: int| 0 <= i < parents.len() ==> {
            let page = #[trigger] parents[i];
            &&& page.node is Branch
            &&& page.node.summary().entries as nat == crate::checkpoint_summary::counts(
                page.node->Branch_0.children@, page.node->Branch_0.children@.len()).0
        },
        forall|i: int| 0 <= i < lower.len() ==> {
            let page = #[trigger] lower[i];
            &&& 0 <= page_row_start(lower, i as nat) < keys.len()
            &&& page.node.lower() == keys[page_row_start(lower, i as nat)]
        },
    ensures {
        let children = parents[parent].node->Branch_0.children@;
        let start = child_start(children, page_row_start(parents, parent as nat), child);
        let flat = branch::level_children(parents, parent as nat).len() as int + child;
        &&& 0 <= start < keys.len()
        &&& children[child].lower_bound@ == keys[start]
        &&& 0 <= flat < lower.len()
        &&& start == page_row_start(lower, flat as nat)
        &&& crate::checkpoint_cache::pointer(children[child]) == branch::page_pointer_image(lower[flat])
    },
{
    let earlier = branch::level_children(parents, parent as nat);
    let children = parents[parent].node->Branch_0.children@;
    let own = branch::child_images(children);
    let through = earlier + own;
    assert(through == branch::level_children(parents, (parent + 1) as nat));
    level_child_prefix(parents, (parent + 1) as nat, parents.len());
    let all = lower.map(|_: int, p: Loaded| branch::page_pointer_image(p));
    assert(through.len() <= all.len());
    assert(all.take(through.len() as int) == through);
    let i = earlier.len() as int + child;
    assert(0 <= i < through.len());
    assert(all.take(through.len() as int)[i] == all[i]);
    assert(all[i] == through[i] && through[i] == own[child]);
    assert(all[i] == branch::page_pointer_image(lower[i]));
    sum_built_level_prefix(parents, parent as nat);
    sum_child_pointer_prefix(children, child as nat);
    append_pointer_counts(earlier, own, child as nat);
    assert(all.take(i) =~= through.take(i));
    pointer_counts_same_prefix(all, through, i as nat);
    sum_page_pointer_prefix(lower, i as nat);
    assert(page_row_start(lower, i as nat) == child_start(children, page_row_start(parents, parent as nat), child));
}

proof fn level_child_prefix(parents: Seq<Loaded>, a: nat, b: nat)
    requires a <= b <= parents.len(),
    ensures branch::level_children(parents, a).len() <= branch::level_children(parents, b).len(),
        branch::level_children(parents, b).take(branch::level_children(parents, a).len() as int)
        == branch::level_children(parents, a),
    decreases b - a,
{
    if a < b {
        level_child_prefix(parents, a, (b - 1) as nat);
        reveal_with_fuel(branch::level_children, 2);
        let earlier = branch::level_children(parents, a);
        let prior = branch::level_children(parents, (b - 1) as nat);
        let current = branch::level_children(parents, b);
        assert(prior.take(earlier.len() as int) == earlier);
        assert(earlier.len() <= prior.len());
        assert(current.take(earlier.len() as int) =~= prior.take(earlier.len() as int));
    } else {
        let current = branch::level_children(parents, b);
        assert(current.take(current.len() as int) =~= current);
    }
}

pub(super) open spec fn level_first_rows(pages: Seq<Loaded>, keys: Seq<Seq<u8>>) -> bool {
    forall|i: int| 0 <= i < pages.len() ==> {
        let page = #[trigger] pages[i];
        let start = page_row_start(pages, i as nat);
        &&& 0 <= start < keys.len()
        &&& page.node.lower() == keys[start]
    }
}

spec fn counted_leaves(pages: Seq<Loaded>) -> bool {
    forall|i: int| 0 <= i < pages.len() ==> {
        let page = #[trigger] pages[i];
        &&& page.node is Leaf
        &&& page.node->Leaf_0.entries.len() > 0
        &&& page.node.summary().entries == page.node->Leaf_0.entries.len()
    }
}

proof fn counted_leaf_prefix(pages: Seq<Loaded>, n: nat)
    requires n <= pages.len(), counted_leaves(pages),
    ensures coalesce::row_images(pages.take(n as int)).len() == page_row_start(pages, n),
    decreases n,
{
    let prefix = pages.take(n as int);
    reveal_with_fuel(coalesce::row_images, 2);
    if n > 0 {
        let prior = (n - 1) as nat;
        counted_leaf_prefix(pages, prior);
        assert(prefix.drop_last() =~= pages.take(prior as int));
        assert(prefix.last() == pages[prior as int]);
        assert(coalesce::leaf_images(prefix.last()).len() == prefix.last().node.summary().entries);
    } else {
        assert(prefix.len() == 0);
    }
}

proof fn leaf_rows_extend(pages: Seq<Loaded>, n: nat)
    requires n <= pages.len(),
    ensures
        coalesce::row_images(pages.take(n as int)).len() <= coalesce::row_images(pages).len(),
        coalesce::row_images(pages).take(coalesce::row_images(pages.take(n as int)).len() as int)
            == coalesce::row_images(pages.take(n as int)),
    decreases pages.len() - n,
{
    if n == pages.len() {
        assert(pages.take(n as int) =~= pages);
    } else {
        let prior = pages.drop_last();
        leaf_rows_extend(prior, n);
        assert(prior.take(n as int) =~= pages.take(n as int));
        reveal_with_fuel(coalesce::row_images, 2);
        let prefix = coalesce::row_images(pages.take(n as int));
        assert(coalesce::row_images(pages).take(prefix.len() as int)
            =~= coalesce::row_images(prior).take(prefix.len() as int));
    }
}

/// Produce the branch induction's base certificate from the exact flattened
/// output of the leaf rebuild and the entry counts of those admitted leaves.
proof fn first_rows_of_rebuilt_leaves(pages: Seq<Loaded>, rows: Seq<Row>)
    requires counted_leaves(pages), coalesce::row_images(pages) == window::images(rows),
    ensures level_first_rows(pages, rows.map(|_: int, row: Row| row.key@)),
{
    let keys = rows.map(|_: int, row: Row| row.key@);
    assert forall|i: int| 0 <= i < pages.len() implies {
        let page = #[trigger] pages[i];
        let start = page_row_start(pages, i as nat);
        &&& 0 <= start < keys.len()
        &&& page.node.lower() == keys[start]
    } by {
        let start = page_row_start(pages, i as nat);
        let through = pages.take(i + 1);
        let earlier = pages.take(i);
        counted_leaf_prefix(pages, i as nat);
        leaf_rows_extend(pages, (i + 1) as nat);
        assert(through.drop_last() =~= earlier);
        assert(through.last() == pages[i]);
        reveal_with_fuel(coalesce::row_images, 2);
        let combined = coalesce::row_images(through);
        let leaf = coalesce::leaf_images(pages[i]);
        assert(combined == coalesce::row_images(earlier) + leaf);
        assert(0 <= start < combined.len());
        assert(combined[start] == leaf[0]);
        let all = coalesce::row_images(pages);
        assert(all.take(combined.len() as int)[start] == all[start]);
        assert(all[start].0 == pages[i].node.lower());
        assert(window::images(rows)[start] == window::image(rows[start]));
    }
}

pub(super) open spec fn level_counts_valid(pages: Seq<Loaded>) -> bool {
    forall|i: int| 0 <= i < pages.len() ==> {
        let page = #[trigger] pages[i];
        &&& page.node is Branch
        &&& page.node.summary().entries as nat == crate::checkpoint_summary::counts(
            page.node->Branch_0.children@, page.node->Branch_0.children@.len()).0
    }
}

/// A successfully parsed native page has the row total needed by the
/// checkpoint layout proof. This is a fact about its decoded record.
proof fn parsed_page_counts<E, Validate: Fn(&[u8]) -> Result<(), E>>(
    record: &crate::ObjectRecord, page: Loaded, validate: Validate,
)
    requires crate::checkpoint_record::parsed(record, page.node, validate),
    ensures match page.node {
        crate::checkpoint_page::Node::Leaf(leaf) =>
            leaf.entries.len() > 0 && leaf.totals.entries == leaf.entries.len(),
        crate::checkpoint_page::Node::Branch(branch) =>
            branch.totals.entries as nat == crate::checkpoint_summary::counts(
                branch.children@, branch.children@.len()).0,
    },
{
    let fields = record.contents();
    match page.node {
        crate::checkpoint_page::Node::Leaf(leaf) => {
            let (h, start) = choose|h: crate::checkpoint_branch::Header, start: usize|
                #[trigger] crate::checkpoint_header::present(fields.2, crate::checkpoint_header::Kind::Leaf, h, start)
                && crate::checkpoint_leaf_record::body(fields.2, fields.3, start, h, validate, Ok(leaf));
            assert(crate::checkpoint_leaf_record::body(fields.2, fields.3, start, h, validate, Ok(leaf)));
            assert(h.count > 0);
        },
        crate::checkpoint_page::Node::Branch(branch) => {
            let (h, start) = choose|h: crate::checkpoint_branch::Header, start: usize|
                #[trigger] crate::checkpoint_header::present(fields.2, crate::checkpoint_header::Kind::Branch, h, start)
                && h.field_outcome(fields.2, fields.3, start, validate, Ok(branch));
            assert(h.field_outcome(fields.2, fields.3, start, validate, Ok(branch)));
        },
    }
}

proof fn inherit_first_row_key(page: Loaded, keys: Seq<Seq<u8>>, start: int)
    requires page.node is Branch, page.node->Branch_0.children.len() > 0,
        0 <= start < keys.len(), page.node->Branch_0.children@[0].lower_bound@ == keys[start],
    ensures page.node.lower() == keys[start],
{
    assert(page.node.lower() == page.node->Branch_0.children@[0].lower_bound@);
}

/// The root builder keeps the ordered child inventory at each lift. Extend
/// the leaf first-row certificate to every constructed branch level.
#[verifier::spinoff_prover]
#[verifier::rlimit(50)]
proof fn first_rows_at_built_level(
    levels: Seq<Seq<Loaded>>, base: Seq<Loaded>, root: Loaded, keys: Seq<Seq<u8>>, depth: int,
)
    requires branch::rooted(levels, base, root), 0 <= depth < levels.len(),
        level_first_rows(base, keys),
        forall|i: int| 0 < i < levels.len() ==> level_counts_valid(#[trigger] levels[i]),
    ensures level_first_rows(levels[depth], keys),
    decreases depth,
{
    if depth > 0 {
        let previous = depth - 1;
        first_rows_at_built_level(levels, base, root, keys, previous);
        let lower = levels[previous];
        let parents = levels[depth];
        assert(level_counts_valid(parents));
        assert(branch::branch_level(parents));
        assert(branch::level_children(parents, parents.len()) ==
            lower.map(|_: int, p: Loaded| branch::page_pointer_image(p)));
        assert forall|i: int| 0 <= i < parents.len() implies {
            let page = #[trigger] parents[i];
            let start = page_row_start(parents, i as nat);
            &&& 0 <= start < keys.len()
            &&& page.node.lower() == keys[start]
        } by {
            let parent = parents[i];
            assert(parent.node is Branch);
            assert(branch::page_children(parent).len() >= 2);
            assert(parent.node->Branch_0.children.len() > 0);
            first_row_at_built_child(parents, lower, i, 0, keys);
            assert(child_start(parent.node->Branch_0.children@, page_row_start(parents, i as nat), 0)
                == page_row_start(parents, i as nat));
            inherit_first_row_key(parent, keys, page_row_start(parents, i as nat));
        }
    }
}

/// Carry the exact physical leaf inventory through the branch builder's
/// rooted levels. Every level accounts for the same number of rows and
/// every page begins at the key named by its encoded lower bound.
proof fn rebuilt_checkpoint_row_layout(
    levels: Seq<Seq<Loaded>>, leaves: Seq<Loaded>, root: Loaded, rows: Seq<Row>, depth: int,
)
    requires branch::rooted(levels, leaves, root), 0 <= depth < levels.len(),
        counted_leaves(leaves), coalesce::row_images(leaves) == window::images(rows),
        forall|i: int| 0 < i < levels.len() ==> level_counts_valid(#[trigger] levels[i]),
    ensures
        level_first_rows(levels[depth], rows.map(|_: int, row: Row| row.key@)),
        page_row_start(levels[depth], levels[depth].len()) == rows.len(),
    decreases depth,
{
    let current = levels[depth];
    if depth == 0 {
        first_rows_of_rebuilt_leaves(leaves, rows);
        counted_leaf_prefix(leaves, leaves.len());
        assert(leaves.take(leaves.len() as int) =~= leaves);
    } else {
        let lower = levels[depth - 1];
        rebuilt_checkpoint_row_layout(levels, leaves, root, rows, depth - 1);
        first_rows_of_rebuilt_leaves(leaves, rows);
        first_rows_at_built_level(levels, leaves, root, rows.map(|_: int, row: Row| row.key@), depth);
        assert(level_counts_valid(current));
        let children = branch::level_children(current, current.len());
        assert(children == lower.map(|_: int, p: Loaded| branch::page_pointer_image(p)));
        sum_built_level_prefix(current, current.len());
        sum_page_pointer_prefix(lower, lower.len());
        assert(children.len() == lower.len());
    }
}

/// A retained record graph that decodes to the built pages supplies the
/// count premises of the layout proof directly from the decoder contract.
#[verifier::rlimit(35)]
pub(super) proof fn decoded_checkpoint_row_layout<E, Validate: Fn(&[u8]) -> Result<(), E>>(
    levels: Seq<Seq<Loaded>>, leaves: Seq<Loaded>, root: Loaded, rows: Seq<Row>,
    records: Map<ObjectId, crate::ObjectRecord>, validate: Validate, depth: int,
)
    requires branch::rooted(levels, leaves, root), 0 <= depth < levels.len(),
        coalesce::row_images(leaves) == window::images(rows),
        forall|i: int| 0 <= i < leaves.len() ==> (#[trigger] leaves[i]).node is Leaf,
        forall|level: int, i: int| 0 <= level < levels.len() && 0 <= i < levels[level].len() ==> {
            let page = #[trigger] levels[level][i];
            &&& records.contains_key(page.object)
            &&& crate::checkpoint_record::parsed(&records[page.object], page.node, validate)
        },
    ensures level_first_rows(levels[depth], rows.map(|_: int, row: Row| row.key@)),
        page_row_start(levels[depth], levels[depth].len()) == rows.len(),
        depth > 0 ==> level_counts_valid(levels[depth]),
{
    hide(crate::checkpoint_record::parsed);
    hide(crate::checkpoint_leaf_record::body);
    assert(levels[0] == leaves);
    assert forall|i: int| 0 <= i < leaves.len() implies {
        let page = #[trigger] leaves[i];
        &&& page.node is Leaf
        &&& page.node->Leaf_0.entries.len() > 0
        &&& page.node.summary().entries == page.node->Leaf_0.entries.len()
    } by {
        let built = levels[0][i];
        assert(levels[0][i] == leaves[i]);
        let page = leaves[i];
        assert(records.contains_key(built.object));
        assert(crate::checkpoint_record::parsed(&records[built.object], built.node, validate));
        parsed_page_counts(&records[page.object], page, validate);
    }
    assert forall|level: int| 0 < level < levels.len() implies level_counts_valid(#[trigger] levels[level]) by {
        let pages = levels[level];
        let lower = levels[level - 1];
        assert(lower.len() > pages.len() > 0);
        assert(branch::branch_level(pages));
        assert forall|i: int| 0 <= i < pages.len() implies {
            let page = #[trigger] pages[i];
            &&& page.node is Branch
            &&& page.node.summary().entries as nat == crate::checkpoint_summary::counts(
                page.node->Branch_0.children@, page.node->Branch_0.children@.len()).0
        } by {
            let built = levels[level][i];
            assert(levels[level][i] == pages[i]);
            let page = pages[i];
            assert(branch::page_children(page).len() >= 2);
            assert(records.contains_key(built.object));
            assert(crate::checkpoint_record::parsed(&records[built.object], built.node, validate));
            parsed_page_counts(&records[page.object], page, validate);
        }
    }
    rebuilt_checkpoint_row_layout(levels, leaves, root, rows, depth);
}

proof fn transfer_page_reference(
    source: Seq<crate::ObjectReference>, target: Seq<crate::ObjectReference>,
    at: int, expected: (Seq<u8>, ObjectId, crate::ReferenceKind),
)
    requires 0 <= at < source.len(), at < target.len(),
        source[at].fields() == target[at].fields(),
        source[at].fields() == expected,
    ensures target[at].fields() == expected,
{
}

#[verifier::spinoff_prover]
pub(super) proof fn transfer_page_parse<E, Validate: Fn(&[u8]) -> Result<(), E>>(
    page: Loaded, from_disk: &crate::ObjectRecord, original: &crate::ObjectRecord, validate: Validate,
)
    requires from_disk.contents().2 == original.contents().2,
        from_disk.contents().3.len() == original.contents().3.len(),
        forall|i: int| 0 <= i < original.contents().3.len() ==>
            #[trigger] original.contents().3[i].fields() == from_disk.contents().3[i].fields(),
        from_disk.contents().0 == original.contents().0,
        crate::checkpoint_record::parsed(original, page.node, validate),
    ensures crate::checkpoint_record::parsed(from_disk, page.node, validate),
{
    use crate::{checkpoint_branch, checkpoint_header as header, checkpoint_leaf_record as leaf};
    let bytes = original.contents().2;
    let source = original.contents().3;
    let target = from_disk.contents().3;
    match page.node {
        crate::checkpoint_page::Node::Leaf(decoded) => {
            let (h, start) = choose|h: checkpoint_branch::Header, start: usize|
                #[trigger] header::present(bytes, header::Kind::Leaf, h, start)
                && leaf::body(bytes, source, start, h, validate, Ok(decoded));
            let rows = decoded.entries@;
            let end = (bytes.len() as usize, source.len() as usize);
            let paths = choose|paths: Seq<(usize, usize)>|
                #[trigger] crate::checkpoint_entries::layout(bytes, source, start, end, rows, paths, validate);
            assert forall|i: int| 0 <= i < rows.len() implies
                crate::checkpoint_entries::row_at(bytes, target, i, paths[i], paths[i + 1], #[trigger] rows[i], validate)
            by {
                assert(crate::checkpoint_entries::row_at(bytes, source, i, paths[i], paths[i + 1], rows[i], validate));
                if rows[i].value is Spilled {
                    let at = paths[i].1 as int;
                    assert(0 <= at < source.len());
                    transfer_page_reference(source, target, at, source[at].fields());
                }
            }
            assert(crate::checkpoint_entries::layout(bytes, target, start, end, rows, paths, validate));
            assert(leaf::body(bytes, target, start, h, validate, Ok(decoded)));
        },
        crate::checkpoint_page::Node::Branch(decoded) => {
            let (h, start) = choose|h: checkpoint_branch::Header, start: usize|
                #[trigger] header::present(bytes, header::Kind::Branch, h, start)
                && h.field_outcome(bytes, source, start, validate, Ok(decoded));
            let rows = decoded.children@;
            let end = bytes.len() as usize;
            let paths = choose|paths: Seq<usize>|
                #[trigger] checkpoint_branch::layout(bytes, source, start, end, decoded.level, rows, paths, validate);
            assert forall|i: int| 0 <= i < rows.len() implies checkpoint_branch::row_at(
                bytes, target, i, paths[i], paths[i + 1], decoded.level, #[trigger] rows[i], validate)
            by {
                assert(checkpoint_branch::row_at(bytes, source, i, paths[i], paths[i + 1], decoded.level, rows[i], validate));
                assert(0 <= i < source.len());
                transfer_page_reference(source, target, i, source[i].fields());
            }
            assert(checkpoint_branch::layout(bytes, target, start, end, decoded.level, rows, paths, validate));
            assert(h.field_outcome(bytes, target, start, validate, Ok(decoded)));
        },
    }
}

/// Transfer the built-page certificates to the records actually recovered
/// at those object IDs. Compare the full contents, including references.
#[verifier::rlimit(25)]
proof fn recovered_checkpoint_row_layout<E, Validate: Fn(&[u8]) -> Result<(), E>>(
    levels: Seq<Seq<Loaded>>, leaves: Seq<Loaded>, root: Loaded, rows: Seq<Row>,
    built: Map<ObjectId, crate::ObjectRecord>, recovered: Map<ObjectId, crate::ObjectRecord>,
    validate: Validate, depth: int,
)
    requires branch::rooted(levels, leaves, root), 0 <= depth < levels.len(),
        coalesce::row_images(leaves) == window::images(rows),
        forall|i: int| 0 <= i < leaves.len() ==> (#[trigger] leaves[i]).node is Leaf,
        forall|level: int, i: int| 0 <= level < levels.len() && 0 <= i < levels[level].len() ==> {
            let page = #[trigger] levels[level][i];
            &&& built.contains_key(page.object)
            &&& recovered.contains_key(page.object)
            &&& crate::checkpoint_record::parsed(&built[page.object], page.node, validate)
            &&& recovered[page.object].same_contents(&built[page.object])
        },
    ensures level_first_rows(levels[depth], rows.map(|_: int, row: Row| row.key@)),
        page_row_start(levels[depth], levels[depth].len()) == rows.len(),
{
    hide(crate::checkpoint_record::parsed);
    assert forall|level: int, i: int| 0 <= level < levels.len() && 0 <= i < levels[level].len() implies {
        let page = #[trigger] levels[level][i];
        &&& recovered.contains_key(page.object)
        &&& crate::checkpoint_record::parsed(&recovered[page.object], page.node, validate)
    } by {
        let page = levels[level][i];
        let from_disk = recovered[page.object];
        let original = built[page.object];
        transfer_page_parse(page, &from_disk, &original, validate);
    }
    decoded_checkpoint_row_layout(levels, leaves, root, rows, recovered, validate, depth);
}

/// Take each page from the authenticated root preload at its recovered index
/// location. The remaining persistence premise concerns these exact bytes.
#[verifier::spinoff_prover]
proof fn checkpoint_layout_from_recovered_arena<P: Ord, E, K, Validate: Fn(&[u8]) -> Result<(), E>, Check: Fn(&[u8]) -> Option<K>>(
    levels: Seq<Seq<Loaded>>, leaves: Seq<Loaded>, root: Loaded, rows: Seq<Row>,
    built: Map<ObjectId, crate::ObjectRecord>, recovered: &crate::hosted_recovered_roots::Loaded<P>,
    image: Seq<u8>, index: Map<ObjectId, crate::ArenaLocation>, scheme: crate::root_wire::Scheme,
    system: P, head: ObjectId, delta_depth: u64, version: crate::ObjectFormatVersion, check: Check,
    slots: Map<Seq<u8>, Option<crate::checkpoint_fold::SlotView>>,
    steps: Seq<crate::delta_chain::Step>, end: Option<ObjectId>, validate: Validate, depth: int,
    leaf_index: int, leaf_rows: Seq<Row>, namespace: u64, minimum: u64,
)
    requires branch::rooted(levels, leaves, root), 0 <= depth < levels.len(),
        coalesce::row_images(leaves) == window::images(rows),
        0 <= leaf_index < leaves.len(), built.contains_key(leaves[leaf_index].object),
        crate::checkpoint_leaf_record::encoded(built[leaves[leaf_index].object], version, leaf_rows),
        crate::hosted_checkpoint_cold_slot::contains_watermark(leaf_rows, namespace, minimum),
        forall|i: int| 0 <= i < leaves.len() ==> (#[trigger] leaves[i]).node is Leaf,
        scheme.algorithm@ != seq![0u8, 0u8], scheme.construction@ != seq![0u8, 0u8],
        crate::hosted_recovered_roots::retained(recovered, image, index, scheme),
        crate::hosted_checkpoint_compaction::recovered_kv_head(recovered, system, head),
        crate::hosted_checkpoint_compaction::authenticated_chain(
            recovered, image, index, scheme, head, Some(root.object), delta_depth,
            version, check, slots, steps, end,
        ),
        forall|level: int, i: int| 0 <= level < levels.len() && 0 <= i < levels[level].len() ==> {
            let page = #[trigger] levels[level][i];
            let id = page.object;
            &&& built.contains_key(id)
            &&& crate::checkpoint_record::parsed(&built[id], page.node, validate)
            &&& crate::ObjectRecord::labels_ordered(built[id].contents().3)
            &&& recovered.records@.contains_key(id) ==> {
                &&& index.contains_key(id)
                &&& {
                    let loc = index[id];
                    let start = loc.offset as int + 52;
                    &&& loc.payload_len <= usize::MAX
                    &&& start + loc.payload_len <= image.len()
                    &&& image.subrange(start, start + loc.payload_len)
                        == crate::recovered_record::encoding(scheme, id, built[id])
                }
            }
        },
    ensures end.is_some(), level_first_rows(levels[depth], rows.map(|_: int, row: Row| row.key@)),
        page_row_start(levels[depth], levels[depth].len()) == rows.len(),
        forall|record: crate::ObjectRecord| #[trigger] crate::hosted_checkpoint_cold_slot::retained_page(
            recovered, image, index, scheme, leaves[leaf_index].object, record,
        ) ==> crate::checkpoint_leaf_record::encoded(record, version, leaf_rows)
            && crate::hosted_checkpoint_cold_slot::contains_watermark(leaf_rows, namespace, minimum),
        forall|level: int, i: int| 0 <= level < levels.len() && 0 <= i < levels[level].len() ==> {
            let page = #[trigger] levels[level][i];
            let id = page.object;
            &&& recovered.records@.contains_key(id)
            &&& recovered.records@[id].same_contents(&built[id])
        },
{
    hide(crate::checkpoint_record::parsed);
    hide(crate::verified_record::record_at);
    hide(crate::recovered_record::encoding);
    let (component, totals) = crate::hosted_checkpoint_compaction::authenticated_checkpoint_projection(
        recovered, image, index, scheme, head, root.object, delta_depth, version, check, slots, steps, end,
    );
    crate::hosted_checkpoint_recovered_closure::retain_projection_root(
        recovered, image, index, scheme, component, root.object, version, totals,
    );
    assert forall|level: int, i: int| 0 <= level < levels.len() && 0 <= i < levels[level].len() implies {
        let page = #[trigger] levels[level][i];
        let id = page.object;
        &&& built.contains_key(id) && recovered.records@.contains_key(id)
        &&& crate::checkpoint_record::parsed(&built[id], page.node, validate)
        &&& recovered.records@[id].same_contents(&built[id])
    } by {
        let page = levels[level][i];
        let id = page.object;
        crate::hosted_checkpoint_recovered_closure::retain_checkpoint_level(
            recovered, image, index, scheme, levels, leaves, root, level, built, validate,
        );
        assert(recovered.records@.contains_key(id) && index.contains_key(id));
        let loc = index[id];
        let record = recovered.records@[id];
        assert(crate::hosted_journal_history::media_record(image, (id, loc), scheme, record));
        crate::hosted_journal_history::indexed_payload_record(image, (id, loc), scheme, record);
        let start = loc.offset as int + 52;
        let bytes = image.subrange(start, start + loc.payload_len);
        assert(bytes.len() == loc.payload_len);
        let original = built[id];
        crate::hosted_record_roundtrip::canonical_shape(bytes, original, scheme, id);
        crate::hosted_record_roundtrip::unique_record(bytes, scheme, record, original);
    }
    assert(levels[0][leaf_index] == leaves[leaf_index]);
    let leaf = leaves[leaf_index].object;
    assert(recovered.records@[leaf].same_contents(&built[leaf]));
    crate::hosted_checkpoint_cold_slot::retained_leaf_encoding(
        recovered, image, index, scheme, leaf, built[leaf], version, leaf_rows,
    );
    recovered_checkpoint_row_layout(
        levels, leaves, root, rows, built, recovered.records@, validate, depth,
    );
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
pub(super) proof fn watermark_fences_from_branch_summary(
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

pub(super) proof fn parent_in_level(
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
