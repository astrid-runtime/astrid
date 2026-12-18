//! Connect the constructed checkpoint tree to the admitted cold recovery closure.
use crate::{
    ArenaLocation, ObjectId, ObjectRecord, checkpoint_branch as branch,
    checkpoint_branch_writer as writer, checkpoint_descent::Loaded as Page,
    checkpoint_header as header, hosted_recovered_roots as recovery,
    root_wire::Scheme, hosted_watermark_leaf_rebuild as layout,
};
use vstd::prelude::*;

verus! {

/// The projection record owns the exact checkpoint root selected by its decoder.
pub(super) proof fn retain_projection_root<P: Ord>(
    recovered: &recovery::Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, component: ObjectId, root: ObjectId, version: crate::ObjectFormatVersion,
    totals: crate::checkpoint_totals::NodeTotals,
)
    requires recovery::retained(recovered, image, index, scheme),
        recovered.records@.contains_key(component),
        crate::projection_record::checkpoint_contents(
            recovered.records@[component], version, crate::projection_record::ROOT_LABEL@, Some(root), totals,
        ),
    ensures recovered.records@.contains_key(root), index.contains_key(root),
{
    let refs = recovered.records@[component].contents().3;
    crate::hosted_kv_root_publication::owning_child(refs, 0);
    assert(crate::journal_preload::outgoing(recovered.records@, component).contains(root));
    assert(crate::journal_preload::outgoing(recovered.records@, component).subset_of(recovered.known@));
}

proof fn retain_child<P: Ord, E, Validate: Fn(&[u8]) -> Result<(), E>>(
    recovered: &recovery::Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, parent: Page, child: Page, source: ObjectRecord, validate: Validate,
)
    requires recovery::retained(recovered, image, index, scheme),
        recovered.records@.contains_key(parent.object),
        writer::page_children(parent).contains(writer::page_pointer_image(child)),
        crate::checkpoint_record::parsed(&source, parent.node, validate),
        recovered.records@[parent.object].same_contents(&source),
    ensures recovered.records@.contains_key(child.object), index.contains_key(child.object),
{
    assert(parent.node is Branch);
    let decoded = parent.node->Branch_0;
    let children = decoded.children@;
    let pointers = writer::page_children(parent);
    let i = choose|i: int| 0 <= i < pointers.len() && #[trigger] pointers[i] == writer::page_pointer_image(child);
    assert(children[i].object == child.object);
    let fields = source.contents();
    let (h, start) = choose|h: branch::Header, start: usize|
        #[trigger] header::present(fields.2, header::Kind::Branch, h, start)
        && h.field_outcome(fields.2, fields.3, start, validate, Ok(decoded));
    let paths = choose|p: Seq<usize>| #[trigger] branch::layout(
        fields.2, fields.3, start, fields.2.len() as usize, decoded.level, children, p, validate,
    );
    assert(branch::row_at(fields.2, fields.3, i, paths[i], paths[i + 1], decoded.level, children[i], validate));
    let actual = recovered.records@[parent.object].contents().3;
    assert(actual[i].fields() == fields.3[i].fields());
    crate::hosted_kv_root_publication::owning_child(actual, i);
    assert(crate::journal_preload::outgoing(recovered.records@, parent.object).contains(child.object));
    assert(crate::journal_preload::outgoing(recovered.records@, parent.object).subset_of(recovered.known@));
}

/// Root membership suffices for every constructed page. Each downward step
/// uses the actual owning reference of the admitted parent record.
#[verifier::spinoff_prover]
pub(super) proof fn retain_checkpoint_level<P: Ord, E, Validate: Fn(&[u8]) -> Result<(), E>>(
    recovered: &recovery::Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, levels: Seq<Seq<Page>>, leaves: Seq<Page>, root: Page, depth: int,
    built: Map<ObjectId, ObjectRecord>, validate: Validate,
)
    requires recovery::retained(recovered, image, index, scheme),
        writer::rooted(levels, leaves, root), 0 <= depth < levels.len(),
        recovered.records@.contains_key(root.object),
        scheme.algorithm@ != seq![0u8, 0u8], scheme.construction@ != seq![0u8, 0u8],
        forall|d: int, i: int| 0 < d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& built.contains_key(page.object)
            &&& crate::checkpoint_record::parsed(&built[page.object], page.node, validate)
            &&& crate::ObjectRecord::labels_ordered(built[page.object].contents().3)
            &&& recovered.records@.contains_key(page.object) ==>
                {
                    &&& index.contains_key(page.object)
                    &&& {
                        let loc = index[page.object];
                        let at = loc.offset as int + 52;
                        &&& loc.payload_len <= usize::MAX
                        &&& at + loc.payload_len <= image.len()
                        &&& image.subrange(at, at + loc.payload_len)
                            == crate::recovered_record::encoding(scheme, page.object, built[page.object])
                    }
                }
        },
    ensures forall|i: int| 0 <= i < levels[depth].len() ==> {
        let page = #[trigger] levels[depth][i];
        &&& recovered.records@.contains_key(page.object)
        &&& index.contains_key(page.object)
    },
    decreases levels.len() - depth,
{
    if depth + 1 == levels.len() {
        assert(levels[depth] == seq![root]);
    } else {
        retain_checkpoint_level(recovered, image, index, scheme, levels, leaves, root, depth + 1, built, validate);
        let lower = levels[depth];
        let upper = levels[depth + 1];
        assert(writer::level_children(upper, upper.len())
            == lower.map(|_: int, page: Page| writer::page_pointer_image(page)));
        assert forall|i: int| 0 <= i < lower.len() implies {
            let page = #[trigger] lower[i];
            &&& recovered.records@.contains_key(page.object)
            &&& index.contains_key(page.object)
        } by {
            let page = lower[i];
            let pointers = writer::level_children(upper, upper.len());
            assert(pointers[i] == writer::page_pointer_image(page));
            assert(pointers.contains(writer::page_pointer_image(page)));
            let parent = crate::hosted_watermark_leaf_rebuild::parent_in_level(upper, upper.len(), page);
            assert(upper.take(upper.len() as int) =~= upper);
            let j = choose|j: int| 0 <= j < upper.len() && #[trigger] upper[j] == parent;
            assert(levels[depth + 1][j] == parent);
            let id = parent.object;
            let loc = index[id];
            let at = loc.offset as int + 52;
            let bytes = image.subrange(at, at + loc.payload_len);
            let source = built[id];
            let actual = recovered.records@[id];
            assert(crate::hosted_journal_history::media_record(image, (id, loc), scheme, actual));
            crate::hosted_journal_history::indexed_payload_record(image, (id, loc), scheme, actual);
            assert(bytes.len() == loc.payload_len);
            crate::hosted_record_roundtrip::canonical_shape(bytes, source, scheme, id);
            crate::hosted_record_roundtrip::unique_record(bytes, scheme, actual, source);
            retain_child(recovered, image, index, scheme, parent, page, source, validate);
        }
    }
}
/// Locate the same row interval in the parent and flattened child level.
/// The upper fence belongs to the next subtree, even at an exact boundary.
#[verifier::spinoff_prover]
pub(super) proof fn watermark_child_interval(
    parents: Seq<Page>, lower: Seq<Page>, parent: int, child: int, keys: Seq<Seq<u8>>, row: int,
)
    requires 0 <= parent < parents.len(), layout::level_counts_valid(parents),
        0 <= child < parents[parent].node->Branch_0.children.len(),
        writer::level_children(parents, parents.len()) == lower.map(|_: int, page: Page| writer::page_pointer_image(page)),
        layout::level_first_rows(lower, keys),
        layout::page_row_start(lower, lower.len()) == keys.len(),
        0 <= row < keys.len(), keys[row] == crate::hosted_mount_generation::mount_watermark_address(),
        {
            let flat = writer::level_children(parents, parent as nat).len() as int + child;
            &&& 0 <= flat < lower.len()
            &&& layout::page_row_start(lower, flat as nat) <= row
            &&& row < layout::page_row_start(lower, (flat + 1) as nat)
        },
        forall|i: int, j: int| 0 <= i < j < keys.len() ==>
            crate::encoding::below(#[trigger] keys[i], #[trigger] keys[j]),
        forall|i: int| 0 <= i < parents[parent].node->Branch_0.children.len() ==>
            (#[trigger] parents[parent].node->Branch_0.children@[i]).totals.entries > 0,
    ensures layout::watermark_fences(parents[parent].node->Branch_0.children@, child),
{
    hide(layout::page_row_start);
    hide(crate::checkpoint_summary::counts);
    hide(writer::level_children);
    let children = parents[parent].node->Branch_0.children@;
    let start = layout::page_row_start(parents, parent as nat);
    layout::page_rows_monotone(parents, parent as nat, parent as nat);
    let flat = writer::level_children(parents, parent as nat).len() as int + child;
    layout::first_row_at_built_child(parents, lower, parent, child, keys);
    assert(children[child].totals.entries == lower[flat].node.summary().entries);
    layout::page_rows_step(lower, flat as nat);
    layout::child_rows_step(children, start, child);
    assert(row < layout::child_start(children, start, child + 1));
    let last = children.len() as int - 1;
    layout::first_row_at_built_child(parents, lower, parent, last, keys);
    let last_flat = writer::level_children(parents, parent as nat).len() as int + last;
    assert(children[last].totals.entries == lower[last_flat].node.summary().entries);
    layout::page_rows_step(lower, last_flat as nat);
    layout::child_rows_step(children, start, last);
    assert(layout::child_start(children, start, children.len() as int)
        == layout::page_row_start(lower, (last_flat + 1) as nat));
    layout::page_rows_monotone(lower, (last_flat + 1) as nat, lower.len());
    assert forall|i: int| 0 <= i < children.len() implies {
        let pointer = #[trigger] children[i];
        &&& pointer.totals.entries > 0
        &&& pointer.lower_bound@ == keys[layout::child_start(children, start, i)]
    } by {
        layout::first_row_at_built_child(parents, lower, parent, i, keys);
    }
    layout::watermark_fences_from_branch_summary(children, keys, start, child, row);
}

/// Find the unique child interval containing a row of this branch.
proof fn containing_child(children: Seq<writer::Pointer>, start: int, row: int, count: nat)
    -> (child: int)
    requires count <= children.len(), start <= row < layout::child_start(children, start, count as int),
    ensures 0 <= child < count,
        layout::child_start(children, start, child) <= row < layout::child_start(children, start, child + 1),
    decreases count,
{
    if count == 0 {
        reveal_with_fuel(crate::checkpoint_summary::counts, 1);
        assert(false);
        0
    } else {
        let last = count as int - 1;
        if row < layout::child_start(children, start, last) {
            containing_child(children, start, row, (count - 1) as nat)
        } else {
            last
        }
    }
}

/// Under the ordered-key partition, the production binary search shrinks
/// its window around the one cut between the two classes of child keys.
proof fn point_cut_at_boundary(
    children: Seq<writer::Pointer>, key: Seq<u8>, lo: int, hi: int, boundary: int,
)
    requires 0 <= lo <= boundary <= hi <= children.len(),
        forall|i: int| 0 <= i < children.len() ==>
            crate::encoding::below(key, (#[trigger] children[i]).lower_bound@) == (boundary <= i),
    ensures crate::checkpoint_point::cut(children, key, lo, hi) == boundary,
    decreases hi - lo,
{
    reveal_with_fuel(crate::checkpoint_point::cut, 2);
    if lo < hi {
        let mid = lo + (hi - lo) / 2;
        assert(lo <= mid < hi);
        if crate::encoding::below(key, children[mid].lower_bound@) {
            point_cut_at_boundary(children, key, lo, mid, boundary);
        } else {
            point_cut_at_boundary(children, key, mid + 1, hi, boundary);
        }
    }
}

/// A fenced child is the one returned by the production binary search.
proof fn production_child_from_fences(children: Seq<writer::Pointer>, at: int)
    requires layout::watermark_fences(children, at),
        crate::checkpoint_summary::ordered(children, children.len()),
    ensures crate::checkpoint_descent::routes(children, crate::hosted_mount_generation::mount_watermark_address(), at),
{
    use crate::{byte_order, encoding};
    let key = crate::hosted_mount_generation::mount_watermark_address();
    let boundary = if at == 0 && encoding::below(key, children[0].lower_bound@) { 0 } else { at + 1 };
    assert forall|i: int| 0 <= i < children.len() implies
        encoding::below(key, (#[trigger] children[i]).lower_bound@) == (boundary <= i) by {
        if i < at {
            crate::checkpoint_point::bounds(children, i, at);
            if encoding::below(key, children[i].lower_bound@) {
                byte_order::transitive(key, children[i].lower_bound@, children[at].lower_bound@);
                assert(false);
            }
        } else if i > at + 1 {
            crate::checkpoint_point::bounds(children, at + 1, i);
            byte_order::transitive(key, children[at + 1].lower_bound@, children[i].lower_bound@);
        }
    }
    point_cut_at_boundary(children, key, 0, children.len() as int, boundary);
}

pub(super) open spec fn row_route(levels: Seq<Seq<Page>>, depth: nat, parent: int, path: Seq<int>) -> bool
    decreases depth,
{
    &&& depth < levels.len() && 0 <= parent < levels[depth as int].len()
    &&& path.len() == depth + 1 && path.last() == parent
    &&& if depth == 0 { true } else {
        let page = levels[depth as int][parent];
        let lower = levels[depth as int - 1];
        let first = writer::level_children(levels[depth as int], parent as nat).len() as int;
        let next = path[depth as int - 1];
        &&& page.node is Branch
        &&& layout::watermark_fences(page.node->Branch_0.children@, next - first)
        &&& crate::checkpoint_descent::routes(
            page.node->Branch_0.children@, crate::hosted_mount_generation::mount_watermark_address(), next - first,
        )
        &&& crate::checkpoint_cache::pointer(page.node->Branch_0.children@[next - first])
            == writer::page_pointer_image(lower[next])
        &&& row_route(levels, (depth - 1) as nat, next, path.drop_last())
    }
}

proof fn append_routed_parent(
    levels: Seq<Seq<Page>>, depth: nat, parent: int, child: int, next: int, prior: Seq<int>,
) -> (path: Seq<int>)
    requires 0 < depth < levels.len(), 0 <= parent < levels[depth as int].len(),
        row_route(levels, (depth - 1) as nat, next, prior),
        next == writer::level_children(levels[depth as int], parent as nat).len() as int + child,
        {
            let page = levels[depth as int][parent];
            &&& page.node is Branch
            &&& layout::watermark_fences(page.node->Branch_0.children@, child)
            &&& crate::checkpoint_summary::ordered(
                page.node->Branch_0.children@, page.node->Branch_0.children.len() as nat,
            )
            &&& crate::checkpoint_cache::pointer(page.node->Branch_0.children@[child])
                == writer::page_pointer_image(levels[depth as int - 1][next])
        },
    ensures row_route(levels, depth, parent, path), path.first() == prior.first(),
{
    reveal_with_fuel(row_route, 2);
    let children = levels[depth as int][parent].node->Branch_0.children@;
    production_child_from_fences(children, child);
    let result = prior.push(parent);
    assert(result.drop_last() =~= prior);
    assert(result.first() == prior.first());
    result
}

/// Starting from the root interval, follow the child containing the same
/// global watermark row until the exact leaf interval is reached.
#[verifier::spinoff_prover]
pub(super) proof fn route_watermark_row(
    levels: Seq<Seq<Page>>, leaves: Seq<Page>, root: Page, keys: Seq<Seq<u8>>,
    depth: nat, parent: int, row: int,
) -> (path: Seq<int>)
    requires writer::rooted(levels, leaves, root),
        depth < levels.len(), 0 <= parent < levels[depth as int].len(),
        0 <= row < keys.len(), keys[row] == crate::hosted_mount_generation::mount_watermark_address(),
        layout::page_row_start(levels[depth as int], parent as nat) <= row
            < layout::page_row_start(levels[depth as int], (parent + 1) as nat),
        forall|d: int| 0 <= d < levels.len() ==> {
            let pages = #[trigger] levels[d];
            &&& layout::level_first_rows(pages, keys)
            &&& layout::page_row_start(pages, pages.len()) == keys.len()
            &&& d > 0 ==> layout::level_counts_valid(pages)
            &&& forall|i: int| 0 <= i < pages.len() ==>
                crate::checkpoint_record::ordered((#[trigger] pages[i]).node)
        },
        forall|d: int, i: int, j: int| 0 < d < levels.len() && 0 <= i < levels[d].len()
            && 0 <= j < levels[d][i].node->Branch_0.children.len() ==>
                (#[trigger] levels[d][i].node->Branch_0.children@[j]).totals.entries > 0,
        forall|i: int, j: int| 0 <= i < j < keys.len() ==>
            crate::encoding::below(#[trigger] keys[i], #[trigger] keys[j]),
    ensures row_route(levels, depth, parent, path),
        0 <= path.first() < leaves.len(),
        layout::page_row_start(leaves, path.first() as nat) <= row
            < layout::page_row_start(leaves, (path.first() + 1) as nat),
    decreases depth,
{
    hide(layout::page_row_start);
    hide(crate::checkpoint_summary::counts);
    hide(writer::level_children);
    reveal_with_fuel(row_route, 2);
    if depth == 0 {
        seq![parent]
    } else {
        let parents = levels[depth as int];
        let lower = levels[depth as int - 1];
        let page = parents[parent];
        assert(layout::level_counts_valid(parents));
        let children = page.node->Branch_0.children@;
        assert(crate::checkpoint_record::ordered(page.node));
        let start = layout::page_row_start(parents, parent as nat);
        layout::page_rows_step(parents, parent as nat);
        assert(row < layout::child_start(children, start, children.len() as int));
        let child = containing_child(children, start, row, children.len());
        let next = writer::level_children(parents, parent as nat).len() as int + child;
        layout::first_row_at_built_child(parents, lower, parent, child, keys);
        assert(children[child].totals.entries == lower[next].node.summary().entries);
        layout::page_rows_step(lower, next as nat);
        layout::child_rows_step(children, start, child);
        watermark_child_interval(parents, lower, parent, child, keys, row);
        let prior = route_watermark_row(levels, leaves, root, keys, (depth - 1) as nat, next, row);
        append_routed_parent(levels, depth, parent, child, next, prior)
    }
}

}
