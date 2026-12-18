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

pub(super) proof fn route_page_index(
    levels: Seq<Seq<Page>>, depth: nat, parent: int, route: Seq<int>, page: nat,
)
    requires row_route(levels, depth, parent, route), page <= depth,
    ensures 0 <= route[page as int] < levels[page as int].len(),
    decreases depth,
{
    reveal_with_fuel(row_route, 2);
    if page < depth {
        let prior = route.drop_last();
        route_page_index(levels, (depth - 1) as nat, prior.last(), prior, page);
        assert(prior[page as int] == route[page as int]);
    }
}

proof fn same_interval_index(pages: Seq<Page>, row: int, a: int, b: int)
    requires 0 <= a < pages.len(), 0 <= b < pages.len(),
        layout::page_row_start(pages, a as nat) <= row < layout::page_row_start(pages, (a + 1) as nat),
        layout::page_row_start(pages, b as nat) <= row < layout::page_row_start(pages, (b + 1) as nat),
    ensures a == b,
{
    hide(layout::page_row_start);
    if a < b {
        layout::page_rows_monotone(pages, (a + 1) as nat, b as nat);
    } else if b < a {
        layout::page_rows_monotone(pages, (b + 1) as nat, a as nat);
    }
}

pub(super) closed spec fn decoded_route_input<E, F: Fn(&[u8]) -> Result<(), E>>(
    levels: Seq<Seq<Page>>, rows: Seq<crate::checkpoint_entries::Row>,
    records: Map<ObjectId, ObjectRecord>, validate: F, row: int, leaf: int,
) -> bool {
    &&& 0 < levels.len() && levels.last().len() == 1
    &&& writer::rooted(levels, levels[0], levels.last()[0])
    &&& crate::checkpoint_coalesce::row_images(levels[0]) == crate::checkpoint_window::images(rows)
    &&& forall|i: int| 0 <= i < levels[0].len() ==> (#[trigger] levels[0][i]).node is Leaf
    &&& 0 <= row < rows.len() && rows[row].key@ == crate::hosted_mount_generation::mount_watermark_address()
    &&& forall|i: int, j: int| 0 <= i < j < rows.len() ==>
            crate::encoding::below((#[trigger] rows[i]).key@, (#[trigger] rows[j]).key@)
    &&& 0 <= leaf < levels[0].len()
    &&& layout::page_row_start(levels[0], leaf as nat) <= row
            < layout::page_row_start(levels[0], (leaf + 1) as nat)
    &&& forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& records.contains_key(page.object)
            &&& crate::checkpoint_record::parsed(&records[page.object], page.node, validate)
        }
}

/// Derive the whole route from certified page decodes and the global row.
/// The supplied encoded leaf must be the leaf that contains that row.
#[verifier::spinoff_prover]
pub(super) proof fn route_from_decoded_layout<E, F: Fn(&[u8]) -> Result<(), E>>(
    levels: Seq<Seq<Page>>, rows: Seq<crate::checkpoint_entries::Row>,
    records: Map<ObjectId, ObjectRecord>, validate: F, row: int, leaf: int,
) -> (route: Seq<int>)
    requires decoded_route_input(levels, rows, records, validate, row, leaf),
    ensures row_route(levels, (levels.len() - 1) as nat, 0, route), route.first() == leaf,
{
    hide(crate::checkpoint_record::parsed);
    hide(layout::page_row_start);
    reveal(decoded_route_input);
    let top = (levels.len() - 1) as nat;
    let keys = rows.map(|_, row: crate::checkpoint_entries::Row| row.key@);
    let root = levels.last()[0];
    assert forall|d: int| 0 <= d < levels.len() implies {
        let pages = #[trigger] levels[d];
        &&& layout::level_first_rows(pages, keys)
        &&& layout::page_row_start(pages, pages.len()) == keys.len()
        &&& d > 0 ==> layout::level_counts_valid(pages)
        &&& forall|i: int| 0 <= i < pages.len() ==>
            crate::checkpoint_record::ordered((#[trigger] pages[i]).node)
    } by {
        layout::decoded_checkpoint_row_layout(levels, levels[0], root, rows, records, validate, d);
        assert forall|i: int| 0 <= i < levels[d].len() implies
            crate::checkpoint_record::ordered((#[trigger] levels[d][i]).node) by {
            let p = levels[d][i];
            parsed_pointer_properties(&records[p.object], p, validate);
        }
    }
    assert forall|d: int, i: int, j: int| 0 < d < levels.len() && 0 <= i < levels[d].len()
        && 0 <= j < levels[d][i].node->Branch_0.children.len() implies
            (#[trigger] levels[d][i].node->Branch_0.children@[j]).totals.entries > 0 by {
        let p = levels[d][i];
        parsed_pointer_properties(&records[p.object], p, validate);
    }
    assert forall|i: int, j: int| 0 <= i < j < keys.len() implies
        crate::encoding::below(#[trigger] keys[i], #[trigger] keys[j]) by {
        assert(keys[i] == rows[i].key@ && keys[j] == rows[j].key@);
    }
    assert(layout::page_row_start(levels[top as int], 0) == 0) by {
        reveal_with_fuel(layout::page_row_start, 1);
    }
    let route = route_watermark_row(levels, levels[0], root, keys, top, 0, row);
    same_interval_index(levels[0], row, route.first(), leaf);
    route
}

/// Supply the reader's per-hop record premises from the already checked
/// recovered table, independently of the proof that computed the route.
pub(super) closed spec fn retained_route_input<P: Ord, E, F: Fn(&[u8]) -> Result<(), E>>(
    levels: Seq<Seq<Page>>, recovered: &recovery::Loaded<P>,
    built: Map<ObjectId, ObjectRecord>, validate: F,
) -> bool {
    forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
        let page = #[trigger] levels[d][i];
        let id = page.object;
        &&& recovered.records@.contains_key(id) && built.contains_key(id)
        &&& recovered.records@[id].same_contents(&built[id])
        &&& crate::checkpoint_record::parsed(&built[id], page.node, validate)
    }
}

/// Evidence for the checkpoint pages after recovery has selected an arena.
pub(super) closed spec fn checkpoint_payloads_preserved<P: Ord>(
    levels: Seq<Seq<Page>>, recovered: &recovery::Loaded<P>, built: Map<ObjectId, ObjectRecord>,
    image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme,
) -> bool {
    forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
        let page = #[trigger] levels[d][i];
        let id = page.object;
        &&& built.contains_key(id)
        &&& ObjectRecord::labels_ordered(built[id].contents().3)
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
    }
}

/// The scanned recovery path derives the exact payloads from the accepted
/// index and identity relation. A same-ID collision remains a premise.
#[verifier::spinoff_prover]
pub(super) proof fn checkpoint_payloads_from_arena_scan<P: Ord, I, C, H>(
    levels: Seq<Seq<Page>>, recovered: &recovery::Loaded<P>, built: Map<ObjectId, ObjectRecord>,
    image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme,
    tail: Option<ArenaLocation>, end: u64, limit: u64, identify: I, checksum: C, hash: H,
)
    where I: Fn(&ObjectRecord) -> ObjectId, C: Fn(u64, &[u8]) -> [u8; 32],
        H: Fn([u8; 8], u64, &[u8]) -> [u8; 32],
    requires recovery::retained(recovered, image, index, scheme),
        crate::hosted_arena_scan::indexed(index, tail, image, end, limit, scheme, identify, checksum, hash),
        forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& built.contains_key(page.object)
            &&& ObjectRecord::labels_ordered(built[page.object].contents().3)
            &&& identify.ensures((&built[page.object],), page.object)
        },
        forall|a: &ObjectRecord, b: &ObjectRecord, id: ObjectId|
            #[trigger] identify.ensures((a,), id) && #[trigger] identify.ensures((b,), id) ==> a.same_contents(b),
    ensures checkpoint_payloads_preserved(levels, recovered, built, image, index, scheme),
{
    hide(crate::hosted_arena_scan::indexed);
    hide(crate::recovered_record::encoding);
    reveal(checkpoint_payloads_preserved);
    assert forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() implies {
        let page = #[trigger] levels[d][i];
        let id = page.object;
        &&& built.contains_key(id)
        &&& ObjectRecord::labels_ordered(built[id].contents().3)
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
    } by {
        let page = levels[d][i];
        let id = page.object;
        if recovered.records@.contains_key(id) {
            assert(index.contains_key(id));
            let observed = crate::hosted_arena_scan::indexed_canonical_payload(
                index, tail, id, image, end, limit, scheme, identify, checksum, hash,
            );
            let source = built[id];
            assert(identify.ensures((&built[id],), id));
            assert(identify.ensures((&source,), id));
            assert(observed.same_contents(&source));
            crate::hosted_record_roundtrip::same_canonical_payload(scheme, id, observed, source);
        }
    }
}

/// Derive checkpoint byte agreement from the records loaded by authenticated
/// preload. This evidence is independent of the index recovery strategy.
#[verifier::spinoff_prover]
pub(super) proof fn checkpoint_payloads_from_preload<P: Ord, Identify: Fn(&ObjectRecord) -> [u8; 32]>(
    levels: Seq<Seq<Page>>, recovered: &recovery::Loaded<P>, built: Map<ObjectId, ObjectRecord>,
    image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme, identify: Identify,
)
    requires recovery::retained(recovered, image, index, scheme),
        forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& built.contains_key(page.object)
            &&& ObjectRecord::labels_ordered(built[page.object].contents().3)
        },
        forall|id: ObjectId| #[trigger] recovered.records@.contains_key(id) ==>
            exists|digest: [u8; 32]| #[trigger] identify.ensures((&recovered.records@[id],), digest)
                && digest@ == id.digest(),
        forall|id: ObjectId| #[trigger] built.contains_key(id) ==>
            exists|digest: [u8; 32]| #[trigger] identify.ensures((&built[id],), digest) && digest@ == id.digest(),
        forall|a: &ObjectRecord, b: &ObjectRecord, digest: [u8; 32]|
            #[trigger] identify.ensures((a,), digest) && #[trigger] identify.ensures((b,), digest)
                ==> a.same_contents(b),
    ensures checkpoint_payloads_preserved(levels, recovered, built, image, index, scheme),
{
    hide(crate::recovered_record::encoding);
    reveal(checkpoint_payloads_preserved);
    assert forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len()
        implies {
            let page = #[trigger] levels[d][i];
            let id = page.object;
            &&& built.contains_key(id)
            &&& ObjectRecord::labels_ordered(built[id].contents().3)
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
        } by {
        let id = levels[d][i].object;
        if built.contains_key(id) && recovered.records@.contains_key(id) {
            assert(index.contains_key(id));
            let observed = recovered.records@[id];
            let source = built[id];
            let actual = choose|digest: [u8; 32]| #[trigger] identify.ensures((&recovered.records@[id],), digest)
                && digest@ == id.digest();
            let expected = choose|digest: [u8; 32]| #[trigger] identify.ensures((&built[id],), digest)
                && digest@ == id.digest();
            assert(actual =~= expected);
            assert(observed.same_contents(&source));
            assert(crate::hosted_journal_history::media_record(image, (id, index[id]), scheme, observed));
            crate::hosted_journal_history::canonical_media_record(image, (id, index[id]), scheme, observed);
            crate::hosted_record_roundtrip::same_canonical_payload(scheme, id, observed, source);
        }
    }
}

/// An indexed read authenticates the complete payload before it can supply
/// checkpoint data, independently of how the selected index was recovered.
pub(super) fn read_canonical_checkpoint_payload<M, Hash, Identify>(
    media: &M, loc: ArenaLocation, id: ObjectId, format: crate::indexed_frame::Format,
    hash: Hash, identify: Identify,
) -> (out: Result<(ObjectRecord, Vec<u8>), crate::indexed_frame::SingleError<M::Error>>)
    where M: crate::positional_read::Media,
        Hash: FnOnce([u8; 8], u64, &[u8]) -> [u8; 32],
        Identify: FnOnce(&ObjectRecord) -> [u8; 32],
    requires forall|n: u64, b: &[u8]| #[trigger] hash.requires((format.magic, n, b)),
        forall|r: &ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((r, bytes)) ==> {
        let start = loc.offset as int + 52;
        &&& bytes.len() == loc.payload_len
        &&& start + loc.payload_len <= media.image().len()
        &&& media.image().subrange(start, start + loc.payload_len) == bytes@
        &&& bytes@ == crate::recovered_record::encoding(format.scheme, id, r)
        &&& (exists|digest: [u8; 32]| #[trigger] identify.ensures((&r,), digest) && digest@ == id.digest())
    },
{
    let (record, bytes) = crate::indexed_frame::read_single(media, loc, id, format, hash, identify)?;
    proof {
        crate::hosted_record_roundtrip::encoding_from_decode(bytes@, format.scheme, id, record);
    }
    Ok((record, bytes))
}

proof fn recovered_indexed_payload(image: Seq<u8>, loc: ArenaLocation) -> (bytes: Seq<u8>)
    requires loc.offset as int + 52 + loc.payload_len <= image.len(),
    ensures bytes == image.subrange(loc.offset as int + 52, loc.offset as int + 52 + loc.payload_len),
{
    let start = loc.offset as int + 52;
    image.subrange(start, start + loc.payload_len)
}

/// Resolve the checkpoint root through the recovered System chain, expand its
/// owning closure, and derive the reader's record premises from physical bytes.
#[verifier::spinoff_prover]
pub(super) proof fn retained_route_from_recovery<P: Ord, K, E, Check, Validate>(
    recovered: &recovery::Loaded<P>, levels: Seq<Seq<Page>>, built: Map<ObjectId, ObjectRecord>,
    rows: Seq<crate::checkpoint_entries::Row>, row: int, leaf: int,
    image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme,
    owner: P, head: ObjectId, depth: u64, version: crate::ObjectFormatVersion,
    check: Check, steps: Seq<crate::delta_chain::Step>, end: Option<ObjectId>, validate: Validate,
)
    where Check: Fn(&[u8]) -> Option<K>, Validate: Fn(&[u8]) -> Result<(), E>,
    requires recovery::retained(recovered, image, index, scheme),
        decoded_route_input(levels, rows, built, validate, row, leaf),
        checkpoint_payloads_preserved(levels, recovered, built, image, index, scheme),
        scheme.algorithm@ != seq![0u8, 0u8], scheme.construction@ != seq![0u8, 0u8],
        crate::hosted_checkpoint_compaction::recovered_kv_head(recovered, owner, head),
        crate::hosted_checkpoint_compaction::authenticated_chain(
            recovered, image, index, scheme, head, Some(levels.last()[0].object), depth, version, check,
            crate::checkpoint_fold::chain_slots(steps), steps, end,
        ),
    ensures retained_route_input(levels, recovered, built, validate),
{
    hide(crate::checkpoint_record::parsed);
    hide(crate::verified_record::record_at);
    hide(crate::recovered_record::encoding);
    reveal(decoded_route_input);
    reveal(checkpoint_payloads_preserved);
    reveal(retained_route_input);
    let root = levels.last()[0];
    let (component, totals) = crate::hosted_checkpoint_compaction::authenticated_checkpoint_projection(
        recovered, image, index, scheme, head, root.object, depth, version, check,
        crate::checkpoint_fold::chain_slots(steps), steps, end,
    );
    retain_projection_root(recovered, image, index, scheme, component, root.object, version, totals);
    assert forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() implies {
        let page = #[trigger] levels[d][i];
        let id = page.object;
        &&& recovered.records@.contains_key(id) && built.contains_key(id)
        &&& recovered.records@[id].same_contents(&built[id])
        &&& crate::checkpoint_record::parsed(&built[id], page.node, validate)
    } by {
        let page = levels[d][i];
        let id = page.object;
        retain_checkpoint_level(recovered, image, index, scheme, levels, levels[0], root, d, built, validate);
        let loc = index[id];
        let record = recovered.records@[id];
        assert(crate::hosted_journal_history::media_record(image, (id, loc), scheme, record));
        crate::hosted_journal_history::indexed_payload_record(image, (id, loc), scheme, record);
        let bytes = recovered_indexed_payload(image, loc);
        assert(bytes.len() == loc.payload_len);
        let original = built[id];
        crate::hosted_record_roundtrip::canonical_shape(bytes, original, scheme, id);
        crate::hosted_record_roundtrip::unique_record(bytes, scheme, record, original);
    }
}

pub(super) proof fn retained_route_pages<P: Ord, E, F: Fn(&[u8]) -> Result<(), E>>(
    levels: Seq<Seq<Page>>, route: Seq<int>, recovered: &recovery::Loaded<P>,
    built: Map<ObjectId, ObjectRecord>, validate: F,
)
    requires 0 < levels.len(), row_route(levels, (levels.len() - 1) as nat, 0, route),
        retained_route_input(levels, recovered, built, validate),
    ensures forall|d: int| 0 <= d < route.len() ==> {
        let page = #[trigger] levels[d][route[d]];
        let id = page.object;
        &&& recovered.records@.contains_key(id) && built.contains_key(id)
        &&& recovered.records@[id].same_contents(&built[id])
        &&& crate::checkpoint_record::parsed(&built[id], page.node, validate)
    },
{
    reveal(retained_route_input);
    assert forall|d: int| 0 <= d < route.len() implies {
        let page = #[trigger] levels[d][route[d]];
        let id = page.object;
        &&& recovered.records@.contains_key(id) && built.contains_key(id)
        &&& recovered.records@[id].same_contents(&built[id])
        &&& crate::checkpoint_record::parsed(&built[id], page.node, validate)
    } by {
        route_page_index(levels, (levels.len() - 1) as nat, 0, route, d as nat);
    }
}

proof fn parsed_pointer_properties<E, F: Fn(&[u8]) -> Result<(), E>>(
    record: &ObjectRecord, page: Page, validate: F,
)
    requires crate::checkpoint_record::parsed(record, page.node, validate),
    ensures crate::checkpoint_record::ordered(page.node),
        page.node is Branch ==> forall|j: int| 0 <= j < page.node->Branch_0.children.len() ==>
            (#[trigger] page.node->Branch_0.children@[j]).totals.entries > 0,
{
    let fields = record.contents();
    if page.node is Branch {
        let node = page.node->Branch_0;
        let (h, start) = choose|h: branch::Header, start: usize|
            #[trigger] header::present(fields.2, header::Kind::Branch, h, start)
            && h.field_outcome(fields.2, fields.3, start, validate, Ok(node));
        let positions = choose|p: Seq<usize>| #[trigger] branch::layout(
            fields.2, fields.3, start, fields.2.len() as usize, node.level, node.children@, p, validate,
        );
        assert forall|j: int| 0 <= j < node.children.len() implies
            (#[trigger] node.children@[j]).totals.entries > 0 by {
            assert(branch::row_at(fields.2, fields.3, j, positions[j], positions[j + 1],
                node.level, node.children@[j], validate));
        }
    } else {
        let node = page.node->Leaf_0;
        let (h, start) = choose|h: branch::Header, start: usize|
            #[trigger] header::present(fields.2, header::Kind::Leaf, h, start)
            && crate::checkpoint_leaf_record::body(fields.2, fields.3, start, h, validate, Ok(node));
        assert(crate::checkpoint_leaf_summary::ordered(node.entries@, node.entries@.len()));
    }
}

/// Allocation-independent evidence supplied by each authenticated page decode.
pub(super) open spec fn same_page_contents(left: Page, right: Page) -> bool {
    left.object == right.object && match (left.node, right.node) {
        (crate::checkpoint_page::Node::Leaf(a), crate::checkpoint_page::Node::Leaf(b)) =>
            a.totals == b.totals
            && a.entries@.map(|_, row: crate::checkpoint_entries::Row| crate::checkpoint_cache::entry(row))
                == b.entries@.map(|_, row: crate::checkpoint_entries::Row| crate::checkpoint_cache::entry(row)),
        (crate::checkpoint_page::Node::Branch(a), crate::checkpoint_page::Node::Branch(b)) =>
            a.level == b.level && a.totals == b.totals
            && a.children.len() == b.children.len()
            && writer::child_images(a.children@) == writer::child_images(b.children@),
        _ => false,
    }
}

/// Decode the same physical branch in two allocations. Byte offsets,
/// reference targets and summaries determine every child in the result.
proof fn same_branch_prefix<E, F: Fn(&[u8]) -> Result<(), E>>(
    bytes: Seq<u8>, refs: Seq<crate::ObjectReference>, start: usize, level: u16,
    a: Seq<writer::Pointer>, b: Seq<writer::Pointer>, pa: Seq<usize>, pb: Seq<usize>,
    validate: F, n: nat,
)
    requires a.len() == b.len(), n <= a.len(), bytes.len() <= usize::MAX,
        branch::layout(bytes, refs, start, bytes.len() as usize, level, a, pa, validate),
        branch::layout(bytes, refs, start, bytes.len() as usize, level, b, pb, validate),
    ensures pa[n as int] == pb[n as int],
        writer::child_images(a).take(n as int) == writer::child_images(b).take(n as int),
    decreases n,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    if n == 0 {
        assert(writer::child_images(a).take(0) =~= writer::child_images(b).take(0));
    } else {
        same_branch_prefix(bytes, refs, start, level, a, b, pa, pb, validate, (n - 1) as nat);
        let i = n as int - 1;
        let x = a[i];
        let y = b[i];
        assert(branch::row_at(bytes, refs, i, pa[i], pa[i + 1], level, x, validate));
        assert(branch::row_at(bytes, refs, i, pb[i], pb[i + 1], level, y, validate));
        let at = pa[i] as int + 4 + crate::checkpoint_key_field::length(bytes, pa[i] as int);
        assert(crate::storage_fields::at(bytes, at, x.totals.wire()));
        assert(crate::storage_fields::at(bytes, at, y.totals.wire()));
        assert(x.totals.wire().len() == 24 && y.totals.wire().len() == 24);
        assert(bytes.subrange(at, at + 24) == x.totals.wire());
        assert(bytes.subrange(at, at + 24) == y.totals.wire());
        crate::hosted_checkpoint_totals::same(x.totals, y.totals);
        assert(crate::checkpoint_cache::pointer(x) == crate::checkpoint_cache::pointer(y));
        assert(writer::child_images(a).take(n as int) =~= writer::child_images(b).take(n as int));
    }
}

#[verifier::spinoff_prover]
pub(super) proof fn same_decoded_branch<E, F: Fn(&[u8]) -> Result<(), E>>(
    record: &ObjectRecord, left: Page, right: Page, validate: F,
)
    requires left.object == right.object, left.node is Branch, record.contents().2.len() <= usize::MAX,
        crate::checkpoint_record::parsed(record, left.node, validate),
        crate::checkpoint_record::parsed(record, right.node, validate),
    ensures same_page_contents(left, right),
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(right.node is Branch);
    let a = left.node->Branch_0;
    let b = right.node->Branch_0;
    let fields = record.contents();
    let (ha, sa) = choose|h: branch::Header, start: usize|
        #[trigger] header::present(fields.2, header::Kind::Branch, h, start)
        && h.field_outcome(fields.2, fields.3, start, validate, Ok(a));
    let (hb, sb) = choose|h: branch::Header, start: usize|
        #[trigger] header::present(fields.2, header::Kind::Branch, h, start)
        && h.field_outcome(fields.2, fields.3, start, validate, Ok(b));
    assert(header::present(fields.2, header::Kind::Branch, ha, sa));
    assert(header::present(fields.2, header::Kind::Branch, hb, sb));
    assert(header::wire(header::Kind::Branch, ha).len() == 54);
    assert(header::wire(header::Kind::Branch, hb).len() == 54);
    assert(sa == sb);
    assert(header::wire(header::Kind::Branch, ha) == header::wire(header::Kind::Branch, hb));
    crate::hosted_checkpoint_header::unique(header::Kind::Branch, ha, hb);
    let pa = choose|p: Seq<usize>| #[trigger] branch::layout(
        fields.2, fields.3, sa, fields.2.len() as usize, a.level, a.children@, p, validate,
    );
    let pb = choose|p: Seq<usize>| #[trigger] branch::layout(
        fields.2, fields.3, sb, fields.2.len() as usize, b.level, b.children@, p, validate,
    );
    same_branch_prefix(fields.2, fields.3, sa, a.level, a.children@, b.children@, pa, pb, validate, a.children@.len());
    assert(writer::child_images(a.children@).take(a.children@.len() as int) =~= writer::child_images(a.children@));
    assert(writer::child_images(b.children@).take(b.children@.len() as int) =~= writer::child_images(b.children@));
}

proof fn same_leaf_value(
    bytes: Seq<u8>, refs: Seq<crate::ObjectReference>, at: int, reference: usize, slot: usize,
    a_end: (usize, usize), b_end: (usize, usize),
    a: crate::checkpoint_value::ValueSlot, b: crate::checkpoint_value::ValueSlot,
)
    requires crate::checkpoint_value::decoded(bytes, at, a_end.0 as int, refs, reference, a_end.1, slot, a),
        crate::checkpoint_value::decoded(bytes, at, b_end.0 as int, refs, reference, b_end.1, slot, b),
    ensures a_end == b_end, crate::checkpoint_cache::slot(a) == crate::checkpoint_cache::slot(b),
{
    match (a, b) {
        (crate::checkpoint_value::ValueSlot::Inline(_), crate::checkpoint_value::ValueSlot::Inline(_)) => {},
        (crate::checkpoint_value::ValueSlot::Spilled { .. }, crate::checkpoint_value::ValueSlot::Spilled { .. }) => {},
        _ => { assert(false); },
    }
}

/// Replaying a leaf preserves both cursors: the byte position and the next
/// reference used by spilled values.
proof fn same_leaf_prefix<E, F: Fn(&[u8]) -> Result<(), E>>(
    bytes: Seq<u8>, refs: Seq<crate::ObjectReference>, start: usize,
    a: Seq<crate::checkpoint_entries::Row>, b: Seq<crate::checkpoint_entries::Row>,
    pa: Seq<(usize, usize)>, pb: Seq<(usize, usize)>, validate: F, n: nat,
)
    requires a.len() == b.len(), n <= a.len(), bytes.len() <= usize::MAX, refs.len() <= usize::MAX,
        crate::checkpoint_entries::layout(bytes, refs, start, (bytes.len() as usize, refs.len() as usize), a, pa, validate),
        crate::checkpoint_entries::layout(bytes, refs, start, (bytes.len() as usize, refs.len() as usize), b, pb, validate),
    ensures pa[n as int] == pb[n as int],
        forall|i: int| 0 <= i < n ==>
            crate::checkpoint_cache::entry(#[trigger] a[i]) == crate::checkpoint_cache::entry(b[i]),
    decreases n,
{
    if n > 0 {
        let prior = (n - 1) as nat;
        same_leaf_prefix(bytes, refs, start, a, b, pa, pb, validate, prior);
        let i = prior as int;
        let x = a[i];
        let y = b[i];
        let from = pa[i];
        let at = from.0 as int + 4 + crate::checkpoint_key_field::length(bytes, from.0 as int);
        assert(crate::checkpoint_entries::row_at(bytes, refs, i, from, pa[i + 1], x, validate));
        assert(crate::checkpoint_entries::row_at(bytes, refs, i, from, pb[i + 1], y, validate));
        same_leaf_value(bytes, refs, at, from.1, i as usize, pa[i + 1], pb[i + 1], x.value, y.value);
        assert(crate::checkpoint_cache::entry(x) == crate::checkpoint_cache::entry(y));
    }
}

#[verifier::spinoff_prover]
pub(super) proof fn same_decoded_leaf<E, F: Fn(&[u8]) -> Result<(), E>>(
    record: &ObjectRecord, left: Page, right: Page, validate: F,
)
    requires left.object == right.object, left.node is Leaf,
        record.contents().2.len() <= usize::MAX, record.contents().3.len() <= usize::MAX,
        crate::checkpoint_record::parsed(record, left.node, validate),
        crate::checkpoint_record::parsed(record, right.node, validate),
    ensures same_page_contents(left, right),
{
    use crate::{checkpoint_entries as entries, checkpoint_leaf_record as leaf};
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(right.node is Leaf);
    let a = left.node->Leaf_0;
    let b = right.node->Leaf_0;
    let fields = record.contents();
    let kind = header::Kind::Leaf;
    let (ha, sa) = choose|h: branch::Header, start: usize|
        #[trigger] header::present(fields.2, kind, h, start)
        && leaf::body(fields.2, fields.3, start, h, validate, Ok(a));
    let (hb, sb) = choose|h: branch::Header, start: usize|
        #[trigger] header::present(fields.2, kind, h, start)
        && leaf::body(fields.2, fields.3, start, h, validate, Ok(b));
    assert(header::wire(kind, ha).len() == 50 && header::wire(kind, hb).len() == 50);
    assert(sa == sb && header::wire(kind, ha) == header::wire(kind, hb));
    crate::hosted_checkpoint_header::unique(kind, ha, hb);
    let end = (fields.2.len() as usize, fields.3.len() as usize);
    let pa = choose|p: Seq<(usize, usize)>|
        #[trigger] entries::layout(fields.2, fields.3, sa, end, a.entries@, p, validate);
    let pb = choose|p: Seq<(usize, usize)>|
        #[trigger] entries::layout(fields.2, fields.3, sb, end, b.entries@, p, validate);
    same_leaf_prefix(fields.2, fields.3, sa, a.entries@, b.entries@, pa, pb, validate, a.entries@.len());
    assert(a.entries@.map(|_, row: entries::Row| crate::checkpoint_cache::entry(row))
        =~= b.entries@.map(|_, row: entries::Row| crate::checkpoint_cache::entry(row)));
}

/// An authenticated reread preserves the page certified by the rebuilt record.
#[verifier::spinoff_prover]
pub(super) proof fn authenticated_page_contents<P: Ord, E, F: Fn(&[u8]) -> Result<(), E>>(
    recovered: &recovery::Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, observed: &ObjectRecord, built: &ObjectRecord, decoded: Page, expected: Page, validate: F,
)
    requires decoded.object == expected.object,
        crate::hosted_checkpoint_cold_slot::retained_page(recovered, image, index, scheme, expected.object, *observed),
        recovered.records@[expected.object].same_contents(built),
        crate::checkpoint_record::parsed(observed, decoded.node, validate),
        crate::checkpoint_record::parsed(built, expected.node, validate),
    ensures same_page_contents(decoded, expected),
{
    crate::hosted_checkpoint_cold_slot::retained_record_agrees(
        recovered, image, index, scheme, expected.object, observed,
    );
    let a = observed.contents().3;
    let b = recovered.records@[expected.object].contents().3;
    let c = built.contents().3;
    assert forall|i: int| 0 <= i < c.len() implies
        #[trigger] c[i].fields() == a[i].fields() by {
        assert(a[i].fields() == b[i].fields());
        assert(b[i].fields() == c[i].fields());
    }
    layout::transfer_page_parse(expected, observed, built, validate);
    if decoded.node is Leaf {
        same_decoded_leaf(observed, decoded, expected, validate);
    } else {
        same_decoded_branch(observed, decoded, expected, validate);
    }
}

/// The production binary search uses only the ordered lower-bound bytes.
proof fn same_point_cut(
    a: Seq<writer::Pointer>, b: Seq<writer::Pointer>, key: Seq<u8>, lo: int, hi: int,
)
    requires a.len() == b.len(), writer::child_images(a) == writer::child_images(b), 0 <= lo <= hi <= a.len(),
    ensures crate::checkpoint_point::cut(a, key, lo, hi) == crate::checkpoint_point::cut(b, key, lo, hi),
    decreases hi - lo,
{
    reveal_with_fuel(crate::checkpoint_point::cut, 2);
    if lo < hi {
        let mid = lo + (hi - lo) / 2;
        assert(lo <= mid < hi);
        assert(writer::child_images(a)[mid] == writer::child_images(b)[mid]);
        assert(a[mid].lower_bound@ == b[mid].lower_bound@);
        if crate::encoding::below(key, a[mid].lower_bound@) {
            same_point_cut(a, b, key, lo, mid);
        } else {
            same_point_cut(a, b, key, mid + 1, hi);
        }
    }
}

proof fn same_terminal_leaf<S>(
    terminal: (S, crate::checkpoint_descent::Address), expected: ObjectId,
)
    requires crate::checkpoint_descent::id(terminal.1) == expected,
    ensures crate::checkpoint_descent::id(terminal.1) == expected,
{
}

/// A successful native trace and a certified route share the same terminal
/// leaf when each accepted page has the certified decoded body.
#[verifier::spinoff_prover]
#[verifier::rlimit(25)]
proof fn reconcile_point_trace_from<S, E, Read>(
    levels: Seq<Seq<Page>>, route: Seq<int>, root: ObjectId, initial: S,
    trace: Seq<crate::checkpoint_descent::Hop<S>>,
    terminal: (S, crate::checkpoint_descent::Address), final_state: S,
    rows: Vec<crate::checkpoint_entries::Row>, read: Read, remaining: nat, used: nat,
)
    where Read: Fn(S, ObjectId) -> Result<(S, Page), E>,
    requires 0 < levels.len(), 0 < route.len(), levels.last().len() == 1,
        levels.last()[0].object == root,
        row_route(levels, (levels.len() - 1) as nat, 0, route),
        levels[0][route.first()].node is Leaf,
        used + remaining == levels.len() - 1, used <= trace.len(),
        row_route(levels, remaining, route[remaining as int], route.take(remaining as int + 1)),
        crate::checkpoint_descent::id(if used < trace.len() { trace[used as int].0.1 } else { terminal.1 })
            == levels[remaining as int][route[remaining as int]].object,
        crate::checkpoint_descent::reached(
            trace, initial, root, terminal, crate::hosted_mount_generation::mount_watermark_address(), read,
        ),
        crate::checkpoint_descent::accepted(terminal, final_state, crate::checkpoint_walk::Contents::Leaf(rows), read),
        forall|depth: int, state: S, next: S, page: Page| 0 <= depth < route.len()
            && #[trigger] read.ensures((state, levels[depth][route[depth]].object), Ok((next, page))) ==>
            same_page_contents(page, levels[depth][route[depth]]),
    ensures crate::checkpoint_descent::id(terminal.1) == levels[0][route.first()].object,
        rows@.map(|_, row: crate::checkpoint_entries::Row| crate::checkpoint_cache::entry(row))
            == levels[0][route.first()].node->Leaf_0.entries@.map(
                |_, row: crate::checkpoint_entries::Row| crate::checkpoint_cache::entry(row),
            ),
        trace.len() == levels.len() - 1,
    decreases remaining,
{
    use crate::{checkpoint_descent as descent, checkpoint_walk::Contents};
    reveal(descent::reached);
    let key = crate::hosted_mount_generation::mount_watermark_address();
    let path = route.take(remaining as int + 1);
    if remaining > 0 {
        let parent = path.last();
        let current = levels[remaining as int][parent];
        let children = current.node->Branch_0.children;
        let first = writer::level_children(levels[remaining as int], parent as nat).len() as int;
        let next = path[remaining as int - 1];
        let child = next - first;
        if used == trace.len() {
            let page = choose|page: Page| #[trigger] read.ensures(
                (terminal.0, current.object), Ok((final_state, page)),
            ) && page.node.contents() == Contents::Leaf(rows);
            assert(same_page_contents(page, current));
            assert(false);
        }
        let hop = trace[used as int];
        let after = if used + 1 < trace.len() { trace[used as int + 1].0 } else { terminal };
        assert(descent::step(hop, after, key, read));
        let page = choose|page: Page| #[trigger] read.ensures(
            (hop.0.0, current.object), Ok((after.0, page)),
        ) && page.node.contents() == Contents::Branch(hop.1, hop.2);
        assert(same_page_contents(page, current));
        assert(writer::child_images(children@) == writer::child_images(hop.2@));
        same_point_cut(children@, hop.2@, key, 0, children.len() as int);
        assert(hop.3 == child);
        assert(writer::child_images(children@)[child] == writer::child_images(hop.2@)[child]);
        assert(descent::id(after.1) == children@[child].object);
        assert(children@[child].object == levels[remaining as int - 1][next].object);
        let prefix = path.drop_last();
        assert(prefix =~= route.take(remaining as int));
        assert(prefix.last() == next);
        assert(prefix == route.take(remaining as int));
        reconcile_point_trace_from(
            levels, route, root, initial, trace, terminal, final_state, rows, read,
            (remaining - 1) as nat, used + 1,
        );
        return;
    }
    let leaf = levels[0][route.first()];
    assert(path.last() == route.first());
    if used < trace.len() {
        let hop = trace[used as int];
        let after = if used + 1 < trace.len() { trace[used as int + 1].0 } else { terminal };
        assert(descent::step(hop, after, key, read));
        let page = choose|page: Page| #[trigger] read.ensures(
            (hop.0.0, leaf.object), Ok((after.0, page)),
        ) && page.node.contents() == Contents::Branch(hop.1, hop.2);
        assert(same_page_contents(page, leaf));
        assert(false);
    }
    same_terminal_leaf(terminal, leaf.object);
    let page = choose|page: Page| #[trigger] read.ensures(
        (terminal.0, leaf.object), Ok((final_state, page)),
    ) && page.node.contents() == Contents::Leaf(rows);
    assert(same_page_contents(page, leaf));
}

/// Reconcile the whole successful trace starting from the native root.
pub(super) proof fn reconcile_point_trace<S, E, Read>(
    levels: Seq<Seq<Page>>, route: Seq<int>, root: ObjectId, initial: S,
    trace: Seq<crate::checkpoint_descent::Hop<S>>,
    terminal: (S, crate::checkpoint_descent::Address), final_state: S,
    rows: Vec<crate::checkpoint_entries::Row>, read: Read,
)
    where Read: Fn(S, ObjectId) -> Result<(S, Page), E>,
    requires 0 < levels.len(), levels.last().len() == 1, levels.last()[0].object == root,
        row_route(levels, (levels.len() - 1) as nat, 0, route),
        levels[0][route.first()].node is Leaf,
        crate::checkpoint_descent::reached(
            trace, initial, root, terminal, crate::hosted_mount_generation::mount_watermark_address(), read,
        ),
        crate::checkpoint_descent::accepted(terminal, final_state, crate::checkpoint_walk::Contents::Leaf(rows), read),
        forall|depth: int, state: S, next: S, page: Page| 0 <= depth < route.len()
            && #[trigger] read.ensures((state, levels[depth][route[depth]].object), Ok((next, page))) ==>
            same_page_contents(page, levels[depth][route[depth]]),
    ensures crate::checkpoint_descent::id(terminal.1) == levels[0][route.first()].object,
        rows@.map(|_, row: crate::checkpoint_entries::Row| crate::checkpoint_cache::entry(row))
            == levels[0][route.first()].node->Leaf_0.entries@.map(
                |_, row: crate::checkpoint_entries::Row| crate::checkpoint_cache::entry(row),
            ),
        trace.len() == levels.len() - 1,
{
    reveal(crate::checkpoint_descent::reached);
    let top = (levels.len() - 1) as nat;
    assert(route[top as int] == route.last() == 0);
    assert(route.take(top as int + 1) =~= route);
    reconcile_point_trace_from(levels, route, root, initial, trace, terminal, final_state, rows, read, top, 0);
}

}
