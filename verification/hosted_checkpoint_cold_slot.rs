//! Select the watermark slot from the exact leaf reached by a cold tree lookup.
use crate::{
    ArenaLocation, ObjectFormatVersion, ObjectId, ObjectRecord,
    checkpoint_descent as descent, checkpoint_entries::Row, checkpoint_leaf_record,
    checkpoint_page::Node, checkpoint_record as physical, checkpoint_value::ValueSlot,
    checkpoint_walk::Contents, delta_chain::Step, hosted_checkpoint_compaction as compaction,
    hosted_checkpoint_leaf_roundtrip::{same_row, written_rows},
    hosted_journal_history::media_record, hosted_mount_generation::mount_watermark_address,
    hosted_recovered_roots::{self, Loaded}, mount_watermark_codec, root_wire::Scheme,
};
use vstd::prelude::*;

verus! {

spec fn agreeing_reads<P, E, F, Left, Right>(owner: &P, left: Left, right: Right) -> bool
    where Left: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, E>,
        Right: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, F>,
{
    forall|id: ObjectId, a: crate::delta_chain::Head, b: crate::delta_chain::Head|
        #[trigger] left.ensures((owner, id), Ok(a))
        && #[trigger] right.ensures((owner, id), Ok(b)) ==> compaction::same_head(a, b)
}

spec fn same_keys(a: Step, b: Step) -> bool {
    a.mutations@.len() == b.mutations@.len()
    && forall|j: int| 0 <= j < a.mutations@.len() ==>
        (#[trigger] a.mutations@[j]).key@ == (#[trigger] b.mutations@[j]).key@
}

spec fn cursor(steps: Seq<Step>, end: Option<ObjectId>, i: int) -> Option<ObjectId> {
    if i < steps.len() { Some(steps[i].object) } else { end }
}

struct ReplayTrace {
    steps: Seq<Step>,
    tree: Option<ObjectId>,
    totals: crate::checkpoint_totals::NodeTotals,
}

spec fn trace(c: crate::delta_chain::Chain) -> ReplayTrace {
    ReplayTrace { steps: c.newest_first@, tree: c.tree, totals: c.totals }
}

spec fn trace_complete<P, E, Read: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, E>>(
    owner: &P, head: ObjectId, c: ReplayTrace, end: Option<ObjectId>, read: Read,
) -> bool {
    use crate::delta_chain::{self, Head};
    delta_chain::follows(owner, head, c.steps, end, read) && match end {
        Some(id) => !delta_chain::ids(c.steps).contains(id)
            && read.ensures((owner, id), Ok(Head::Checkpoint { tree: c.tree, totals: c.totals })),
        None => c.tree.is_none() && delta_chain::zero(c.totals),
    }
}

/// A different adapter cannot choose another predecessor or checkpoint
/// when both successful decodes agree for each address they share.
proof fn same_replayed_chain<P, E, F, Left, Right>(
    owner: &P, head: ObjectId,
    a: ReplayTrace, ae: Option<ObjectId>, left: Left,
    b: ReplayTrace, be: Option<ObjectId>, right: Right, i: nat,
)
    where Left: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, E>,
        Right: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, F>,
    requires
        trace_complete(owner, head, a, ae, left),
        trace_complete(owner, head, b, be, right),
        agreeing_reads(owner, left, right),
        i <= a.steps.len(), i <= b.steps.len(),
        cursor(a.steps, ae, i as int) == cursor(b.steps, be, i as int),
    ensures a.tree == b.tree, a.totals == b.totals, ae == be,
        a.steps.len() == b.steps.len(),
        forall|j: int| i <= j < a.steps.len() ==>
            #[trigger] same_keys(a.steps[j], b.steps[j]),
    decreases a.steps.len() - i,
{
    use crate::delta_chain::{self, Head};
    let aa = a.steps;
    let bb = b.steps;
    if i < aa.len() {
        delta_chain::at(owner, head, aa, ae, left, i as int);
        let x = aa[i as int];
        let xn = cursor(aa, ae, i as int + 1);
        let ax = Head::Delta { previous: xn, depth: x.depth, delta_bytes: x.delta_bytes,
            mutations: x.mutations, totals: x.totals };
        assert(left.ensures((owner, x.object), Ok(ax)));
        if i == bb.len() {
            assert(be == Some(x.object));
            assert(right.ensures((owner, x.object), Ok(Head::Checkpoint { tree: b.tree, totals: b.totals })));
            assert(false);
        }
        delta_chain::at(owner, head, bb, be, right, i as int);
        let y = bb[i as int];
        let yn = cursor(bb, be, i as int + 1);
        let by = Head::Delta { previous: yn, depth: y.depth, delta_bytes: y.delta_bytes,
            mutations: y.mutations, totals: y.totals };
        assert(x.object == y.object);
        assert(right.ensures((owner, x.object), Ok(by)));
        assert(compaction::same_head(ax, by));
        assert(same_keys(x, y)) by {
            assert forall|j: int| 0 <= j < x.mutations@.len() implies
                (#[trigger] x.mutations@[j]).key@ == (#[trigger] y.mutations@[j]).key@ by {
                assert(compaction::same_row(x.mutations@[j], y.mutations@[j]));
            }
        }
        same_replayed_chain(owner, head, a, ae, left, b, be, right, i + 1);
        assert forall|j: int| i <= j < aa.len() implies #[trigger] same_keys(aa[j], bb[j]) by {
            if j == i {
                assert(aa[j] == x);
            }
        }
    } else {
        if i < bb.len() {
            delta_chain::at(owner, head, bb, be, right, i as int);
            let y = bb[i as int];
            assert(ae == Some(y.object));
            assert(left.ensures((owner, y.object), Ok(Head::Checkpoint { tree: a.tree, totals: a.totals })));
            assert(right.ensures((owner, y.object), Ok(Head::Delta {
                previous: cursor(bb, be, i as int + 1), depth: y.depth, delta_bytes: y.delta_bytes,
                mutations: y.mutations, totals: y.totals,
            })));
            assert(false);
        }
        assert(ae == be);
        if let Some(id) = ae {
            assert(left.ensures((owner, id), Ok(Head::Checkpoint { tree: a.tree, totals: a.totals })));
            assert(right.ensures((owner, id), Ok(Head::Checkpoint { tree: b.tree, totals: b.totals })));
        } else {
            assert(delta_chain::zero(a.totals) && delta_chain::zero(b.totals));
            assert(a.totals == b.totals);
        }
        assert(aa.len() == bb.len());
    }
}

proof fn complete_replays_agree<P, E, F, Left, Right>(
    owner: &P, head: ObjectId,
    a: ReplayTrace, ae: Option<ObjectId>, left: Left,
    b: ReplayTrace, be: Option<ObjectId>, right: Right,
)
    where Left: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, E>,
        Right: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, F>,
    requires
        trace_complete(owner, head, a, ae, left),
        trace_complete(owner, head, b, be, right),
        agreeing_reads(owner, left, right),
    ensures a.tree == b.tree, a.totals == b.totals, ae == be,
        a.steps.len() == b.steps.len(),
        forall|j: int| 0 <= j < a.steps.len() ==>
            #[trigger] same_keys(a.steps[j], b.steps[j]),
{
    use crate::delta_chain::{at, empty_end};
    if a.steps.len() == 0 { empty_end(owner, head, a.steps, ae, left); }
    else { at(owner, head, a.steps, ae, left, 0); }
    if b.steps.len() == 0 { empty_end(owner, head, b.steps, be, right); }
    else { at(owner, head, b.steps, be, right, 0); }
    same_replayed_chain(owner, head, a, ae, left, b, be, right, 0);
}

spec fn touches(rows: Seq<crate::delta_mutation::Mutation>, count: nat, key: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < count && (#[trigger] rows[i]).key@ == key
}

proof fn replay_row_absence(
    rows: Seq<crate::delta_mutation::Mutation>, count: nat, key: Seq<u8>, initial: Option<bool>,
)
    requires count <= rows.len(),
    ensures crate::overlay_batch::after_rows(rows, count, key, initial).is_none()
        == (!touches(rows, count, key) && initial.is_none()),
    decreases count,
{
    if count > 0 {
        replay_row_absence(rows, (count - 1) as nat, key, initial);
        assert(touches(rows, count, key)
            == (touches(rows, (count - 1) as nat, key) || rows[count - 1].key@ == key));
    }
}

proof fn replay_absence_agrees(a: Seq<Step>, b: Seq<Step>, count: nat, key: Seq<u8>)
    requires a.len() == b.len(), count <= a.len(),
        forall|j: int| 0 <= j < a.len() ==> #[trigger] same_keys(a[j], b[j]),
    ensures crate::projection_recovery::after_chain(a, count, key).is_none()
        == crate::projection_recovery::after_chain(b, count, key).is_none(),
    decreases count,
{
    if count > 0 {
        use crate::projection_recovery::after_chain;
        let j = a.len() - count;
        let x = a[j].mutations@;
        let y = b[j].mutations@;
        assert(same_keys(a[j], b[j]));
        assert(touches(x, x.len(), key) == touches(y, y.len(), key)) by {
            if touches(x, x.len(), key) {
                let k = choose|k: int| 0 <= k < x.len() && (#[trigger] x[k]).key@ == key;
                assert(y[k].key@ == key);
            }
            if touches(y, y.len(), key) {
                let k = choose|k: int| 0 <= k < y.len() && (#[trigger] y[k]).key@ == key;
                assert(x[k].key@ == key);
            }
        }
        replay_absence_agrees(a, b, (count - 1) as nat, key);
        replay_row_absence(x, x.len(), key, after_chain(a, (count - 1) as nat, key));
        replay_row_absence(y, y.len(), key, after_chain(b, (count - 1) as nat, key));
    }
}

proof fn folded_absence_implies_replay_absence(steps: Seq<Step>, count: nat, key: Seq<u8>)
    requires count <= steps.len(), !crate::checkpoint_fold::chain_slots(steps).contains_key(key),
    ensures crate::projection_recovery::after_chain(steps, count, key).is_none(),
    decreases steps.len() - count, count,
{
    use crate::checkpoint_fold::{chain_slots, retained_slot};
    if count == 0 {
        return;
    }
    let prefix = steps.drop_last();
    let oldest = steps.last().mutations@;
    retained_slot(chain_slots(prefix), oldest, oldest.len(), key);
    assert(!chain_slots(prefix).contains_key(key));
    assert(!touches(oldest, oldest.len(), key));
    // Compare suffixes of the same length. The oldermost step contributes
    // no entry, so every replay prefix starts with the same observation.
    replay_without_oldest(steps, count, key);
    folded_absence_implies_replay_absence(prefix, (count - 1) as nat, key);
}

proof fn replay_without_oldest(steps: Seq<Step>, count: nat, key: Seq<u8>)
    requires 0 < count <= steps.len(),
        !touches(steps.last().mutations@, steps.last().mutations@.len(), key),
    ensures crate::projection_recovery::after_chain(steps, count, key)
        == crate::projection_recovery::after_chain(steps.drop_last(), (count - 1) as nat, key),
    decreases count,
{
    if count == 1 {
        let rows = steps.last().mutations@;
        replay_row_absence(rows, rows.len(), key, None);
    } else {
        replay_without_oldest(steps, (count - 1) as nat, key);
        assert(steps.drop_last()[steps.len() - count] == steps[steps.len() - count]);
    }
}

/// The production point-read selector consults this captured checkpoint
/// when the recovered overlay and the retained fold describe the same steps.
fn read_replayed_checkpoint<B, E, Read>(
    projection: &crate::memo_projection::Projection<B>, key: &[u8],
    Ghost(steps): Ghost<Seq<Step>>, root: ObjectId, read: Read,
) -> (out: Result<Option<Vec<u8>>, E>)
    where Read: FnOnce(ObjectId, &[u8]) -> Result<Option<Vec<u8>>, E>,
    requires
        projection.tree == Some(root),
        crate::projection_recovery::after_chain(steps, steps.len() as nat, key@).is_none()
            ==> projection.overlay.presence(key@).is_none(),
        !crate::checkpoint_fold::chain_slots(steps).contains_key(key@),
        read.requires((root, key)),
    ensures read.ensures((root, key), out),
{
    proof { folded_absence_implies_replay_absence(steps, steps.len() as nat, key@); }
    read_projection_without_overlay(projection, key, root, read)
}

fn read_projection_without_overlay<B, E, Read>(
    projection: &crate::memo_projection::Projection<B>, key: &[u8], root: ObjectId, read: Read,
) -> (out: Result<Option<Vec<u8>>, E>)
    where Read: FnOnce(ObjectId, &[u8]) -> Result<Option<Vec<u8>>, E>,
    requires projection.tree == Some(root), projection.overlay.presence(key@).is_none(),
        read.requires((root, key)),
    ensures projection.tree == Some(root), read.ensures((root, key), out),
{
    assert(projection.overlay.value_at(key@).is_none());
    crate::related_selection::read_projected(&projection.overlay, key,
        |address: &[u8]| -> (result: Result<Option<Vec<u8>>, E>)
            requires address == key,
            ensures read.ensures((root, address), result),
        { read(root, address) })
}

/// Reconcile the projection returned by the production replay with a
/// second, complete walk before using its absence result at point read.
fn read_agreeing_replayed_checkpoint<P: Ord, B, V, E, F, K, L, Left, Right, Measure, Read, CheckLeft, CheckRight>(
    owner: &P, head: ObjectId, captured: &(crate::memo_projection::Projection<B>, V), key: &[u8],
    root: ObjectId, Ghost(chain): Ghost<crate::delta_chain::Chain>, Ghost(end): Ghost<Option<ObjectId>>,
    Ghost(left): Ghost<Left>, Ghost(right): Ghost<Right>, Ghost(measure): Ghost<Measure>, read: Read,
    Ghost(recovered): Ghost<Loaded<P>>, Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
    scheme: Scheme, version: ObjectFormatVersion, Ghost(check_left): Ghost<CheckLeft>, Ghost(check_right): Ghost<CheckRight>,
) -> (out: Result<Option<Vec<u8>>, E>)
    where Left: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, F>,
        Right: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, E>,
        Measure: FnOnce(&P, Option<ObjectId>) ->
            Result<crate::projection_recovery::Measured<B, V>, F>,
        Read: FnOnce(ObjectId, &[u8]) -> Result<Option<Vec<u8>>, E>,
        CheckLeft: Fn(&[u8]) -> Option<K>, CheckRight: Fn(&[u8]) -> Option<L>,
    requires
        crate::projection_recovery::recovered(owner, head, left, measure, *captured),
        crate::delta_chain::complete(owner, head, chain, end, right),
        forall|id: ObjectId, a: crate::delta_chain::Head|
            #[trigger] left.ensures((owner, id), Ok(a)) ==>
                compaction::authenticated_head(&recovered, image, index, scheme, id, version, check_left, a),
        forall|id: ObjectId, b: crate::delta_chain::Head|
            #[trigger] right.ensures((owner, id), Ok(b)) ==>
                compaction::authenticated_head(&recovered, image, index, scheme, id, version, check_right, b),
        chain.tree == Some(root),
        !crate::checkpoint_fold::chain_slots(chain.newest_first@).contains_key(key@),
        read.requires((root, key)),
    ensures read.ensures((root, key), out),
{
    proof {
        use crate::{delta_chain, projection_recovery};
        retained_adapters_agree(&recovered, owner, image, index, scheme, version,
            left, right, check_left, check_right);
        let (production, terminal, measured) = choose|
            production: delta_chain::Chain, terminal: Option<ObjectId>,
            measured: projection_recovery::Measured<B, V>|
                #[trigger] delta_chain::complete(owner, head, production, terminal, left)
                && #[trigger] measure.ensures((owner, production.tree), Ok(measured))
                && captured.0.tree == production.tree
                && (forall|address: Seq<u8>| #[trigger] captured.0.overlay.presence(address)
                    == projection_recovery::after_chain(
                        production.newest_first@, production.newest_first@.len() as nat, address));
        complete_replays_agree(owner, head, trace(production), terminal, left, trace(chain), end, right);
        assert(captured.0.tree == Some(root));
        replay_absence_agrees(production.newest_first@, chain.newest_first@,
            production.newest_first@.len() as nat, key@);
    }
    read_replayed_checkpoint(&captured.0, key, Ghost(chain.newest_first@), root, read)
}

/// Both adapters must authenticate successful reads against this one
/// recovered arena index. Agreement follows from those observations.
proof fn retained_adapters_agree<P: Ord, E, F, K, L, Left, Right, CheckLeft, CheckRight>(
    recovered: &Loaded<P>, owner: &P, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, version: ObjectFormatVersion,
    left: Left, right: Right, check_left: CheckLeft, check_right: CheckRight,
)
    where Left: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, E>,
        Right: Fn(&P, ObjectId) -> Result<crate::delta_chain::Head, F>,
        CheckLeft: Fn(&[u8]) -> Option<K>, CheckRight: Fn(&[u8]) -> Option<L>,
    requires
        forall|id: ObjectId, a: crate::delta_chain::Head|
            #[trigger] left.ensures((owner, id), Ok(a)) ==>
                compaction::authenticated_head(recovered, image, index, scheme, id, version, check_left, a),
        forall|id: ObjectId, b: crate::delta_chain::Head|
            #[trigger] right.ensures((owner, id), Ok(b)) ==>
                compaction::authenticated_head(recovered, image, index, scheme, id, version, check_right, b),
    ensures agreeing_reads(owner, left, right),
{
    assert forall|id: ObjectId, a: crate::delta_chain::Head, b: crate::delta_chain::Head|
        #[trigger] left.ensures((owner, id), Ok(a))
        && #[trigger] right.ensures((owner, id), Ok(b)) implies compaction::same_head(a, b) by {
        compaction::same_authenticated_head(recovered, image, index, scheme, id, version,
            check_left, check_right, a, b);
    }
}

/// Start both recovery readers at the component selected by the recovered
/// owner's root. Use the production mutation applicator and point selector.
fn read_checkpoint_from_retained_owner<'a, P: Ord, S, B, V, E, K, Load, Check, Measure, Start, Lookup, Value, MapError>(
    recovered: &Loaded<P>, owner: &'a P, root: ObjectId, depth: u64, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, check: Check,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
    measure: Measure, start: Start, values: (Lookup, Value), map_error: MapError,
) -> (out: Result<(crate::memo_projection::Projection<B>, Ghost<(ObjectId, Seq<Step>, Option<ObjectId>)>), ()>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        Check: Fn(&[u8]) -> Option<K> + Copy,
        Measure: FnOnce(&P, Option<ObjectId>) -> Result<crate::projection_recovery::Measured<B, V>, ()>,
        Start: FnOnce(&'a P) -> S,
        Lookup: Fn(S, Option<ObjectId>, &Vec<u8>) -> Result<(S, Option<Vec<u8>>), ()> + Copy,
        Value: Fn(S, &ValueSlot) -> Result<(S, Vec<u8>), ()> + Copy,
        MapError: Fn(ObjectId, crate::delta_totals::ApplyError<()>) -> (),
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@ == mount_watermark_address(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|address: &[u8]| #[trigger] check.requires((address,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
        forall|tree: Option<ObjectId>| #[trigger] measure.requires((owner, tree)),
        start.requires((owner,)),
        forall|s: S, tree: Option<ObjectId>, address: &Vec<u8>|
            #[trigger] values.0.requires((s, tree, address)),
        forall|s: S, slot: &ValueSlot| #[trigger] values.1.requires((s, slot)),
        forall|id: ObjectId, error: crate::delta_totals::ApplyError<()>|
            #[trigger] map_error.requires((id, error)),
    ensures out matches Ok((projection, chain)) ==>
        projection.tree == Some(root) && projection.overlay.presence(key@).is_none()
        && compaction::recovered_kv_head(recovered, *owner, chain@.0)
        && compaction::authenticated_chain(
            recovered, image, index, scheme, chain@.0, Some(root), depth, version, check,
            crate::checkpoint_fold::chain_slots(chain@.1), chain@.1, chain@.2,
        ),
{
    use crate::{checkpoint_fold as fold, delta_chain, projection_recovery};
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let head = compaction::recovered_mount_head(recovered, owner, version, scheme, load, Ghost(image), Ghost(index))?;
    let ghost stable = &image;
    let ghost locations = &index;
    let load_head = |p: &P, id: ObjectId| -> (out: Result<delta_chain::Head, ()>)
        ensures out matches Ok(decoded) ==> compaction::authenticated_head(
            recovered, *stable, *locations, scheme, id, version, check, decoded),
    {
        compaction::read_retained_projection_head(recovered, p, id, version, scheme, load, check,
            Ghost(stable), Ghost(locations)).map_err(|_| ())
    };
    let updates = fold::collect(owner, Some(head), Some(root), depth, load_head).map_err(|_| ())?;
    let address = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    if updates.contains_key(&address) {
        return Err(());
    }
    let ghost (steps, end) = choose|steps: Seq<Step>, end: Option<ObjectId>|
        #[trigger] fold::follows(owner, Some(head), steps, end, load_head)
        && fold::ends_at(owner, steps, end, Some(root), load_head)
        && steps.len() == depth && fold::chain_slots(steps) == updates.deep_view();
    assert(end.is_some());
    let ghost totals = choose|totals: crate::checkpoint_totals::NodeTotals|
        #[trigger] load_head.ensures((owner, end.unwrap()), Ok(delta_chain::Head::Checkpoint { tree: Some(root), totals }));
    let captured = projection_recovery::read(owner, head, load_head, measure, start, values, map_error)
        .map_err(|_| ())?;
    proof {
        assert(address.deep_view() =~= key@);
        assert(!fold::chain_slots(steps).contains_key(key@));
        let (actual, terminal, measured) = choose|
            actual: delta_chain::Chain, terminal: Option<ObjectId>,
            measured: projection_recovery::Measured<B, V>|
                #[trigger] delta_chain::complete(owner, head, actual, terminal, load_head)
                && #[trigger] measure.ensures((owner, actual.tree), Ok(measured))
                && captured.0.tree == actual.tree
                && (forall|a: Seq<u8>| #[trigger] captured.0.overlay.presence(a)
                    == projection_recovery::after_chain(actual.newest_first@, actual.newest_first@.len() as nat, a));
        let folded = ReplayTrace { steps, tree: Some(root), totals };
        assert(trace_complete(owner, head, folded, end, load_head));
        retained_adapters_agree(recovered, owner, image, index, scheme, version,
            load_head, load_head, check, check);
        complete_replays_agree(owner, head, trace(actual), terminal, load_head, folded, end, load_head);
        folded_absence_implies_replay_absence(steps, steps.len() as nat, key@);
        replay_absence_agrees(actual.newest_first@, steps, steps.len() as nat, key@);
        assert(captured.0.tree == Some(root));
        assert(captured.0.overlay.presence(key@).is_none());
    }
    proof {
        compaction::certify_folded_chain(
            recovered, image, index, scheme, owner, head, Some(root), depth, version, check,
            load_head, steps, end,
        );
    }
    Ok((captured.0, Ghost((head, steps, end))))
}

pub(crate) closed spec fn retained_page<P: Ord>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, record: ObjectRecord,
) -> bool {
    &&& recovered.records@.contains_key(id)
    &&& media_record(image, (id, index[id]), scheme, record)
    &&& record.same_contents(&recovered.records@[id])
    &&& record.contents().2.len() <= usize::MAX && record.contents().3.len() <= usize::MAX
}

pub(super) proof fn retained_record_agrees<P: Ord>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, observed: &ObjectRecord,
)
    requires retained_page(recovered, image, index, scheme, id, *observed),
    ensures observed.same_contents(&recovered.records@[id]),
        observed.contents().2.len() <= usize::MAX, observed.contents().3.len() <= usize::MAX,
{
}

spec fn loaded_page<P: Ord, E, F: Fn(&[u8]) -> Result<(), E>>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, handle: descent::Loaded, validate: F,
) -> bool {
    handle.object == id && exists|record: ObjectRecord|
        #[trigger] retained_page(recovered, image, index, scheme, id, record)
        && physical::parsed(&record, handle.node, validate)
}

proof fn certify_read<P: Ord>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, record: &ObjectRecord,
)
    requires hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        recovered.records@.contains_key(id),
        media_record(*image, (id, (*index)[id]), scheme, *record),
        record.contents().2.len() <= usize::MAX, record.contents().3.len() <= usize::MAX,
    ensures retained_page(recovered, *image, *index, scheme, id, *record),
{
    hosted_recovered_roots::reread_retained_record(recovered, *image, *index, scheme, id, record);
}

proof fn certify_decoded<P: Ord, E, F: Fn(&[u8]) -> Result<(), E>>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, record: &ObjectRecord, handle: descent::Loaded, validate: F,
)
    requires retained_page(recovered, *image, *index, scheme, id, *record),
        handle.object == id, physical::parsed(record, handle.node, validate),
    ensures loaded_page(recovered, *image, *index, scheme, id, handle, validate),
{}

spec fn watermark_at(row: Row, namespace: u64, minimum: u64) -> bool {
    row.key@ == mount_watermark_address()
    && (row.value matches ValueSlot::Inline(bytes)
        && mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((owner, sequence))
        && owner == namespace && sequence >= minimum)
}

pub(crate) closed spec fn contains_watermark(rows: Seq<Row>, namespace: u64, minimum: u64) -> bool {
    exists|i: int| 0 <= i < rows.len() && #[trigger] watermark_at(rows[i], namespace, minimum)
}

pub(crate) open spec fn watermark_value(row: Row, namespace: u64, sequence: u64) -> bool {
    row.key@ == mount_watermark_address()
    && (row.value matches ValueSlot::Inline(bytes)
        && mount_watermark_codec::decoded_mount_watermark(bytes@) == Some((namespace, sequence)))
}

proof fn selected_watermark<E, F: Fn(&[u8]) -> Result<(), E>>(
    record: &ObjectRecord, version: ObjectFormatVersion, rows: Seq<Row>,
    handle: descent::Loaded, slot: Option<ValueSlot>, validate: F,
    namespace: u64, minimum: u64,
)
    requires checkpoint_leaf_record::encoded(*record, version, rows),
        record.contents().2.len() <= usize::MAX, record.contents().3.len() <= usize::MAX,
        physical::parsed(record, handle.node, validate), handle.node is Leaf,
        physical::ordered(handle.node),
        descent::slot(handle.node->Leaf_0.entries@, mount_watermark_address(), slot),
        contains_watermark(rows, namespace, minimum),
    ensures slot matches Some(ValueSlot::Inline(value))
        && mount_watermark_codec::decoded_mount_watermark(value@) matches Some((owner, sequence))
        && owner == namespace && sequence >= minimum
        && (exists|i: int| 0 <= i < rows.len() && #[trigger] watermark_value(rows[i], owner, sequence)
            && (rows[i].value matches ValueSlot::Inline(stored) && stored@ == value@)),
{
    let leaf = handle.node->Leaf_0;
    written_rows(record, version, rows, leaf, validate);
    let i = choose|i: int| 0 <= i < rows.len() && #[trigger] watermark_at(rows[i], namespace, minimum);
    assert(same_row(rows[i], leaf.entries@[i]));
    assert(slot == Some(leaf.entries@[i].value));
    let sequence = mount_watermark_codec::decoded_mount_watermark(
        rows[i].value->Inline_0@,
    ).unwrap().1;
    assert(watermark_value(rows[i], namespace, sequence));
    let selected = slot.unwrap()->Inline_0;
    assert(rows[i].value->Inline_0@ == selected@);
    assert(exists|j: int| 0 <= j < rows.len() && #[trigger] watermark_value(rows[j], namespace, sequence)
        && (rows[j].value matches ValueSlot::Inline(stored) && stored@ == selected@));
}

fn matches_terminal_leaf(selected: ObjectId, expected: ObjectId) -> (matches: bool)
    ensures matches == (selected == expected),
{
    selected.same(&expected)
}

pub(crate) fn read_retained_mount_bytes<P: Ord, E, K, Load, F>(
    recovered: &Loaded<P>, system: &P, root: ObjectId, expected_leaf: ObjectId, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, validate: F,
    Ghost(image): Ghost<&Seq<u8>>, Ghost(index): Ghost<&Map<ObjectId, ArenaLocation>>,
    Ghost(source): Ghost<&Seq<Row>>, namespace: u64, minimum: u64,
) -> (out: Result<Vec<u8>, ()>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        F: Fn(&[u8]) -> Result<(), K> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        key@ == mount_watermark_address(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] validate.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(*image, (id, (*index)[id]), scheme, record),
        forall|record: ObjectRecord|
            #[trigger] retained_page(recovered, *image, *index, scheme, expected_leaf, record)
                && record.contents().0 == crate::ObjectKind::KvLeaf ==>
                checkpoint_leaf_record::encoded(record, version, *source)
                && contains_watermark(*source, namespace, minimum),
    ensures out matches Ok(bytes) ==>
        mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((owner, sequence))
        && owner == namespace && sequence >= minimum
        && (exists|i: int| 0 <= i < source.len() && #[trigger] watermark_value((*source)[i], owner, sequence))
        && (exists|record:ObjectRecord| #[trigger] load.ensures((system,expected_leaf),Ok(record))
            && retained_page(recovered,*image,*index,scheme,expected_leaf,record)),
{
    let read = |_: Option<ObjectId>, id: ObjectId| -> (result: Result<(Option<ObjectId>, descent::Loaded), ()>)
        ensures result matches Ok((next, handle)) ==> next == Some(id)
            && loaded_page(recovered, *image, *index, scheme, id, handle, validate)
            && physical::ordered(handle.node)
            && exists|record:ObjectRecord| #[trigger] load.ensures((system,id),Ok(record))
                && retained_page(recovered,*image,*index,scheme,id,record),
    {
        let record = load(system, id).map_err(|_| ())?;
        let bytes = record.canonical_bytes();
        let refs = record.references();
        assert(record.contents().2.len() == bytes.len());
        assert(record.contents().3.len() == refs.len());
        proof { certify_read(recovered, image, index, scheme, id, &record); }
        let handle = physical::read(id, &record, version, validate).map_err(|_| ())?;
        proof { certify_decoded(recovered, image, index, scheme, id, &record, handle, validate); }
        Ok((Some(id), handle))
    };
    let result = descent::lookup_with_state(None, Some(root), key, read);
    let (Some(selected), slot) = result.map_err(|_| ())? else { return Err(()); };
    if !matches_terminal_leaf(selected, expected_leaf) {
        return Err(());
    }
    proof {
        let (path, terminal, rows) = choose|
            path: Seq<descent::Hop<Option<ObjectId>>>,
            terminal: (Option<ObjectId>, descent::Address), rows: Vec<Row>|
            #![trigger descent::reached(path, None::<ObjectId>, root, terminal, key@, read),
                descent::accepted(terminal, Some(selected), Contents::Leaf(rows), read)]
            descent::reached(path, None::<ObjectId>, root, terminal, key@, read)
            && descent::accepted(terminal, Some(selected), Contents::Leaf(rows), read)
            && descent::slot(rows@, key@, slot);
        let id = descent::id(terminal.1);
        let handle = choose|handle: descent::Loaded|
            #[trigger] read.ensures((terminal.0, id), Ok((Some(selected), handle)))
            && crate::checkpoint_page::agrees(terminal.1, handle)
            && handle.node.contents() == Contents::Leaf(rows);
        assert(id == expected_leaf);
        assert(exists|record:ObjectRecord| #[trigger] load.ensures((system,expected_leaf),Ok(record))
            && retained_page(recovered,*image,*index,scheme,expected_leaf,record));
        let record = choose|record: ObjectRecord|
            #[trigger] retained_page(recovered, *image, *index, scheme, id, record)
            && physical::parsed(&record, handle.node, validate);
        assert(handle.node is Leaf && handle.node->Leaf_0.entries == rows);
        selected_watermark(&record, version, *source, handle, slot, validate, namespace, minimum);
    }
    let Some(ValueSlot::Inline(bytes)) = slot else { return Err(()); };
    Ok(bytes)
}

proof fn keep_routed_terminal<S>(terminal: (S, descent::Address), leaf: ObjectId)
    requires descent::id(terminal.1) == leaf,
    ensures descent::id(terminal.1) == leaf,
{
}

proof fn bind_retained_load<P: Ord, E, K, Load, F>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>, scheme: Scheme,
    system: &P, id: ObjectId, load: Load, record: ObjectRecord, handle: descent::Loaded, validate: F,
)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E>,
        F: Fn(&[u8]) -> Result<(), K>,
    requires load.ensures((system, id), Ok(record)),
        retained_page(recovered, *image, *index, scheme, id, record),
        physical::parsed(&record, handle.node, validate),
    ensures exists|actual: ObjectRecord| #[trigger] load.ensures((system, id), Ok(actual))
        && retained_page(recovered, *image, *index, scheme, id, actual)
        && physical::parsed(&actual, handle.node, validate),
{
    assert(load.ensures((system, id), Ok(record)));
}

pub(super) open spec fn retained_watermark_row<P: Ord>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, version: ObjectFormatVersion, leaf: ObjectId, bytes: Seq<u8>,
) -> bool {
    exists|record: ObjectRecord, rows: Seq<Row>|
        retained_page(recovered, image, index, scheme, leaf, record)
        && #[trigger] checkpoint_leaf_record::encoded(record, version, rows)
        && exists|i: int| 0 <= i < rows.len()
            && rows[i].key@ == mount_watermark_address()
            && (rows[i].value matches ValueSlot::Inline(stored) && stored@ == bytes)
}

/// Tie the retained terminal leaf to the watermark route from this tree.
pub(super) open spec fn retained_watermark_route<P: Ord, K, Validate>(
    recovered: &Loaded<P>, tree: ObjectId, leaf: ObjectId,
    levels: Seq<Seq<descent::Loaded>>, route: Seq<int>, validate: Validate,
) -> bool
    where Validate: Fn(&[u8]) -> Result<(), K>,
{
    &&& 0 < levels.len()
    &&& levels.last().len() == 1 && levels.last()[0].object == tree
    &&& crate::hosted_checkpoint_recovered_closure::row_route(levels, (levels.len() - 1) as nat, 0, route)
    &&& levels[0][route.first()].object == leaf
    &&& levels[0][route.first()].node is Leaf
    &&& forall|d: int| 0 <= d < route.len() ==> {
        let page = #[trigger] levels[d][route[d]];
        recovered.records@.contains_key(page.object)
            && physical::parsed(&recovered.records@[page.object], page.node, validate)
    }
}

proof fn parsed_retained_route_page<K, Validate>(
    retained: &ObjectRecord, built: &ObjectRecord, page: descent::Loaded, validate: Validate,
)
    where Validate: Fn(&[u8]) -> Result<(), K>,
    requires retained.same_contents(built), physical::parsed(built, page.node, validate),
    ensures physical::parsed(retained, page.node, validate),
{
    assert forall|i: int| 0 <= i < built.contents().3.len() implies
        #[trigger] built.contents().3[i].fields() == retained.contents().3[i].fields() by {
        assert(retained.contents().3[i].fields() == built.contents().3[i].fields());
    }
    crate::hosted_watermark_leaf_rebuild::transfer_page_parse(page, retained, built, validate);
}

#[verifier::spinoff_prover]
proof fn authenticate_retained_watermark_route<P: Ord, K, Validate>(
    recovered: &Loaded<P>, tree: ObjectId, leaf: ObjectId,
    levels: Seq<Seq<descent::Loaded>>, route: Seq<int>,
    built: Map<ObjectId, ObjectRecord>, validate: Validate,
)
    where Validate: Fn(&[u8]) -> Result<(), K>,
    requires
        0 < levels.len(), levels.last().len() == 1, levels.last()[0].object == tree,
        crate::hosted_checkpoint_recovered_closure::row_route(levels, (levels.len() - 1) as nat, 0, route),
        levels[0][route.first()].object == leaf,
        levels[0][route.first()].node is Leaf,
        forall|d: int| 0 <= d < route.len() ==> {
            let page = #[trigger] levels[d][route[d]];
            let id = page.object;
            &&& recovered.records@.contains_key(id) && built.contains_key(id)
            &&& recovered.records@[id].same_contents(&built[id])
            &&& physical::parsed(&built[id], page.node, validate)
        },
    ensures retained_watermark_route(recovered, tree, leaf, levels, route, validate),
{
    assert forall|d: int| 0 <= d < route.len() implies {
        let page = #[trigger] levels[d][route[d]];
        recovered.records@.contains_key(page.object)
            && physical::parsed(&recovered.records@[page.object], page.node, validate)
    } by {
        let page = levels[d][route[d]];
        let id = page.object;
        parsed_retained_route_page(&recovered.records@[id], &built[id], page, validate);
    }
}

/// For a certified route, derive the terminal leaf from the native read
/// trace and recover the watermark bytes from that leaf.
#[verifier::spinoff_prover]
pub(super) fn read_routed_mount_bytes<P: Ord, E, K, Load, F>(
    recovered: &Loaded<P>, system: &P, root: ObjectId, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, validate: F,
    Ghost(image): Ghost<&Seq<u8>>, Ghost(index): Ghost<&Map<ObjectId, ArenaLocation>>,
    Ghost(levels): Ghost<Seq<Seq<descent::Loaded>>>, Ghost(route): Ghost<Seq<int>>,
    Ghost(built): Ghost<Map<ObjectId, ObjectRecord>>, Ghost(source): Ghost<Seq<Row>>,
    namespace: u64, minimum: u64,
) -> (out: Result<Vec<u8>, ()>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        F: Fn(&[u8]) -> Result<(), K> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        key@ == mount_watermark_address(),
        0 < levels.len(), levels.last().len() == 1, levels.last()[0].object == root,
        crate::hosted_checkpoint_recovered_closure::row_route(levels, (levels.len() - 1) as nat, 0, route),
        levels[0][route.first()].node is Leaf,
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|k: &[u8]| #[trigger] validate.requires((k,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(*image, (id, (*index)[id]), scheme, record),
        forall|d: int| 0 <= d < route.len() ==> {
            let page = #[trigger] levels[d][route[d]];
            let id = page.object;
            &&& recovered.records@.contains_key(id) && built.contains_key(id)
            &&& recovered.records@[id].same_contents(&built[id])
            &&& physical::parsed(&built[id], page.node, validate)
        },
        checkpoint_leaf_record::encoded(built[levels[0][route.first()].object], version, source),
        contains_watermark(source, namespace, minimum),
    ensures out matches Ok(bytes) ==>
        mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((owner, sequence))
        && owner == namespace && sequence >= minimum
        && (exists|i: int| 0 <= i < source.len() && #[trigger] watermark_value(source[i], owner, sequence)
            && (source[i].value matches ValueSlot::Inline(stored) && stored@ == bytes@))
        && retained_watermark_route(recovered, root, levels[0][route.first()].object, levels, route, validate)
        && retained_watermark_row(recovered, *image, *index, scheme, version, levels[0][route.first()].object, bytes@)
        && (exists|record: ObjectRecord|
            #[trigger] load.ensures((system, levels[0][route.first()].object), Ok(record))
            && checkpoint_leaf_record::encoded(record, version, source)),
{
    use crate::hosted_checkpoint_recovered_closure as closure;
    let ghost leaf = levels[0][route.first()].object;
    proof {
        assert(levels[0][route[0]] == levels[0][route.first()]);
        retained_leaf_encoding(recovered, *image, *index, scheme, leaf, built[leaf], version, source);
    }
    let ghost route_levels = &levels;
    let ghost route_indices = &route;
    let ghost originals = &built;
    let read = |_: Option<ObjectId>, id: ObjectId| -> (result: Result<(Option<ObjectId>, descent::Loaded), ()>)
        ensures result matches Ok((next, handle)) ==> next == Some(id)
            && loaded_page(recovered, *image, *index, scheme, id, handle, validate)
            && (exists|record: ObjectRecord| #[trigger] load.ensures((system, id), Ok(record))
                && retained_page(recovered, *image, *index, scheme, id, record)
                && physical::parsed(&record, handle.node, validate))
            && physical::ordered(handle.node)
            && forall|d: int| 0 <= d < route_indices.len() && (#[trigger] (*route_levels)[d][(*route_indices)[d]]).object == id ==>
                closure::same_page_contents(handle, (*route_levels)[d][(*route_indices)[d]]),
    {
        let record = load(system, id).map_err(|_| ())?;
        let bytes = record.canonical_bytes();
        let refs = record.references();
        assert(record.contents().2.len() == bytes.len());
        assert(record.contents().3.len() == refs.len());
        proof { certify_read(recovered, image, index, scheme, id, &record); }
        let handle = physical::read(id, &record, version, validate).map_err(|_| ())?;
        proof {
            certify_decoded(recovered, image, index, scheme, id, &record, handle, validate);
            assert forall|d: int| 0 <= d < route_indices.len() && (#[trigger] (*route_levels)[d][(*route_indices)[d]]).object == id
                implies closure::same_page_contents(handle, (*route_levels)[d][(*route_indices)[d]]) by {
                let expected = (*route_levels)[d][(*route_indices)[d]];
                closure::authenticated_page_contents(
                    recovered, *image, *index, scheme, &record, &(*originals)[id], handle, expected, validate,
                );
            }
        }
        proof { bind_retained_load(recovered, image, index, scheme, system, id, load, record, handle, validate); }
        Ok((Some(id), handle))
    };
    let (last, slot) = descent::lookup_with_state(None, Some(root), key, read).map_err(|_| ())?;
    proof {
        let (path, terminal, rows) = choose|
            path: Seq<descent::Hop<Option<ObjectId>>>,
            terminal: (Option<ObjectId>, descent::Address), rows: Vec<Row>|
            #![trigger descent::reached(path, None::<ObjectId>, root, terminal, key@, read),
                descent::accepted(terminal, last, Contents::Leaf(rows), read)]
            descent::reached(path, None::<ObjectId>, root, terminal, key@, read)
            && descent::accepted(terminal, last, Contents::Leaf(rows), read)
            && descent::slot(rows@, key@, slot);
        closure::reconcile_point_trace(levels, route, root, None, path, terminal, last, rows, read);
        keep_routed_terminal(terminal, leaf);
        authenticate_retained_watermark_route(recovered, root, leaf, levels, route, built, validate);
        let handle = choose|handle: descent::Loaded|
            #[trigger] read.ensures((terminal.0, leaf), Ok((last, handle)))
            && crate::checkpoint_page::agrees(terminal.1, handle)
            && handle.node.contents() == Contents::Leaf(rows);
        let record = choose|record: ObjectRecord|
            #[trigger] load.ensures((system, leaf), Ok(record))
            && retained_page(recovered, *image, *index, scheme, leaf, record)
            && physical::parsed(&record, handle.node, validate);
        assert(checkpoint_leaf_record::encoded(record, version, source));
        assert(exists|actual: ObjectRecord| #[trigger] load.ensures((system, leaf), Ok(actual))
            && checkpoint_leaf_record::encoded(actual, version, source)) by {
            assert(load.ensures((system, leaf), Ok(record)));
        }
        assert(handle.node is Leaf && handle.node->Leaf_0.entries == rows);
        selected_watermark(&record, version, source, handle, slot, validate, namespace, minimum);
        let bytes = slot.unwrap()->Inline_0;
        let sequence = mount_watermark_codec::decoded_mount_watermark(bytes@).unwrap().1;
        let i = choose|i: int| 0 <= i < source.len()
            && #[trigger] watermark_value(source[i], namespace, sequence)
            && (source[i].value matches ValueSlot::Inline(stored) && stored@ == bytes@);
        reveal(watermark_value);
        assert(source[i].key@ == mount_watermark_address());
        assert(retained_watermark_row(recovered, *image, *index, scheme, version, leaf, bytes@)) by {
            assert(retained_page(recovered, *image, *index, scheme, leaf, record));
            assert(exists|j: int| 0 <= j < source.len()
                && source[j].key@ == mount_watermark_address()
                && (source[j].value matches ValueSlot::Inline(stored) && stored@ == bytes@));
        }
    }
    let Some(ValueSlot::Inline(bytes)) = slot else { return Err(()); };
    Ok(bytes)
}

/// Bind the cold point reader's leaf premise to the encoding of one rebuilt
/// record and the exact accepted recovery index entry for its object ID.
pub(super) proof fn retained_leaf_encoding<P: Ord>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme,
    id: ObjectId, built: ObjectRecord, version: ObjectFormatVersion, rows: Seq<Row>,
)
    requires recovered.records@.contains_key(id),
        recovered.records@[id].same_contents(&built),
        checkpoint_leaf_record::encoded(built, version, rows),
    ensures forall|record: ObjectRecord| #[trigger] retained_page(recovered, image, index, scheme, id, record)
        ==> checkpoint_leaf_record::encoded(record, version, rows),
{
    let original = built.contents().3;
    let expected = original.map(|_, edge: crate::ObjectReference| edge.fields());
    assert forall|record: ObjectRecord|
        #[trigger] retained_page(recovered, image, index, scheme, id, record)
        implies checkpoint_leaf_record::encoded(record, version, rows) by {
        let observed = record.contents().3;
        let actual = observed.map(|_, edge: crate::ObjectReference| edge.fields());
        let retained = recovered.records@[id].contents().3;
        assert(actual.len() == expected.len());
        assert forall|i: int| 0 <= i < actual.len() implies actual[i] == expected[i] by {
            assert(observed[i].fields() == retained[i].fields());
            assert(retained[i].fields() == original[i].fields());
        }
        assert(actual =~= expected);
    }
}

fn checkpoint_after_recovered_overlay<P: Ord, E, K, Load, Check>(
    recovered: &Loaded<P>, system: &P, root: ObjectId, depth: u64, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, check: Check,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
) -> (out: Result<(ObjectId, Ghost<(ObjectId, Seq<Step>, Option<ObjectId>)>), ()>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        Check: Fn(&[u8]) -> Option<K> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        key@ == mount_watermark_address(),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
    ensures out matches Ok((selected, witness)) ==>
        selected == root
        && compaction::recovered_kv_head(recovered, *system, witness@.0)
        && compaction::authenticated_chain(recovered, image, index, scheme, witness@.0,
            Some(selected), depth, version, check,
            crate::checkpoint_fold::chain_slots(witness@.1), witness@.1, witness@.2)
        && !crate::checkpoint_fold::chain_slots(witness@.1).contains_key(key@),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let (head, updates, witness) = compaction::collect_from_recovered_mount_root(
        recovered, system, Some(root), depth, version, scheme, load, check, Ghost(image), Ghost(index),
    )?;
    let address = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    if updates.contains_key(&address) {
        return Err(());
    }
    proof {
        assert(address.deep_view() =~= key@);
        assert(!updates.deep_view().contains_key(address.deep_view()));
    }
    Ok((root, Ghost((head, witness@.0, witness@.1))))
}

/// Carry the checkpoint value from the post-retirement journal and
/// authenticated preload into the first management ingress decision.
fn deny_retired_sync_from_checkpoint<'a, P: Ord, Sink: crate::group_frontier::ResizeWal, S, B, V, E, K, Load, F, Measure, Start, Lookup, Value, MapError, Identify>(
    recovered: &Loaded<P>, sink: &Sink, system: &'a P, root: ObjectId, depth: u64, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, validate: F,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
    Ghost(identify): Ghost<Identify>,
    Ghost(journal): Ghost<Seq<u8>>, Ghost(folded): Ghost<Map<P, crate::RootState>>, Ghost(prior_resizes): Ghost<nat>,
    Ghost(source): Ghost<Seq<Row>>, Ghost(levels): Ghost<Seq<Seq<descent::Loaded>>>,
    Ghost(built): Ghost<Map<ObjectId, ObjectRecord>>, Ghost(all_rows): Ghost<Seq<Row>>,
    Ghost(watermark_row): Ghost<int>, Ghost(leaf_index): Ghost<int>,
    namespace: u64, retired_id: u128, retired_sequence: u64,
    measure: Measure, start: Start, values: (Lookup, Value), map_error: MapError,
    inspected: Result<(), u8>, configured: Result<(), u8>, claimed: bool, listener: Option<u64>,
    admissions: &[(u64, u128, u64, bool)], recovery_failed: u8, missing: u8, no_listener: u8,
) -> (out: (Result<u64, u8>, Ghost<Option<(ObjectId, ObjectId)>>))
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        F: Fn(&[u8]) -> Result<(), K> + Copy,
        Measure: FnOnce(&P, Option<ObjectId>) -> Result<crate::projection_recovery::Measured<B, V>, ()>,
        Start: FnOnce(&'a P) -> S,
        Lookup: Fn(S, Option<ObjectId>, &Vec<u8>) -> Result<(S, Option<Vec<u8>>), ()> + Copy,
        Value: Fn(S, &ValueSlot) -> Result<(S, Vec<u8>), ()> + Copy,
        MapError: Fn(ObjectId, crate::delta_totals::ApplyError<()>) -> (),
        Identify: Fn(&ObjectRecord) -> [u8; 32],
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        crate::hosted_recovery_barrier::canonical_images_at_wal_retirement(sink, image, journal, prior_resizes),
        recovered.journal@ == Some((sink.roots_target(), journal)),
        recovered.history@.map_values(|row: (crate::RootState, u64)| row.0) == folded,
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@ == mount_watermark_address(),
        forall|tree: Option<ObjectId>| #[trigger] measure.requires((system, tree)),
        start.requires((system,)),
        forall|s: S, tree: Option<ObjectId>, address: &Vec<u8>| #[trigger] values.0.requires((s, tree, address)),
        forall|s: S, slot: &ValueSlot| #[trigger] values.1.requires((s, slot)),
        forall|id: ObjectId, error: crate::delta_totals::ApplyError<()>|
            #[trigger] map_error.requires((id, error)),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] validate.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
        0 < levels.len(), levels.last().len() == 1, levels.last()[0].object == root,
        crate::hosted_checkpoint_recovered_closure::decoded_route_input(
            levels, all_rows, built, validate, watermark_row, leaf_index,
        ),
        crate::hosted_journal_history::identified_by(recovered.records@, identify),
        forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& built.contains_key(page.object)
            &&& ObjectRecord::labels_ordered(built[page.object].contents().3)
        },
        crate::hosted_journal_history::identified_by(built, identify),
        forall|a: &ObjectRecord, b: &ObjectRecord, digest: [u8; 32]|
            #[trigger] identify.ensures((a,), digest)
                && #[trigger] identify.ensures((b,), digest) ==> a.same_contents(b),
        scheme.algorithm@ != seq![0u8, 0u8], scheme.construction@ != seq![0u8, 0u8],
        0 <= leaf_index < levels[0].len(), levels[0][leaf_index].node is Leaf,
        built.contains_key(levels[0][leaf_index].object),
        checkpoint_leaf_record::encoded(built[levels[0][leaf_index].object], version, source),
        contains_watermark(source, namespace, retired_sequence),
        (retired_id & 0x3fff_ffff_ffff_ffff) | (((retired_id >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int, row: int, sequence: u64|
            0 <= i < admissions@.len() && 0 <= row < source.len()
            && #[trigger] watermark_value(source[row], namespace, sequence) ==>
            (#[trigger] admissions@[i]).0 > sequence,
        forall|i: int| 0 <= i < admissions@.len() ==>
            (((#[trigger] admissions@[i]).1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out.0 == Err(recovery_failed) || out.0 == match inspected {
        Err(error) => Err(error),
        Ok(()) => if claimed && listener.is_some() {
            match configured { Ok(()) => Err(missing), Err(error) => Err(error) }
        } else { Err(no_listener) },
    },
    out.0 != Err(recovery_failed) ==> out.1@.is_some(),
    out.1@ matches Some((commit, head)) ==>
        folded.contains_key(*system) && commit == folded[*system].commit
        && index.contains_key(commit) && index.contains_key(head)
        && compaction::recovered_kv_head(recovered, *system, head),
{
    hide(crate::hosted_checkpoint_recovered_closure::row_route);
    hide(crate::checkpoint_record::parsed);
    let ghost route = crate::hosted_checkpoint_recovered_closure::route_from_decoded_layout(
        levels, all_rows, built, validate, watermark_row, leaf_index,
    );
    let check = |address: &[u8]| -> (out: Option<K>) { validate(address).err() };
    let out = read_checkpoint_from_retained_owner(
        recovered, system, root, depth, key, version, scheme, load, check, Ghost(image), Ghost(index),
        measure, start, values, map_error,
    );
    let Ok((projection, chain)) = out else { return (Err(recovery_failed), Ghost(None)); };
    let ghost (head, steps, end) = chain@;
    proof {
        crate::hosted_checkpoint_recovered_closure::checkpoint_payloads_from_preload(
            levels, recovered, built, image, index, scheme, identify,
        );
        crate::hosted_checkpoint_recovered_closure::retained_route_from_recovery(
            recovered, levels, built, all_rows, watermark_row, leaf_index, image, index, scheme,
            *system, head, depth, version, check, steps, end, validate,
        );
    }
    let ghost stable = &image;
    let ghost locations = &index;
    let ghost rows = &source;
    let ghost route_levels = &levels;
    let ghost route_indices = &route;
    let ghost originals = &built;
    let read = |tree: ObjectId, address: &[u8]| -> (out: Result<Option<Vec<u8>>, ()>)
        requires address@ == mount_watermark_address(), tree == root,
        ensures out matches Ok(value) ==>
            value matches Some(bytes)
            && mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((owner, sequence))
            && owner == namespace && sequence >= retired_sequence
            && (exists|i: int| 0 <= i < rows.len() && #[trigger] watermark_value((*rows)[i], owner, sequence))
            && retained_watermark_route(recovered, tree,
                (*route_levels)[0][route_indices.first()].object, *route_levels, *route_indices, validate)
            && retained_watermark_row(recovered, *stable, *locations, scheme, version,
                (*route_levels)[0][route_indices.first()].object, bytes@),
    {
        proof {
            crate::hosted_checkpoint_recovered_closure::retained_route_pages(
                *route_levels, *route_indices, recovered, *originals, validate,
            );
        }
        let bytes = read_routed_mount_bytes::<P, E, K, Load, F>(
            recovered, system, tree, address, version, scheme, load, validate,
            Ghost(stable), Ghost(locations), Ghost(*route_levels), Ghost(*route_indices),
            Ghost(*originals), Ghost(*rows), namespace, retired_sequence,
        )?;
        Ok(Some(bytes))
    };
    let sampled = read_projection_without_overlay(&projection, key, root, read);
    let Ok(Some(bytes)) = sampled else { return (Err(recovery_failed), Ghost(None)); };
    proof {
        assert(read.ensures((root, key), sampled));
        let leaf = levels[0][route.first()].object;
        assert(retained_watermark_route(recovered, root, leaf, levels, route, validate));
        assert(retained_watermark_row(recovered, image, index, scheme, version, leaf, bytes@));
    }
    let watermark = mount_watermark_codec::read_mount_watermark_row(Some(bytes.as_slice()));
    let (_, sequence) = match watermark {
        Ok(Some(value)) => value,
        _ => return (Err(recovery_failed), Ghost(None)),
    };
    proof {
        let row = choose|i: int| 0 <= i < source.len() && #[trigger] watermark_value(source[i], namespace, sequence);
        assert forall|i: int| 0 <= i < admissions@.len() implies (#[trigger] admissions@[i]).0 > sequence by {
            assert(watermark_value(source[row], namespace, sequence));
        }
    }
    let ghost commit = compaction::bind_retired_mount_head(
        recovered, sink, image, index, scheme, *system, head, journal, folded, prior_resizes,
    );
    let result = crate::hosted_mount_boot_recovery::fresh_mount_ingress_denies_retired_sync(
        Ok(sequence), inspected, configured, claimed, listener, retired_id, retired_sequence,
        admissions, missing, no_listener,
    );
    (result, Ghost(Some((commit, head))))
}

}
