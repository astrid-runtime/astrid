//! Bind compacted slots to the authenticated predecessor records.
use crate::{
    ArenaLocation, ObjectFormatVersion, ObjectId, ObjectRecord, checkpoint_fold as fold,
    checkpoint_totals::NodeTotals, delta_chain::{self, Head, Step},
    hosted_journal_history::media_record, hosted_recovered_roots::{self, Loaded},
    projection_record::{self, ROOT_LABEL}, root_wire::Scheme,
};
use vstd::{laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq, obeys_cmp_deep_eq}, prelude::*};

verus! {

pub(crate) open spec fn mutation_value(row: crate::delta_mutation::Mutation) -> Option<Result<Seq<u8>, (ObjectId, u64)>> {
    match row.value { None => None, Some(slot) => Some(slot.slot_view()) }
}

pub(crate) open spec fn same_row(a: crate::delta_mutation::Mutation, b: crate::delta_mutation::Mutation) -> bool {
    a.key@ == b.key@ && mutation_value(a) == mutation_value(b)
}

pub(crate) open spec fn same_head(a: Head, b: Head) -> bool {
    match (a, b) {
        (Head::Checkpoint { .. }, Head::Checkpoint { .. }) => a == b,
        (Head::Delta { previous, depth, delta_bytes, mutations, totals },
            Head::Delta { previous: other, depth: d, delta_bytes: bytes, mutations: rows, totals: t }) =>
            previous == other && depth == d && delta_bytes == bytes && totals == t
            && mutations@.len() == rows@.len()
            && (forall|i: int| 0 <= i < mutations@.len() ==>
                #[trigger] same_row(mutations@[i], rows@[i])),
        _ => false,
    }
}

proof fn same_delta_row<E, F, Left, Right>(
    bytes: &[u8], other: &[u8], refs: &[crate::ObjectReference], other_refs: &[crate::ObjectReference],
    start: int, index: usize, end: usize, other_end: usize,
    left: Left, right: Right, a: crate::delta_mutation::Mutation, b: crate::delta_mutation::Mutation,
)
    where Left: FnOnce(&[u8]) -> Option<E>, Right: FnOnce(&[u8]) -> Option<F>,
    requires
        bytes@ == other@, refs.len() == other_refs.len(),
        forall|i: int| 0 <= i < refs.len() ==>
            (#[trigger] refs@[i]).fields() == (#[trigger] other_refs@[i]).fields(),
        crate::delta_mutation::decoded(bytes, start, end, refs, index, left, Ok(a)),
        crate::delta_mutation::decoded(other, start, other_end, other_refs, index, right, Ok(b)),
    ensures end == other_end, same_row(a, b),
{
    if a.value matches Some(crate::checkpoint_value::ValueSlot::Spilled { .. }) {
        crate::hosted_kv_root_publication::same_selected_reference(
            refs@, other_refs@, crate::delta_mutation::label_bytes(index as u32), 0, refs.len() as int,
        );
    }
}

proof fn same_delta_rows<E, F, Left, Right>(
    bytes: &[u8], other: &[u8], refs: &[crate::ObjectReference], other_refs: &[crate::ObjectReference],
    left: Left, right: Right, rows: Seq<crate::delta_mutation::Mutation>, second: Seq<crate::delta_mutation::Mutation>,
    path: Seq<usize>, second_path: Seq<usize>, i: nat,
)
    where Left: Fn(&[u8]) -> Option<E>, Right: Fn(&[u8]) -> Option<F>,
    requires
        bytes@ == other@, refs.len() == other_refs.len(), rows.len() == second.len(), i <= rows.len(),
        forall|j: int| 0 <= j < refs.len() ==>
            (#[trigger] refs@[j]).fields() == (#[trigger] other_refs@[j]).fields(),
        crate::delta_batch::layout(bytes, refs, 37, bytes.len(), rows, path, left),
        crate::delta_batch::layout(other, other_refs, 37, other.len(), second, second_path, right),
    ensures path[i as int] == second_path[i as int],
        forall|j: int| 0 <= j < i ==> #[trigger] same_row(rows[j], second[j]),
    decreases i,
{
    if i > 0 {
        let j = i - 1;
        same_delta_rows(bytes, other, refs, other_refs, left, right, rows, second, path, second_path, j as nat);
        same_delta_row(bytes, other, refs, other_refs, path[j] as int, j as usize,
            path[i as int], second_path[i as int], left, right, rows[j], second[j]);
    }
}

proof fn same_projection_decode<E, F, Left, Right>(
    left_record: &ObjectRecord, right_record: &ObjectRecord, version: ObjectFormatVersion,
    left: Left, right: Right, a: Head, b: Head,
)
    where Left: Fn(&[u8]) -> Option<E>, Right: Fn(&[u8]) -> Option<F>,
    requires left_record.same_contents(right_record),
        projection_record::valid(left_record, version, ROOT_LABEL, left, Ok(a)),
        projection_record::valid(right_record, version, ROOT_LABEL, right, Ok(b)),
    ensures same_head(a, b),
{
    use vstd::bytes::{lemma_auto_spec_u32_to_from_le_bytes, lemma_auto_spec_u64_to_from_le_bytes};
    use crate::{delta_recovery::{admitted, Recovered}, delta_header::Header};
    let aa = left_record.contents();
    let bb = right_record.contents();
    lemma_auto_spec_u32_to_from_le_bytes();
    lemma_auto_spec_u64_to_from_le_bytes();
    match a {
        Head::Checkpoint { tree, totals } => {
            assert(b is Checkpoint);
            if let Head::Checkpoint { tree: other, totals: other_totals } = b {
                if tree.is_some() {
                    assert(aa.3[0].fields() == bb.3[0].fields());
                }
                let wire = projection_record::checkpoint_bytes(totals);
                assert(wire.subrange(1, 9) =~= vstd::bytes::spec_u64_to_le_bytes(totals.entries));
                assert(wire.subrange(9, 17) =~= vstd::bytes::spec_u64_to_le_bytes(totals.quota_bytes));
                assert(wire.subrange(1, 9) =~= vstd::bytes::spec_u64_to_le_bytes(other_totals.entries));
                assert(wire.subrange(9, 17) =~= vstd::bytes::spec_u64_to_le_bytes(other_totals.quota_bytes));
                assert(totals == other_totals);
            }
        },
        Head::Delta { previous, depth, delta_bytes, mutations, totals } => {
            assert(b is Delta);
            if let Head::Delta { previous: next, depth: other_depth, delta_bytes: other_bytes,
                mutations: other_rows, totals: other_totals } = b {
                let x = Recovered { previous, depth, delta_bytes, rows: mutations, totals };
                let y = Recovered { previous: next, depth: other_depth, delta_bytes: other_bytes,
                    rows: other_rows, totals: other_totals };
                let (bytes, refs, path) = choose|bytes: &[u8], refs: &[crate::ObjectReference], path: Seq<usize>|
                    #[trigger] admitted(left_record, left, x, bytes, refs, path);
                let (second, other_refs, second_path) = choose|
                    bytes: &[u8], refs: &[crate::ObjectReference], path: Seq<usize>|
                    #[trigger] admitted(right_record, right, y, bytes, refs, path);
                crate::hosted_kv_root_publication::same_selected_reference(
                    refs@, other_refs@, crate::delta_header::PREVIOUS@, 0, refs.len() as int,
                );
                let xh = Header { depth, delta_bytes, entries: totals.entries, quota_bytes: totals.quota_bytes,
                    count: mutations@.len() as u32 };
                let yh = Header { depth: other_depth, delta_bytes: other_bytes, entries: other_totals.entries,
                    quota_bytes: other_totals.quota_bytes, count: other_rows@.len() as u32 };
                assert(xh.wire() == yh.wire());
                same_delta_fields(xh, yh);
                assert(mutations@.len() == other_rows@.len());
                same_delta_rows(bytes, second, refs, other_refs, left, right, mutations@, other_rows@,
                    path, second_path, mutations@.len());
                assert(forall|i: int| 0 <= i < mutations@.len() ==>
                    #[trigger] same_row(mutations@[i], other_rows@[i]));
            }
        },
    }
}

proof fn same_delta_fields(a: crate::delta_header::Header, b: crate::delta_header::Header)
    requires a.wire() == b.wire(),
    ensures a == b,
{
    use vstd::bytes::{lemma_auto_spec_u32_to_from_le_bytes, lemma_auto_spec_u64_to_from_le_bytes, spec_u64_to_le_bytes};
    lemma_auto_spec_u32_to_from_le_bytes();
    lemma_auto_spec_u64_to_from_le_bytes();
    let wire = a.wire();
    assert(wire.subrange(0, 8) =~= spec_u64_to_le_bytes(a.depth));
    assert(wire.subrange(0, 8) =~= spec_u64_to_le_bytes(b.depth));
    assert(wire.subrange(8, 16) =~= spec_u64_to_le_bytes(a.delta_bytes));
    assert(wire.subrange(8, 16) =~= spec_u64_to_le_bytes(b.delta_bytes));
    assert(wire.subrange(16, 24) =~= spec_u64_to_le_bytes(a.entries));
    assert(wire.subrange(16, 24) =~= spec_u64_to_le_bytes(b.entries));
    assert(wire.subrange(24, 32) =~= spec_u64_to_le_bytes(a.quota_bytes));
    assert(wire.subrange(24, 32) =~= spec_u64_to_le_bytes(b.quota_bytes));
    assert(wire.subrange(32, 36) =~= crate::storage_words::word32(a.count));
    assert(wire.subrange(32, 36) =~= crate::storage_words::word32(b.count));
    crate::storage_words::unique_word32(a.count, b.count);
}

spec fn step_head(steps: Seq<Step>, end: Option<ObjectId>, i: int) -> Head {
    let step = steps[i];
    Head::Delta {
        previous: if i + 1 < steps.len() { Some(steps[i + 1].object) } else { end },
        depth: step.depth, delta_bytes: step.delta_bytes, mutations: step.mutations,
        totals: step.totals,
    }
}

pub(crate) closed spec fn authenticated_head<P: Ord, K, F: Fn(&[u8]) -> Option<K>>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, version: ObjectFormatVersion, check: F, head: Head,
) -> bool {
    recovered.records@.contains_key(id) && exists|record: ObjectRecord|
        #[trigger] media_record(image, (id, index[id]), scheme, record)
        && record.same_contents(&recovered.records@[id])
        && projection_record::valid(&record, version, ROOT_LABEL, check, Ok(head))
}

/// A retained delta admitted by the production projection decoder carries
/// the strict key order checked by the physical batch parser.
pub(crate) proof fn authenticated_delta_order<P:Ord,K,F:Fn(&[u8])->Option<K>>(
    recovered:&Loaded<P>,image:Seq<u8>,index:Map<ObjectId,ArenaLocation>,scheme:Scheme,
    id:ObjectId,version:ObjectFormatVersion,check:F,head:Head,
)
    requires authenticated_head(recovered,image,index,scheme,id,version,check,head),
    ensures head matches Head::Delta {mutations,..} ==> crate::delta_batch::ordered(mutations@),
{
    if let Head::Delta {previous,depth,delta_bytes,mutations,totals}=head {
        let record=choose|r:ObjectRecord|
            #[trigger] media_record(image,(id,index[id]),scheme,r)
            && r.same_contents(&recovered.records@[id])
            && projection_record::valid(&r,version,ROOT_LABEL,check,Ok(head));
        let row=crate::delta_recovery::Recovered {previous,depth,delta_bytes,rows:mutations,totals};
        let (bytes,refs,path)=choose|bytes:&[u8],refs:&[crate::ObjectReference],path:Seq<usize>|
            #[trigger] crate::delta_recovery::admitted(&record,check,row,bytes,refs,path);
        assert(crate::delta_recovery::admitted(&record,check,row,bytes,refs,path));
    }
}

pub(crate) open spec fn ordered_decoded_delta(head:Head) -> bool {
    match head {
        Head::Delta {mutations,..} => crate::delta_batch::ordered(mutations@),
        Head::Checkpoint {..} => true,
    }
}

/// The decoder callback for retained heads carries canonical ordering to
/// each successful read consumed by the production projection walker.
pub(crate) proof fn retained_decoder_orders_deltas<P:Ord,K,E,F,Read>(
    recovered:&Loaded<P>,image:Seq<u8>,index:Map<ObjectId,ArenaLocation>,scheme:Scheme,
    version:ObjectFormatVersion,check:F,read:Read,
)
    where F:Fn(&[u8])->Option<K>,Read:Fn(&P,ObjectId)->Result<Head,E>,
    requires forall|owner:&P,id:ObjectId,decoded:Head|
        #[trigger] read.ensures((owner,id),Ok(decoded)) ==>
            authenticated_head(recovered,image,index,scheme,id,version,check,decoded),
    ensures forall|owner:&P,id:ObjectId,decoded:Head|
        #[trigger] read.ensures((owner,id),Ok(decoded)) ==> ordered_decoded_delta(decoded),
{
    assert forall|owner:&P,id:ObjectId,decoded:Head|
        #[trigger] read.ensures((owner,id),Ok(decoded)) implies ordered_decoded_delta(decoded) by {
        authenticated_delta_order(recovered,image,index,scheme,id,version,check,decoded);
    }
}

pub(crate) proof fn same_authenticated_head<P: Ord, E, F, Left, Right>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, version: ObjectFormatVersion, left: Left, right: Right,
    a: Head, b: Head,
)
    where Left: Fn(&[u8]) -> Option<E>, Right: Fn(&[u8]) -> Option<F>,
    requires
        authenticated_head(recovered, image, index, scheme, id, version, left, a),
        authenticated_head(recovered, image, index, scheme, id, version, right, b),
    ensures same_head(a, b),
{
    let x = choose|record: ObjectRecord|
        #[trigger] media_record(image, (id, index[id]), scheme, record)
        && record.same_contents(&recovered.records@[id])
        && projection_record::valid(&record, version, ROOT_LABEL, left, Ok(a));
    let y = choose|record: ObjectRecord|
        #[trigger] media_record(image, (id, index[id]), scheme, record)
        && record.same_contents(&recovered.records@[id])
        && projection_record::valid(&record, version, ROOT_LABEL, right, Ok(b));
    crate::hosted_journal_history::same_media_record(image, (id, index[id]), scheme, x, y);
    same_projection_decode(&x, &y, version, left, right, a, b);
}

proof fn certify_head<P: Ord, K, F: Fn(&[u8]) -> Option<K>>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, version: ObjectFormatVersion, check: F,
    head: Head, record: &ObjectRecord,
)
    requires hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        recovered.records@.contains_key(id),
        media_record(*image, (id, (*index)[id]), scheme, *record),
        projection_record::valid(record, version, ROOT_LABEL, check, Ok(head)),
    ensures authenticated_head(recovered, *image, *index, scheme, id, version, check, head),
{
    hosted_recovered_roots::reread_retained_record(recovered, *image, *index, scheme, id, record);
}

pub(crate) closed spec fn authenticated_chain<P: Ord, K, F: Fn(&[u8]) -> Option<K>>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, head: ObjectId, tree: Option<ObjectId>, depth: u64,
    version: ObjectFormatVersion, check: F, slots: Map<Seq<u8>, Option<fold::SlotView>>,
    steps: Seq<Step>, end: Option<ObjectId>,
) -> bool {
    fold::chain_slots(steps) == slots
        && steps.len() == depth
        && (steps.len() != 0 ==> steps[0].object == head)
        && (steps.len() == 0 ==> end == Some(head))
        && (forall|i: int| 0 <= i < steps.len() ==>
            #[trigger] authenticated_head(recovered, image, index, scheme, steps[i].object,
                version, check, step_head(steps, end, i)))
        && match end {
            Some(id) => exists|totals: NodeTotals|
                #[trigger] authenticated_head(recovered, image, index, scheme, id, version,
                    check, Head::Checkpoint { tree, totals }),
            None => tree.is_none(),
        }
}

/// Read the final projection certificate from the authenticated predecessor chain.
#[verifier::spinoff_prover]
pub(super) proof fn authenticated_checkpoint_projection<P: Ord, K, F: Fn(&[u8]) -> Option<K>>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, head: ObjectId, root: ObjectId, depth: u64,
    version: ObjectFormatVersion, check: F, slots: Map<Seq<u8>, Option<fold::SlotView>>,
    steps: Seq<Step>, end: Option<ObjectId>,
) -> (out: (ObjectId, NodeTotals))
    requires authenticated_chain(recovered, image, index, scheme, head, Some(root), depth,
        version, check, slots, steps, end),
    ensures end == Some(out.0), recovered.records@.contains_key(out.0),
        projection_record::checkpoint_contents(
            recovered.records@[out.0], version, ROOT_LABEL@, Some(root), out.1,
        ),
{
    assert(end.is_some());
    let id = end.unwrap();
    let totals = choose|totals: NodeTotals| #[trigger] authenticated_head(
        recovered, image, index, scheme, id, version, check, Head::Checkpoint { tree: Some(root), totals },
    );
    let result = Ok(Head::Checkpoint { tree: Some(root), totals });
    let stored = recovered.records@[id];
    let decoded = choose|record: ObjectRecord|
        #[trigger] media_record(image, (id, index[id]), scheme, record)
        && record.same_contents(&stored)
        && projection_record::valid(&record, version, ROOT_LABEL, check, result);
    assert(projection_record::checkpoint_contents(decoded, version, ROOT_LABEL@, Some(root), totals));
    assert(decoded.contents().3[0].fields() == stored.contents().3[0].fields());
    (id, totals)
}

pub(super) proof fn certify_folded_chain<P: Ord, E, K, F, Read>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme,
    owner: &P, head: ObjectId, tree: Option<ObjectId>, depth: u64,
    version: ObjectFormatVersion, check: F, read: Read, steps: Seq<Step>, end: Option<ObjectId>,
)
    where F: Fn(&[u8]) -> Option<K>, Read: Fn(&P, ObjectId) -> Result<Head, E>,
    requires fold::follows(owner, Some(head), steps, end, read),
        fold::ends_at(owner, steps, end, tree, read), steps.len() == depth,
        forall|p: &P, id: ObjectId, decoded: Head| #[trigger] read.ensures((p, id), Ok(decoded)) ==>
            authenticated_head(recovered, image, index, scheme, id, version, check, decoded),
    ensures authenticated_chain(recovered, image, index, scheme, head, tree, depth,
        version, check, fold::chain_slots(steps), steps, end),
{
    if steps.len() == 0 {
        delta_chain::empty_end(owner, head, steps, end, read);
    } else {
        delta_chain::at(owner, head, steps, end, read, 0);
    }
    assert forall|i: int| 0 <= i < steps.len() implies
        #[trigger] authenticated_head(recovered, image, index, scheme, steps[i].object,
            version, check, step_head(steps, end, i)) by {
        delta_chain::at(owner, head, steps, end, read, i);
        assert(read.ensures((owner, steps[i].object), Ok(step_head(steps, end, i))));
    }
    if let Some(id) = end {
        let totals = choose|totals: NodeTotals|
            #[trigger] read.ensures((owner, id), Ok(Head::Checkpoint { tree, totals }));
        assert(authenticated_head(recovered, image, index, scheme, id, version,
            check, Head::Checkpoint { tree, totals }));
    }
    assert(authenticated_chain(recovered, image, index, scheme, head, tree, depth,
        version, check, fold::chain_slots(steps), steps, end));
}

fn collect_retained_checkpoint_slots<P: Ord, E, K, F, Load>(
    recovered: &Loaded<P>, owner: &P, head: ObjectId, tree: Option<ObjectId>, depth: u64,
    version: ObjectFormatVersion, scheme: Scheme, load: Load, check: F,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
) -> (out: Result<(fold::SlotUpdates, Ghost<(Seq<Step>, Option<ObjectId>)>), fold::FoldError<projection_record::LoadError<E, K>>>)
    where F: Fn(&[u8]) -> Option<K> + Copy,
        Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
    ensures out matches Ok((updates, witness)) ==>
        vstd::std_specs::btree::btree_map_inv(&updates)
        && updates.deep_view() == fold::chain_slots(witness@.0)
        && authenticated_chain(recovered, image, index, scheme, head, tree, depth,
            version, check, updates.deep_view(), witness@.0, witness@.1),
{
    let ghost stable = &image;
    let ghost locations = &index;
    let read = |p: &P, id: ObjectId|
        -> (result: Result<Head, projection_record::LoadError<E, K>>)
        ensures result matches Ok(decoded) ==> authenticated_head(
            recovered, *stable, *locations, scheme, id, version, check, decoded),
    {
        read_retained_projection_head(recovered, p, id, version, scheme, load, check,
            Ghost(stable), Ghost(locations))
    };
    let updates = fold::collect(owner, Some(head), tree, depth, read)?;
    let ghost (steps, end) = choose|steps: Seq<Step>, end: Option<ObjectId>|
            #[trigger] fold::follows(owner, Some(head), steps, end, read)
            && fold::ends_at(owner, steps, end, tree, read)
            && steps.len() == depth && fold::chain_slots(steps) == updates.deep_view();
    proof {
        certify_folded_chain(recovered, image, index, scheme, owner, head, tree, depth, version,
            check, read, steps, end);
    }
    Ok((updates, Ghost((steps, end))))
}

pub(crate) closed spec fn recovered_kv_head<P: Ord>(recovered: &Loaded<P>, owner: P, head: ObjectId) -> bool {
    &&& recovered.history@.contains_key(owner)
    &&& recovered.records@.contains_key(head)
    &&& exists|state: ObjectId|
        #[trigger] recovered.records@.contains_key(state)
        && (crate::header_graph::state_edge(
            recovered.records@[recovered.history@[owner].0.commit],
        ) matches Some(edge) && edge.fields() == (
            crate::header_graph::STATE@, state, crate::ReferenceKind::Owns,
        ))
        && (crate::header_graph::kv_edge(recovered.records@[state]) matches Some(edge)
            && edge.fields() == (crate::header_graph::KV@, head, crate::ReferenceKind::Owns))
}

/// Resolve the replay's KV head to the System commit in the stabilized journal.
pub(crate) proof fn bind_retired_mount_head<P: Ord, Sink: crate::group_frontier::ResizeWal>(
    recovered: &Loaded<P>, sink: &Sink, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, system: P, head: ObjectId, journal: Seq<u8>, folded: Map<P, crate::RootState>, prior_resizes: nat,
) -> (commit: ObjectId)
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        crate::hosted_recovery_barrier::canonical_images_at_wal_retirement(sink, image, journal, prior_resizes),
        recovered.journal@ == Some((sink.roots_target(), journal)),
        recovered.history@.map_values(|row: (crate::RootState, u64)| row.0) == folded,
        recovered_kv_head(recovered, system, head),
    ensures
        folded.contains_key(system) && commit == folded[system].commit,
        index.contains_key(commit) && index.contains_key(head),
{
    use crate::header_graph::{self, KV, STATE};
    let state = choose|state: ObjectId| #[trigger] recovered.records@.contains_key(state)
        && (header_graph::state_edge(recovered.records@[recovered.history@[system].0.commit])
            matches Some(edge) && edge.fields() == (STATE@, state, crate::ReferenceKind::Owns))
        && (header_graph::kv_edge(recovered.records@[state])
            matches Some(edge) && edge.fields() == (KV@, head, crate::ReferenceKind::Owns));
    assert(STATE@ =~= b"state"@);
    assert(KV@ =~= b"kv"@);
    hosted_recovered_roots::retired_system_kv_chain(
        recovered, sink, image, index, scheme, system, state, head, folded, journal, prior_resizes,
    )
}

type Collected = (ObjectId, fold::SlotUpdates, Ghost<(Seq<Step>, Option<ObjectId>)>);

pub(crate) fn recovered_mount_head<P: Ord, E, Load>(
    recovered: &Loaded<P>, system: &P, version: ObjectFormatVersion, scheme: Scheme, load: Load,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
) -> (out: Result<ObjectId, ()>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
    ensures out matches Ok(head) ==> recovered_kv_head(recovered, *system, head),
{
    let root = *recovered.roots.get(system).ok_or(())?;
    let ghost stable = &image;
    let ghost locations = &index;
    let read = |owner: &P, id: ObjectId| -> (out: Result<std::sync::Arc<ObjectRecord>, E>)
        ensures out matches Ok(record) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        let record = load(owner, id)?;
        proof {
            certify_recovered_read(recovered, stable, locations, scheme, id, &record);
        }
        Ok(std::sync::Arc::new(record))
    };
    let (graph, head) = crate::header_graph::read_kv(system, root, version, read)
        .map_err(|_| ())?;
    let head = head.ok_or(())?;
    proof {
        use crate::header_graph::{self, KV, STATE};
        use crate::hosted_kv_root_publication::same_selected_reference;
        assert(recovered.history@.contains_key(*system));
        assert(root == recovered.history@[*system].0);
        assert(read.ensures((system, root.commit), Ok(graph.commit)));
        assert(read.ensures((system, graph.state_id), Ok(graph.state)));
        let observed_commit = graph.commit.contents().3;
        let retained_commit = recovered.records@[root.commit].contents().3;
        same_selected_reference(observed_commit, retained_commit, STATE@, 0, observed_commit.len() as int);
        let observed_state = graph.state.contents().3;
        let retained_state = recovered.records@[graph.state_id].contents().3;
        same_selected_reference(observed_state, retained_state, KV@, 0, observed_state.len() as int);
        assert(header_graph::state_edge(recovered.records@[root.commit]) matches Some(edge)
            && edge.fields() == (STATE@, graph.state_id, crate::ReferenceKind::Owns));
        assert(header_graph::kv_edge(recovered.records@[graph.state_id]) matches Some(edge)
            && edge.fields() == (KV@, head, crate::ReferenceKind::Owns));
        certify_kv_head(recovered, stable, locations, scheme, *system, graph.state_id, head);
    }
    Ok(head)
}

pub(crate) fn read_retained_projection_head<P: Ord, E, K, Load, Check>(
    recovered: &Loaded<P>, owner: &P, id: ObjectId, version: ObjectFormatVersion, scheme: Scheme,
    load: Load, check: Check, Ghost(image): Ghost<&Seq<u8>>, Ghost(index): Ghost<&Map<ObjectId, ArenaLocation>>,
) -> (out: Result<Head, projection_record::LoadError<E, K>>)
    where Load: FnOnce(&P, ObjectId) -> Result<ObjectRecord, E>,
        Check: Fn(&[u8]) -> Option<K> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        load.requires((owner, id)),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|record: ObjectRecord| #[trigger] load.ensures((owner, id), Ok(record)) ==>
            recovered.records@.contains_key(id) && media_record(*image, (id, (*index)[id]), scheme, record),
    ensures out matches Ok(head) ==> authenticated_head(recovered, *image, *index, scheme, id, version, check, head),
{
    let out = projection_record::read_owned_at(owner, id, version, ROOT_LABEL, load, check);
    proof {
        if let Ok(head) = &out {
            let record = choose|r: ObjectRecord| #[trigger] load.ensures((owner, id), Ok(r))
                && projection_record::valid(&r, version, ROOT_LABEL, check, Ok(*head));
            certify_head(recovered, image, index, scheme, id, version, check, *head, &record);
        }
    }
    out
}

pub(crate) fn collect_from_recovered_mount_root<P: Ord, E, K, F, Load>(
    recovered: &Loaded<P>, system: &P, tree: Option<ObjectId>, depth: u64,
    version: ObjectFormatVersion, scheme: Scheme, load: Load, check: F,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
) -> (out: Result<Collected, ()>)
    where F: Fn(&[u8]) -> Option<K> + Copy,
        Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
    ensures out matches Ok((head, updates, witness)) ==>
        recovered_kv_head(recovered, *system, head)
        && vstd::std_specs::btree::btree_map_inv(&updates)
        && updates.deep_view() == fold::chain_slots(witness@.0)
        && authenticated_chain(recovered, image, index, scheme, head, tree, depth,
            version, check, updates.deep_view(), witness@.0, witness@.1),
{
    let head = recovered_mount_head(recovered, system, version, scheme, load, Ghost(image), Ghost(index))?;
    let selected = collect_retained_checkpoint_slots(
        recovered, system, head, tree, depth, version, scheme, load, check, Ghost(image), Ghost(index),
    );
    let (updates, witness) = selected.map_err(|_| ())?;
    Ok((head, updates, witness))
}

proof fn certify_recovered_read<P: Ord>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, record: &ObjectRecord,
)
    requires hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        recovered.records@.contains_key(id),
        media_record(*image, (id, (*index)[id]), scheme, *record),
    ensures record.same_contents(&recovered.records@[id]),
{
    hosted_recovered_roots::reread_retained_record(recovered, *image, *index, scheme, id, record);
}

proof fn certify_kv_head<P: Ord>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, owner: P, state: ObjectId, head: ObjectId,
)
    requires hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        recovered.history@.contains_key(owner), recovered.records@.contains_key(state),
        crate::header_graph::state_edge(recovered.records@[recovered.history@[owner].0.commit])
            matches Some(edge) && edge.fields() == (crate::header_graph::STATE@, state, crate::ReferenceKind::Owns),
        crate::header_graph::kv_edge(recovered.records@[state])
            matches Some(edge) && edge.fields() == (crate::header_graph::KV@, head, crate::ReferenceKind::Owns),
    ensures recovered_kv_head(recovered, owner, head),
{
    hosted_recovered_roots::retained_system_kv_chain(recovered, *image, *index, scheme, owner, state, head);
}

}
