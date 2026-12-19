//! Checked transition and wire encoding for a durable mount sequence.
use vstd::prelude::*;
use crate::fskit_name::fskit_uuid_index;
use crate::mount_watermark_codec::mount_namespaced_uuid;

verus! {

// A native adapter must provide a durable compare-and-swap on the same
// system key. A mismatch or failed or ambiguous write releases no ID.
fn reserve_mount_sequence<E, Commit>(
    watermark: u64, namespace: u64, exhausted: E, commit: Commit,
) -> (out: Result<Option<(u64, u128)>, E>)
    where Commit: FnOnce(u64, u64) -> Result<bool, E>,
    requires
        namespace < (1u64 << 58),
        watermark < u64::MAX ==> commit.requires((watermark, (watermark + 1) as u64)),
    ensures
        watermark == u64::MAX ==> out == Err(exhausted),
        out matches Ok(Some((next, wire))) ==> {
            &&& next as int == watermark as int + 1
            &&& commit.ensures((watermark, next), Ok(true))
            &&& (wire >> 76) & 0xf == 8
            &&& (((wire >> 80) << 10) | ((wire >> 66) & 0x3ff)) == namespace as u128
            &&& (wire & 0x3fff_ffff_ffff_ffff) | (((wire >> 64) & 3) << 62) == next as u128
        },
        out == Ok(None) ==> watermark < u64::MAX
            && commit.ensures((watermark, (watermark + 1) as u64), Ok(false)),
{
    let next = watermark.checked_add(1).ok_or(exhausted)?;
    if !commit(watermark, next)? { return Ok(None); }
    Ok(Some((next, mount_namespaced_uuid(next, namespace))))
}

// The durable observation carries its namespace together with its watermark.
// CAS compares the whole observation so a namespace replacement cannot
// authorize issuance with a stale watermark read under another namespace.
#[derive(Clone, Copy)]
pub(super) struct MountWatermark {
    pub(super) namespace: u64,
    pub(super) sequence: u64,
}

// Keep absence, a failed storage read and malformed contents separate.
fn decode_recovered_mount_row<E>(
    row: Result<Option<Vec<u8>>, E>, absent: E, malformed: E,
) -> (out: Result<MountWatermark, E>)
    ensures out == match row {
        Err(error) => Err(error),
        Ok(None) => Err(absent),
        Ok(Some(bytes)) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
            Some((namespace, sequence)) => Ok(MountWatermark { namespace, sequence }),
            None => Err(malformed),
        },
    },
{
    let bytes = row?;
    let slice = match &bytes { Some(value) => Some(value.as_slice()), None => None };
    match crate::mount_watermark_codec::read_mount_watermark_row(slice) {
        Ok(Some((namespace, sequence))) => Ok(MountWatermark { namespace, sequence }),
        Ok(None) => Err(absent),
        Err(()) => Err(malformed),
    }
}

// A recovered root selects one row from this owner's committed history.
// Unrelated root commits may preserve the row without advancing it.
proof fn recovered_mount_watermark_covers_acknowledged_row(
    rows: Seq<MountWatermark>, acknowledged: int, recovered: int,
)
    requires
        0 <= acknowledged <= recovered < rows.len(),
        forall|i: int| 0 <= i < rows.len() - 1 ==> {
            &&& (#[trigger] rows[i]).namespace == rows[i + 1].namespace
            &&& rows[i].sequence <= rows[i + 1].sequence
        },
    ensures
        rows[acknowledged].namespace == rows[recovered].namespace,
        rows[acknowledged].sequence <= rows[recovered].sequence,
    decreases recovered - acknowledged,
{
    if acknowledged < recovered {
        recovered_mount_watermark_covers_acknowledged_row(
            rows, acknowledged, recovered - 1,
        );
        assert(rows[recovered - 1].namespace == rows[recovered].namespace);
        assert(rows[recovered - 1].sequence <= rows[recovered].sequence);
    }
}

/// Select the recovered sequence only after proving it covers the acknowledged row.
pub(super) fn recover_mount_sequence_from_history(
    namespace: u64, acknowledged: u64, recovered: u64,
    Ghost(history): Ghost<Seq<(u64, u64)>>,
    Ghost(indices): Ghost<(int, int)>,
) -> (sequence: u64)
    requires
        0 <= indices.0 <= indices.1 < history.len(),
        history[indices.0] == (namespace, acknowledged),
        history[indices.1] == (namespace, recovered),
        forall|i: int| 0 <= i < history.len() - 1 ==> {
            &&& (#[trigger] history[i]).0 == history[i + 1].0
            &&& history[i].1 <= history[i + 1].1
        },
    ensures sequence == recovered, acknowledged <= sequence,
{
    proof {
        let rows = history.map(|_, row: (u64, u64)| MountWatermark {
            namespace: row.0, sequence: row.1,
        });
        assert forall|i: int| 0 <= i < rows.len() - 1 implies {
            &&& (#[trigger] rows[i]).namespace == rows[i + 1].namespace
            &&& rows[i].sequence <= rows[i + 1].sequence
        } by {
            assert(history[i].0 == history[i + 1].0);
            assert(history[i].1 <= history[i + 1].1);
        }
        recovered_mount_watermark_covers_acknowledged_row(rows, indices.0, indices.1);
    }
    recovered
}

// Carry the exact owner's installed root into the row read. The reader
// supplies the projection and decoding contract for that root and key.
pub(super) open spec fn mount_watermark_address() -> Seq<u8> {
    b"system:control:mount-watermark"@ + seq![0u8] + b"sequence-v1"@
}

spec fn watermark_in_history(row: Seq<u8>, namespace: u64, floor: u64) -> bool {
    crate::mount_watermark_codec::decoded_mount_watermark(row) matches Some((ns, sequence))
        && ns == namespace && floor <= sequence
}

pub(super) open spec fn watermark_row_advances(before: Seq<u8>, after: Seq<u8>) -> bool {
    before == after || match (
        crate::mount_watermark_codec::decoded_mount_watermark(before),
        crate::mount_watermark_codec::decoded_mount_watermark(after),
    ) {
        (Some((prior_namespace, prior)), Some((next_namespace, next))) =>
            prior_namespace == next_namespace && prior as int + 1 == next as int,
        _ => false,
    }
}

/// Reads use a checkpoint only when the overlay has no entry for the key.
/// A tombstone shadows the checkpoint just as a replacement does.
spec fn projected_watermark(overlay: &crate::overlay::OverlayMap, checkpoint: Option<Seq<u8>>) -> Option<Seq<u8>> {
    match overlay.value_at(mount_watermark_address()) {
        None => checkpoint,
        Some(None) => None,
        Some(Some(row)) => Some(row@),
    }
}

/// A recovered batch targeting other keys emits the identity step of the
/// publication history, whether the row is in the overlay or checkpoint.
proof fn unrelated_system_delta_preserves_watermark<C, E, Lookup, Value>(
    before: &crate::overlay::OverlayMap, initial: (C, crate::checkpoint_totals::NodeTotals),
    tree: Option<crate::ObjectId>, delta: crate::ObjectId,
    rows: Seq<crate::delta_mutation::Mutation>, lookup: Lookup, value: Value,
    after: (C, crate::overlay::OverlayMap, crate::checkpoint_totals::NodeTotals),
    checkpoint: Option<Seq<u8>>, prior: Seq<u8>,
)
    where Lookup: Fn(C, Option<crate::ObjectId>, &Vec<u8>) -> Result<(C, Option<Vec<u8>>), E>,
        Value: Fn(C, &crate::checkpoint_value::ValueSlot) -> Result<(C, Vec<u8>), E>,
    requires before.recovered_batch(initial, tree, delta, rows, lookup, value, after),
        forall|i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).key@ != mount_watermark_address(),
        projected_watermark(before, checkpoint) == Some(prior),
    ensures projected_watermark(&after.1, checkpoint) == Some(prior),
        watermark_row_advances(prior, projected_watermark(&after.1, checkpoint).unwrap()),
{
    before.preserves_untouched_value(initial, tree, delta, rows, lookup, value, after, mount_watermark_address());
}

/// The recovered row establishes the floor. Every later System publication
/// either keeps its bytes or advances the same namespace by one reservation.
proof fn watermark_floor_at_publication(rows: Seq<Seq<u8>>, namespace: u64, floor: u64, i: int)
    requires
        0 <= i < rows.len(), watermark_in_history(rows[0], namespace, floor),
        forall|j: int| 0 <= j < rows.len() - 1 ==>
            #[trigger] watermark_row_advances(rows[j], rows[j + 1]),
    ensures watermark_in_history(rows[i], namespace, floor),
    decreases i,
{
    if i > 0 {
        let prior = i - 1;
        watermark_floor_at_publication(rows, namespace, floor, prior);
        assert(0 <= prior < rows.len() - 1);
        assert(watermark_row_advances(rows[prior], rows[prior + 1]));
        assert(watermark_in_history(rows[prior], namespace, floor));
    }
}

/// A cache hit and a native point read must both carry a watermark from a
/// System root which preserves the acknowledged sequence. The root need not
/// stay fixed across a cache miss and the worker's subsequent capture.
fn read_mount_watermark_at_live_root<E, Capture, Read>(
    system: u64, cache_owner: u64, cache_root: Option<crate::RootState>,
    sampled: Option<crate::RootState>, before: bool, after: bool,
    stored: &[u8], cached: &crate::hot_lookup::CachedValue,
    capture: Capture, read: Read, absent: E, malformed: E,
    Ghost(history): Ghost<Map<Option<crate::RootState>, Seq<u8>>>,
    Ghost(publications): Ghost<Seq<Seq<u8>>>,
    Ghost(namespace): Ghost<u64>, Ghost(acknowledged): Ghost<u64>,
) -> (out: Result<MountWatermark, E>)
    where Capture: FnOnce(u64) -> Result<Option<crate::RootState>, E>,
        Read: FnOnce(&Option<crate::RootState>, &[u8]) -> Result<Option<Vec<u8>>, E>,
    requires
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        publications.len() > 0,
        watermark_in_history(publications[0], namespace, acknowledged),
        forall|i: int| 0 <= i < publications.len() - 1 ==>
            #[trigger] watermark_row_advances(publications[i], publications[i + 1]),
        forall|root: Option<crate::RootState>| #[trigger] history.contains_key(root) ==>
            exists|i: int| 0 <= i < publications.len() && publications[i] == history[root],
        cache_owner == system && cache_root == sampled && stored@ == mount_watermark_address()
            ==> history.contains_key(cache_root) && cached.bytes_view() == Some(history[cache_root]),
        capture.requires((system,)),
        forall|root: Option<crate::RootState>| #[trigger] capture.ensures((system,), Ok(root))
            ==> history.contains_key(root),
        forall|root: &Option<crate::RootState>, key: &[u8]|
            capture.ensures((system,), Ok(*root)) && key@ == mount_watermark_address()
            ==> #[trigger] read.requires((root, key)),
        forall|root: &Option<crate::RootState>, key: &[u8], row: Vec<u8>|
            #[trigger] read.ensures((root, key), Ok(Some(row))) && key@ == mount_watermark_address()
            && history.contains_key(*root)
            ==> row@ == history[*root],
    ensures out matches Ok(value) ==> value.namespace == namespace && acknowledged <= value.sequence,
{
    use crate::hosted_batch_slots::cache_reads::{cached_bytes, hot_point};
    let namespace_key = b"system:control:mount-watermark";
    let logical = b"sequence-v1";
    let cached_result = hot_point(cache_owner, system, cache_root, sampled,
        before, after, namespace_key, logical, stored, cached);
    let (row, Ghost(selected)) = match cached_result {
        Some(value) => {
            assert(cached_bytes(cached_result).is_some());
            assert(history.contains_key(cache_root));
            assert(value matches Some(bytes) && bytes@ == history[cache_root]);
            (value, Ghost(cache_root))
        },
        None => {
            let key = crate::encoding::composite(namespace_key, logical);
            assert(key@ == mount_watermark_address());
            let (root, value) = crate::hot_lookup::read_captured_point(
                system, key.as_slice(), capture,
                |root: &Option<crate::RootState>| -> (selected: Option<crate::RootState>)
                    ensures selected == *root,
                { *root }, read,
            )?;
            assert(history.contains_key(root));
            assert(value matches Some(bytes) ==> bytes@ == history[root]);
            (value, Ghost(root))
        },
    };
    assert(history.contains_key(selected));
    assert(row matches Some(bytes) ==> bytes@ == history[selected]);
    proof {
        let i = choose|i: int| 0 <= i < publications.len() && publications[i] == history[selected];
        watermark_floor_at_publication(publications, namespace, acknowledged, i);
    }
    decode_recovered_mount_row(Ok(row), absent, malformed)
}

/// Tie a decoded row to the exact root and watermark key supplied to the reader.
pub(super) fn read_mount_sequence_at_root<E: Copy, Read>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, system: u64,
    namespace: u64, sequence: u64, component: crate::ObjectId, missing: E, malformed: E, read: Read,
    Ghost(root): Ghost<crate::RootState>, Ghost(committed_row): Ghost<Seq<u8>>,
    Ghost(arena): Ghost<(
        Seq<u8>, Map<crate::ObjectId, crate::ArenaLocation>, crate::root_wire::Scheme,
        crate::ObjectId, crate::ObjectId,
    )>,
) -> (out: Result<u64, E>)
    where Read: FnOnce(crate::RootState, crate::ObjectId, Vec<u8>) -> Result<Option<Vec<u8>>, E>,
    requires
        crate::hosted_recovered_roots::retained(recovered, arena.0, arena.1, arena.2),
        crate::header_graph::state_edge(recovered.records@[root.commit])
            matches Some(edge) && edge.fields() == (b"state"@, arena.3, crate::ReferenceKind::Owns),
        crate::header_graph::kv_edge(recovered.records@[arena.3])
            matches Some(edge) && edge.fields() == (b"kv"@, arena.4, crate::ReferenceKind::Owns),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        recovered.roots@.get(system) == Some(root), component == arena.4,
        crate::mount_watermark_codec::decoded_mount_watermark(committed_row)
            == Some((namespace, sequence)),
        recovered.history@.get(system) matches Some(entry) && entry.0 == root,
        forall|key: Vec<u8>| key@ == mount_watermark_address()
            ==> #[trigger] read.requires((root, component, key)),
        forall|key: Vec<u8>, row: Vec<u8>| key@ == mount_watermark_address()
            && #[trigger] read.ensures((root, component, key), Ok(Some(row)))
            ==> row@ == committed_row,
    ensures
        (forall|key: Vec<u8>, result: Result<Option<Vec<u8>>, E>|
            key@ == mount_watermark_address() && #[trigger] read.ensures((root, component, key), result)
            ==> (result matches Ok(Some(row)) && crate::mount_watermark_codec::decoded_mount_watermark(row@).is_some()))
            ==> out == Ok(sequence),
        out matches Ok(found) ==> found == sequence
            && exists|key: Vec<u8>, row: Vec<u8>| key@ == mount_watermark_address()
                && #[trigger] read.ensures((root, component, key), Ok(Some(row))) && row@ == committed_row,
        out.is_ok() ==> arena.1.contains_key(arena.4),
{
    let key = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    assert(key@ == mount_watermark_address());
    let ghost address = key;
    let selected = *recovered.roots.get(&system).ok_or(missing)?;
    proof {
        crate::hosted_recovered_roots::retained_system_kv_chain(
            recovered, arena.0, arena.1, arena.2, system, arena.3, arena.4,
        );
    }
    let observed = read(selected, component, key);
    let ghost result = observed;
    assert(read.ensures((root, component, address), result));
    let value = decode_recovered_mount_row(observed, missing, malformed)?;
    assert(result matches Ok(Some(row)) && read.ensures((root, component, address), Ok(Some(row))));
    Ok(value.sequence)
}

fn read_recovered_mount_watermark<P: Ord, E, Read>(
    recovered: &crate::hosted_recovered_roots::Loaded<P>, system: &P,
    missing: E, absent: E, malformed: E, read: Read,
    Ghost(history_rows): Ghost<Map<crate::RootState, Seq<u8>>>,
) -> (out: Result<MountWatermark, E>)
    where Read: FnOnce(crate::RootState, Vec<u8>) -> Result<Option<Vec<u8>>, E>,
    requires
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        recovered.roots@.dom() == recovered.history@.dom(),
        forall|p: P| #[trigger] recovered.history@.contains_key(p)
            ==> recovered.roots@[p] == recovered.history@[p].0,
        recovered.history@.contains_key(*system) ==> {
            let root = recovered.history@[*system].0;
            &&& history_rows.contains_key(root)
            &&& forall|key: Vec<u8>| key@ == mount_watermark_address()
                ==> #[trigger] read.requires((root, key))
            &&& forall|key: Vec<u8>, row: Vec<u8>|
                key@ == mount_watermark_address()
                && #[trigger] read.ensures((root, key), Ok(Some(row)))
                ==> row@ == history_rows[root]
        },
    ensures
        !recovered.history@.contains_key(*system) ==> out == Err(missing),
        out matches Ok(value) ==> {
            &&& recovered.history@.contains_key(*system)
            &&& crate::mount_watermark_codec::decoded_mount_watermark(
                history_rows[recovered.history@[*system].0],
            ) == Some((value.namespace, value.sequence))
        },
{
    let root = *recovered.roots.get(system).ok_or(missing)?;
    let key = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    assert(key@ == mount_watermark_address());
    decode_recovered_mount_row(read(root, key), absent, malformed)
}

/// On a later System root, an overlay row shadows the checkpoint. A
/// checkpoint-only row must establish the same monotonic watermark bound.
pub(super) fn read_later_mount_watermark<P: Ord, E: Copy, Checkpoint>(
    recovered: &crate::hosted_recovered_roots::Loaded<P>, system: &P,
    captured_root: crate::RootState, overlay: &crate::overlay::OverlayMap, checkpoint: Checkpoint,
    namespace: u64, acknowledged: u64, missing: E, mismatch: E, absent: E, malformed: E,
) -> (out: Result<MountWatermark, E>)
    where Checkpoint: FnOnce(crate::RootState, &[u8]) -> Result<Option<Vec<u8>>, E>,
    requires
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|key: &[u8]| key@ == mount_watermark_address()
            ==> #[trigger] checkpoint.requires((captured_root, key)),
        forall|key: &[u8], row: Vec<u8>| key@ == mount_watermark_address()
            && #[trigger] checkpoint.ensures((captured_root, key), Ok(Some(row)))
            ==> exists|sequence: u64| sequence >= acknowledged
                && crate::mount_watermark_codec::decoded_mount_watermark(row@) == Some((namespace, sequence)),
        overlay.value_at(mount_watermark_address()) matches Some(Some(row)) ==>
            exists|sequence: u64| sequence >= acknowledged
                && crate::mount_watermark_codec::decoded_mount_watermark(row@) == Some((namespace, sequence)),
    ensures out matches Ok(value) ==> value.namespace == namespace && value.sequence >= acknowledged
        && recovered.roots@.get(*system) == Some(captured_root),
        recovered.roots@.get(*system) == Some(captured_root)
            && overlay.value_at(mount_watermark_address()) == Some(None)
            ==> out == Err(absent),
{
    let selected = *recovered.roots.get(system).ok_or(missing)?;
    let key = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    assert(key@ == mount_watermark_address());
    let read = |address: &Vec<u8>| -> (out: Option<Result<Option<Vec<u8>>, E>>)
        requires address@ == mount_watermark_address(),
        ensures out matches Some(result) && match overlay.value_at(address@) {
            None => exists|key: &[u8]| key@ == address@
                && #[trigger] checkpoint.ensures((captured_root, key), result),
            Some(None) => result == Ok(None),
            Some(Some(value)) => result matches Ok(Some(row)) && row@ == value@,
        },
    {
        Some(crate::related_selection::read_projected(overlay, address.as_slice(),
            |key: &[u8]| -> (out: Result<Option<Vec<u8>>, E>)
                requires key@ == mount_watermark_address(),
                ensures checkpoint.ensures((captured_root, key), out),
            { checkpoint(captured_root, key) }))
    };
    let observed = crate::hot_lookup::at_root(Some(selected), Some(captured_root), &key, read)
        .ok_or(mismatch)?;
    let ghost read_result = observed;
    let out = decode_recovered_mount_row(observed, absent, malformed);
    proof { if overlay.value_at(mount_watermark_address()) == Some(None) {
        // This is a proof-only observation: the executable overlay lookup
        // already selected deletion instead of consulting the checkpoint.
        assert(read_result == Ok(None));
    } }
    proof {
        if let Ok(value) = &out {
            assert(read_result matches Ok(Some(row))
                && crate::mount_watermark_codec::decoded_mount_watermark(row@)
                    == Some((value.namespace, value.sequence)));
            let row = match read_result { Ok(Some(bytes)) => bytes, _ => arbitrary() };
            match overlay.value_at(mount_watermark_address()) {
                None => {
                    let address = choose|address: &[u8]| address@ == mount_watermark_address()
                        && #[trigger] checkpoint.ensures((captured_root, address), Ok(Some(row)));
                    assert(checkpoint.ensures((captured_root, address), Ok(Some(row))));
                },
                Some(None) => assert(false),
                Some(Some(stored)) => assert(row@ == stored@),
            }
        }
    }
    out
}

/// A recovered delta batch keeps the exact watermark bytes when its rows
/// affect other keys, and a watermark replacement must retain the bound.
proof fn watermark_bound_after_overlay_batch<C>(
    before: &crate::overlay::OverlayMap, initial: (C, crate::checkpoint_totals::NodeTotals),
    tree: Option<crate::ObjectId>, rows: Seq<crate::delta_mutation::Mutation>,
    next: (C, crate::overlay::OverlayMap, crate::checkpoint_totals::NodeTotals),
    checkpoint: spec_fn(Option<crate::ObjectId>, Seq<u8>, Option<Vec<u8>>) -> bool,
    replacement: spec_fn(crate::checkpoint_value::ValueSlot, Vec<u8>) -> bool,
    namespace: u64, acknowledged: u64,
)
    requires
        before.accounted_batch(initial, tree, rows, next, checkpoint, replacement),
        watermark_overlay_bound(before.value_at(mount_watermark_address()), namespace, acknowledged),
        forall|i: int| 0 <= i < rows.len() && (#[trigger] rows[i]).key@ == mount_watermark_address()
            ==> (rows[i].value matches Some(slot)
                && (forall|value: Vec<u8>| #[trigger] replacement(slot, value)
                    ==> watermark_overlay_bound(Some(Some(value)), namespace, acknowledged))),
    ensures watermark_overlay_bound(next.1.value_at(mount_watermark_address()), namespace, acknowledged),
{
    use crate::{overlay_batch as batch, traversal};
    let address = mount_watermark_address();
    let history = choose|h: Seq<batch::State<C>>| h.len() == rows.len() + 1
        && h[0] == (initial.0, before.root, initial.1)
        && h.last() == (next.0, next.1.root, next.2)
        && (forall|i: int| 0 <= i < rows.len() ==>
            batch::accounted(#[trigger] h[i], tree, &rows[i], h[i+1], checkpoint, replacement));
    assert forall|i: int| 0 <= i < history.len() implies
        watermark_overlay_bound(traversal::lookup_spec((#[trigger] history[i]).1, address), namespace, acknowledged)
        by {
        watermark_bound_at_overlay_step(history, tree, rows, checkpoint, replacement, namespace, acknowledged, i);
    }
    assert(history.last() == history[rows.len() as int]);
}

spec fn watermark_overlay_bound(
    value: Option<Option<Vec<u8>>>, namespace: u64, acknowledged: u64,
) -> bool {
    match value {
        None => true,
        Some(None) => false,
        Some(Some(row)) => exists|seq: u64| seq >= acknowledged
            && crate::mount_watermark_codec::decoded_mount_watermark(row@) == Some((namespace, seq)),
    }
}

proof fn watermark_bound_at_overlay_step<C>(
    history: Seq<crate::overlay_batch::State<C>>, tree: Option<crate::ObjectId>,
    rows: Seq<crate::delta_mutation::Mutation>,
    checkpoint: spec_fn(Option<crate::ObjectId>, Seq<u8>, Option<Vec<u8>>) -> bool,
    replacement: spec_fn(crate::checkpoint_value::ValueSlot, Vec<u8>) -> bool,
    namespace: u64, acknowledged: u64, i: int,
)
    requires
        history.len() == rows.len() + 1, 0 <= i < history.len(),
        watermark_overlay_bound(crate::traversal::lookup_spec(history[0].1, mount_watermark_address()), namespace, acknowledged),
        forall|j: int| 0 <= j < rows.len() ==>
            crate::overlay_batch::accounted(#[trigger] history[j], tree, &rows[j], history[j+1], checkpoint, replacement),
        forall|j: int| 0 <= j < rows.len() && (#[trigger] rows[j]).key@ == mount_watermark_address()
            ==> (rows[j].value matches Some(slot)
                && (forall|value: Vec<u8>| #[trigger] replacement(slot, value)
                    ==> watermark_overlay_bound(Some(Some(value)), namespace, acknowledged))),
    ensures watermark_overlay_bound(crate::traversal::lookup_spec(history[i].1, mount_watermark_address()), namespace, acknowledged),
    decreases i,
{
    use crate::{overlay_batch as batch, overlay_update as update, traversal};
    if i > 0 {
        let address = mount_watermark_address();
        let before = history[i-1];
        let after = history[i];
        let row = &rows[i-1];
        watermark_bound_at_overlay_step(history, tree, rows, checkpoint, replacement, namespace, acknowledged, i-1);
        assert(batch::accounted(before, tree, row, after, checkpoint, replacement));
        let pair = choose|pair: (Option<Vec<u8>>, Option<Vec<u8>>)|
            #[trigger] update::changed(before.1, after.1, row, before.2, after.2, pair, Ok(()))
            && (row.value matches Some(slot) ==> pair.1 matches Some(value) && replacement(slot, value));
        if row.key@ == address {
            assert(row.value matches Some(slot) && pair.1 matches Some(value) && replacement(slot, value));
            assert(watermark_overlay_bound(Some(pair.1), namespace, acknowledged));
        } else {
            assert(traversal::lookup_spec(after.1, address) == traversal::lookup_spec(before.1, address));
        }
    }
}

// An absent delta leaves the previous slot visible. A tombstone or spill
// cannot represent an admitted mount watermark.
spec fn checkpoint_watermark_bound(
    value: Result<Seq<u8>, (crate::ObjectId, u64)>, namespace: u64, acknowledged: u64,
) -> bool {
    value matches Ok(bytes) && exists|seq: u64| seq >= acknowledged
        && crate::mount_watermark_codec::decoded_mount_watermark(bytes) == Some((namespace, seq))
}

spec fn selected_checkpoint_watermark(
    checkpoint: Result<Seq<u8>, (crate::ObjectId, u64)>,
    retained: Option<Option<Result<Seq<u8>, (crate::ObjectId, u64)>>>,
    incoming: Option<Result<Seq<u8>, (crate::ObjectId, u64)>>,
) -> Result<Seq<u8>, (crate::ObjectId, u64)>
    recommends retained != Some(None),
{
    match retained {
        Some(Some(newest)) => newest,
        _ => match incoming { Some(newest) => newest, None => checkpoint },
    }
}

fn fold_watermark_checkpoint_slot(
    entries: &mut std::collections::BTreeMap<Vec<u8>, crate::checkpoint_value::ValueSlot>,
    updates: &mut std::collections::BTreeMap<Vec<u8>, Option<crate::checkpoint_value::ValueSlot>>,
    key: Vec<u8>, slot: Option<crate::checkpoint_value::ValueSlot>, namespace: u64, acknowledged: u64,
)
    requires vstd::std_specs::btree::btree_map_inv(old(entries)),
        vstd::std_specs::btree::btree_map_inv(old(updates)),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@ == mount_watermark_address(),
        old(entries).deep_view().contains_key(key@),
        checkpoint_watermark_bound(old(entries).deep_view()[key@], namespace, acknowledged),
        slot matches Some(value) ==> checkpoint_watermark_bound(value.deep_view(), namespace, acknowledged),
        old(updates).deep_view().contains_key(key@) ==> (
            old(updates).deep_view()[key@] matches Some(value)
                && checkpoint_watermark_bound(value, namespace, acknowledged)),
    ensures final(entries).deep_view().contains_key(key@),
        checkpoint_watermark_bound(final(entries).deep_view()[key@], namespace, acknowledged),
        final(entries).deep_view()[key@] == selected_checkpoint_watermark(
            old(entries).deep_view()[key@], old(updates).deep_view().get(key@), slot.deep_view()),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let ghost address_bytes = key@;
    if let Some(slot) = slot {
        let address = key.clone();
        assert(address.deep_view() =~= key.deep_view());
        crate::checkpoint_fold::retain_latest(updates, address, Some(slot));
    }
    assert(updates.deep_view().contains_key(address_bytes) ==> (
        updates.deep_view()[address_bytes] matches Some(value)
            && checkpoint_watermark_bound(value, namespace, acknowledged)));
    assert(key.deep_view() =~= address_bytes);
    let ghost expected = selected_checkpoint_watermark(
        old(entries).deep_view()[address_bytes], old(updates).deep_view().get(address_bytes), slot.deep_view());
    let Some(retained) = updates.get::<Vec<u8>>(&key) else {
        assert(expected == entries.deep_view()[address_bytes]);
        return;
    };
    assert(retained.deep_view() == updates.deep_view()[address_bytes]);
    let ghost selected = retained.deep_view();
    assert(selected matches Some(value) && checkpoint_watermark_bound(value, namespace, acknowledged));
    assert(selected == Some(expected));
    let Some(original) = retained else {
        assert(retained.deep_view() is None);
        assert(false);
        return;
    };
    assert(selected == Some(original.deep_view()));
    proof { original.view_matches_slot(); }
    let crate::checkpoint_value::ValueSlot::Inline(bytes) = original else {
        assert(original.slot_view() is Err);
        assert(false);
        return;
    };
    assert(original.slot_view() == Ok(bytes@));
    let cloned = bytes.clone();
    assert(cloned@ == bytes@);
    let value = crate::checkpoint_value::ValueSlot::Inline(cloned);
    proof { value.view_matches_slot(); }
    assert(value.deep_view() == original.deep_view());
    assert(checkpoint_watermark_bound(value.deep_view(), namespace, acknowledged));
    crate::checkpoint_fold::apply_slot(entries, key, Some(value));
    assert(entries.deep_view()[address_bytes] == expected);
}

fn reserve_observed_mount_watermark<E, Commit>(
    observed: MountWatermark, requested_namespace: u64, rejected: E, exhausted: E, commit: Commit,
) -> (out: Result<Option<(u64, u128)>, E>)
    where Commit: FnOnce(MountWatermark, MountWatermark) -> Result<bool, E>,
    requires
        observed.namespace == requested_namespace && requested_namespace < (1u64 << 58)
            && observed.sequence < u64::MAX
            ==> commit.requires((observed, MountWatermark {
                namespace: requested_namespace, sequence: (observed.sequence + 1) as u64,
            })),
    ensures
        (observed.namespace != requested_namespace || requested_namespace >= (1u64 << 58))
            ==> out == Err(rejected),
        out matches Ok(Some((next, wire))) ==> {
            &&& observed.namespace == requested_namespace
            &&& next as int == observed.sequence as int + 1
            &&& commit.ensures((observed, MountWatermark {
                namespace: requested_namespace, sequence: next,
            }), Ok(true))
            &&& (((wire >> 80) << 10) | ((wire >> 66) & 0x3ff)) == requested_namespace as u128
        },
{
    if observed.namespace != requested_namespace || requested_namespace >= (1u64 << 58) {
        return Err(rejected);
    }
    let commit_record = |before: u64, after: u64| -> (result: Result<bool, E>)
        requires before == observed.sequence, after as int == before as int + 1,
        ensures commit.ensures((observed, MountWatermark {
            namespace: requested_namespace, sequence: after,
        }), result),
    {
        commit(observed, MountWatermark { namespace: requested_namespace, sequence: after })
    };
    reserve_mount_sequence(observed.sequence, requested_namespace, exhausted, commit_record)
}

/// The async adapter gives CAS the exact current and next row bytes.
/// An ID becomes available only after CAS confirms that replacement.
pub(crate) fn reserve_from_native_watermark_rows<E, Commit>(
    namespace: u64, sequence: u64, exhausted: E, commit: Commit,
) -> (out: Result<Option<u128>, E>)
    where Commit: FnOnce(Vec<u8>, Vec<u8>) -> Result<bool, E>,
    requires namespace < (1u64 << 58),
        forall|expected: Vec<u8>, replacement: Vec<u8>|
            crate::mount_watermark_codec::decoded_mount_watermark(expected@) == Some((namespace, sequence))
            && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                == Some((namespace, (sequence + 1) as u64))
            ==> #[trigger] commit.requires((expected, replacement)),
    ensures sequence == u64::MAX ==> out == Err(exhausted),
        out matches Ok(Some(id)) ==> {
            &&& sequence < u64::MAX
            &&& (id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62) == (sequence + 1) as u128
            &&& (((id >> 80) << 10) | ((id >> 66) & 0x3ff)) == namespace as u128
            &&& (id >> 76) & 0xf == 8
            &&& exists|expected: Vec<u8>, replacement: Vec<u8>|
                #[trigger] commit.ensures((expected, replacement), Ok(true))
                && crate::mount_watermark_codec::decoded_mount_watermark(expected@) == Some((namespace, sequence))
                && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                    == Some((namespace, (sequence + 1) as u64))
        },
{
    let (next, expected, replacement) = crate::mount_watermark_codec::mount_watermark_update(namespace, sequence)
        .ok_or(exhausted)?;
    let ghost rows = (expected, replacement);
    let committed = commit(expected, replacement)?;
    assert(commit.ensures(rows, Ok(committed)));
    match crate::mount_watermark_codec::accept_mount_watermark(namespace, next, committed) {
        Some((selected_namespace, accepted)) => Ok(Some(mount_namespaced_uuid(accepted, selected_namespace))),
        None => Ok(None),
    }
}

/// The selected recovery path supplies the floor consumed by the next CAS.
pub(crate) struct RecoveredMountFloor {
    pub(crate) namespace: u64,
    pub(crate) sequence: u64,
}

impl RecoveredMountFloor {
    /// A concurrent allocator can advance after recovery. The CAS uses its
    /// observed value and requires it to belong to the same namespace and
    /// remain at or above the recovered sequence.
    pub(crate) fn reserve<E, Commit>(
        self, observed: (u64,u64), rejected: E, exhausted: E, commit: Commit,
    ) -> (out: Result<Option<u128>, E>)
        where Commit: FnOnce(Vec<u8>, Vec<u8>) -> Result<bool, E>,
        requires
            forall|expected: Vec<u8>, replacement: Vec<u8>|
                crate::mount_watermark_codec::decoded_mount_watermark(expected@)==Some(observed)
                && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                    ==Some((observed.0,(observed.1+1) as u64))
                ==> #[trigger] commit.requires((expected,replacement)),
        ensures
            (observed.0!=self.namespace || observed.1<self.sequence || observed.0>=(1u64<<58))
                ==> out==Err(rejected),
            out matches Ok(Some(id)) ==> {
                &&& (id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62) > self.sequence as u128
                &&& (((id >> 80) << 10) | ((id >> 66) & 0x3ff)) == self.namespace as u128
                &&& ((id >> 76) & 0xf) == 8
                &&& exists|expected: Vec<u8>, replacement: Vec<u8>|
                    #[trigger] commit.ensures((expected,replacement),Ok(true))
                    && crate::mount_watermark_codec::decoded_mount_watermark(expected@)==Some(observed)
                    && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                        ==Some((observed.0,(observed.1+1) as u64))
            },
    {
        if !crate::mount_watermark_codec::mount_watermark_covers((self.namespace,self.sequence),observed) {
            return Err(rejected);
        }
        reserve_from_native_watermark_rows(observed.0,observed.1,exhausted,commit)
    }
}

/// Check the startup observation against the exact row supplied by the
/// selected replay root. An absent or different row cannot supply that floor.
pub(crate) fn bind_startup_mount_floor<E:Copy>(
    expected: RecoveredMountFloor, reply: Result<Option<Vec<u8>>, E>, corrupt: E,
    Ghost(row): Ghost<Seq<u8>>,
) -> (out: Result<RecoveredMountFloor,E>)
    requires crate::mount_watermark_codec::decoded_mount_watermark(row)==Some((expected.namespace,expected.sequence)),
    ensures out matches Ok(floor) ==> floor.namespace==expected.namespace && floor.sequence==expected.sequence
        && (reply matches Ok(Some(bytes)) && bytes@==row),
{
    let bytes = reply?.ok_or(corrupt)?;
    let observed = crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(Some(bytes)), corrupt)?;
    let Some((namespace,sequence)) = observed else { return Err(corrupt); };
    if namespace != expected.namespace || sequence != expected.sequence { return Err(corrupt); }
    proof {
        let read = choose|read:Vec<u8>| reply==Ok(Some(read));
        crate::mount_watermark_codec::canonical_mount_watermark(
            read@,row,expected.namespace,expected.sequence,
        );
    }
    Ok(expected)
}

/// Relate the production-shaped System point read to the replayed floor.
pub(crate) fn read_startup_mount_floor<H,E:Copy,Capture,Root,Read>(
    system: u64, installed: crate::RootState, expected: RecoveredMountFloor,
    capture: Capture, root: Root, read: Read, corrupt: E, Ghost(row): Ghost<Seq<u8>>,
) -> (out: Result<RecoveredMountFloor,E>)
    where Capture:FnOnce(u64)->Result<H,E>,
        Root:FnOnce(&H)->Option<crate::RootState>,
        Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>,
    requires
        crate::mount_watermark_codec::decoded_mount_watermark(row)==Some((expected.namespace,expected.sequence)),
        capture.requires((system,)),
        forall|header:&H| #[trigger] capture.ensures((system,),Ok(*header))
            ==> root.requires((header,)),
        forall|header:&H,key:&[u8]| key@==mount_watermark_address()
            ==> #[trigger] read.requires((header,key)),
    ensures out matches Ok(floor) ==>
        floor.namespace==expected.namespace && floor.sequence==expected.sequence
        && exists|header:&H,key:&[u8],bytes:Vec<u8>|
            #[trigger] capture.ensures((system,),Ok(*header))
            && root.ensures((header,),Some(installed)) && key@==mount_watermark_address()
            && #[trigger] read.ensures((header,key),Ok(Some(bytes))) && bytes@==row,
{
    let key=crate::encoding::composite(b"system:control:mount-watermark",b"sequence-v1");
    assert(key@==mount_watermark_address());
    let address=key.as_slice();
    assert(address@==mount_watermark_address());
    assert forall|header:&H| #[trigger] capture.ensures((system,),Ok(*header))
        implies root.requires((header,)) && read.requires((header,address)) by {};
    let (selected,value)=crate::hot_lookup::read_captured_point(system,address,capture,root,read)?;
    if !crate::hot_lookup::same_root(selected,Some(installed)) {return Err(corrupt);}
    bind_startup_mount_floor(expected,Ok(value),corrupt,Ghost(row))
}

/// A successful advancing CAS must publish exactly one replacement at the
/// System watermark address, using the root sampled for its comparison.
pub(super) fn acknowledge_native_watermark_cas<E: Copy, Publish>(
    root: crate::RootState, namespace: u64, sequence: u64,
    observed: Result<Option<Vec<u8>>, E>, exhausted: E, publish: Publish,
) -> (out: Result<Option<bool>, E>)
    where Publish: FnOnce(crate::RootState, Vec<crate::kv_replacement::Replacement>) -> Result<bool, E>,
    requires namespace < (1u64 << 58),
        forall|rows: Vec<crate::kv_replacement::Replacement>|
            rows.len() == 1 && rows@[0].fields().0 == mount_watermark_address()
            ==> #[trigger] publish.requires((root, rows)),
    ensures
        sequence == u64::MAX ==> out == Err(exhausted),
        out == Ok(Some(false)) ==> (observed matches Ok(value)
            && !contains_native_watermark(value, namespace, sequence)),
        out == Ok(None) ==> {
            &&& sequence < u64::MAX
            &&& observed matches Ok(value) && contains_native_watermark(value, namespace, sequence)
            &&& exists|rows: Vec<crate::kv_replacement::Replacement>|
                #[trigger] publish.ensures((root, rows), Ok(false))
                && rows.len() == 1 && rows@[0].fields().0 == mount_watermark_address()
                && (rows@[0].fields().1 matches Some(next)
                    && crate::mount_watermark_codec::decoded_mount_watermark(next)
                        == Some((namespace, (sequence + 1) as u64)))
        },
        out == Ok(Some(true)) ==> {
            &&& sequence < u64::MAX
            &&& observed matches Ok(Some(old))
                && crate::mount_watermark_codec::decoded_mount_watermark(old@) == Some((namespace, sequence))
            &&& exists|rows: Vec<crate::kv_replacement::Replacement>|
                #[trigger] publish.ensures((root, rows), Ok(true))
                && rows.len() == 1 && rows@[0].fields().0 == mount_watermark_address()
                && (rows@[0].fields().1 matches Some(next)
                    && crate::mount_watermark_codec::decoded_mount_watermark(next)
                        == Some((namespace, (sequence + 1) as u64))
                    && (observed matches Ok(Some(prior)) && watermark_row_advances(prior@, next)))
        },
{
    use crate::kv_replacement::{Replacement, bytes};
    use crate::mount_watermark_codec::{decoded_mount_watermark, mount_watermark_update};

    let (next, expected, replacement) = mount_watermark_update(namespace, sequence).ok_or(exhausted)?;
    assert(expected@ != replacement@);
    let address = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    assert(address@ == mount_watermark_address());
    let observed = observed?;
    proof {
        if let Some(value) = &observed {
            if decoded_mount_watermark(value@) == Some((namespace, sequence)) {
                crate::mount_watermark_codec::canonical_mount_watermark(value@, expected@, namespace, sequence);
                assert(value@ == expected@);
            }
        }
    }
    let (matched, rows, changed) = Replacement::compare_at(
        &root, address.as_slice(), Some(expected.as_slice()), replacement.as_slice(),
        |_: &crate::RootState, _: &[u8]| -> (value: Result<Option<Vec<u8>>, E>)
            ensures value == Ok(observed),
        { Ok(observed) },
    )?;
    let ghost staged = rows;
    assert(Replacement::decision((matched, rows, changed), address@,
        bytes(observed), Some(expected@), replacement@));
    assert(matched ==> changed);
    let result = crate::mutation_ack::finish(matched, rows, changed,
        |rows: Vec<Replacement>| -> (committed: Result<bool, E>)
            requires rows == staged, rows.len() == 1, rows@[0].fields().0 == mount_watermark_address(),
            ensures publish.ensures((root, rows), committed),
        { publish(root, rows) },
    );
    if let Ok(Some(true)) = &result {
        assert(matched && changed);
        assert(decoded_mount_watermark(replacement@) == Some((namespace, next)));
        assert(publish.ensures((root, staged), Ok(true)));
    }
    proof {
        if result == Ok(None) {
            assert(matched && changed);
            assert(publish.ensures((root, staged), Ok(false)));
        }
    }
    result
}

pub(super) open spec fn contains_native_watermark(value: Option<Vec<u8>>, namespace: u64, sequence: u64) -> bool {
    value matches Some(bytes)
    && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some((namespace, sequence))
}

// The native issuer must use the receipt returned by the exact allocator
// it opened. A failed reservation never hands an ID to lease admission.
fn admit_mount_with_durable_id<E, Lease, Reserve, Admit>(
    store: u64, reserve: Reserve, admit: Admit,
) -> (out: Result<Lease, E>)
    where Reserve: FnOnce(u64) -> Result<u128, E>,
        Admit: FnOnce(u64, u128) -> Result<Lease, E>,
    requires
        reserve.requires((store,)),
        forall|id: u128| reserve.ensures((store,), Ok(id))
            ==> #[trigger] admit.requires((store, id)),
    ensures
        (exists|id: u128| #[trigger] reserve.ensures((store,), Ok(id))
            && admit.ensures((store, id), out))
        || (exists|error: E| #[trigger] reserve.ensures((store,), Err(error))
            && out == Err(error)),
{
    let id = reserve(store)?;
    admit(store, id)
}

// If recovery retains at least the last committed watermark, both the
// old acknowledged UUID and any legacy UUID v4 differ from the new ID.
proof fn acknowledged_mount_id_cannot_recur(
    previous: u64, recovered: u64, next: u64, prior_wire: u128, new_wire: u128, legacy: u128,
)
    requires
        previous <= recovered, recovered < next,
        (prior_wire & 0x3fff_ffff_ffff_ffff) | (((prior_wire >> 64) & 3) << 62) == previous as u128,
        (new_wire & 0x3fff_ffff_ffff_ffff) | (((new_wire >> 64) & 3) << 62) == next as u128,
        (new_wire >> 76) & 0xf == 8,
        (legacy >> 76) & 0xf == 4,
    ensures prior_wire != new_wire, legacy != new_wire,
{
}

proof fn replacement_id_differs_after_recovering_committed_rows(
    rows: Seq<MountWatermark>, acknowledged: int, recovered: int,
    replacement: u64, retired_wire: u128, replacement_wire: u128, legacy: u128,
)
    requires
        0 <= acknowledged <= recovered < rows.len(),
        forall|i: int| 0 <= i < rows.len() - 1 ==> {
            &&& (#[trigger] rows[i]).namespace == rows[i + 1].namespace
            &&& rows[i].sequence <= rows[i + 1].sequence
        },
        rows[recovered].sequence < replacement,
        (retired_wire & 0x3fff_ffff_ffff_ffff)
            | (((retired_wire >> 64) & 3) << 62) == rows[acknowledged].sequence as u128,
        (replacement_wire & 0x3fff_ffff_ffff_ffff)
            | (((replacement_wire >> 64) & 3) << 62) == replacement as u128,
        (replacement_wire >> 76) & 0xf == 8,
        (legacy >> 76) & 0xf == 4,
    ensures retired_wire != replacement_wire, legacy != replacement_wire,
{
    recovered_mount_watermark_covers_acknowledged_row(rows, acknowledged, recovered);
    acknowledged_mount_id_cannot_recur(
        rows[acknowledged].sequence, rows[recovered].sequence,
        replacement, retired_wire, replacement_wire, legacy,
    );
}

// Resolve the success receipt into an endpoint only if it preserves the
// issued UUID and namespace of the requested native provider.
fn resolve_reserved_mount_endpoint<E, Endpoint, Resolve>(
    reserved: Result<u128, E>, provider: u64, resolve: Resolve,
    Ghost(valid): Ghost<spec_fn(u64, u128, Endpoint) -> bool>,
) -> (out: Result<(u128, Endpoint), E>)
    where Resolve: FnOnce(u64, u128) -> Result<Endpoint, E>,
    requires
        forall|id: u128| reserved == Ok(id) ==> #[trigger] resolve.requires((provider, id)),
        forall|id: u128, endpoint: Endpoint|
            #[trigger] resolve.ensures((provider, id), Ok(endpoint))
                ==> valid(provider, id, endpoint),
    ensures
        reserved matches Err(error) ==> out == Err(error),
        out matches Ok((id, endpoint)) ==> reserved == Ok(id)
            && resolve.ensures((provider, id), Ok(endpoint))
            && valid(provider, id, endpoint),
{
    let id = reserved?;
    let endpoint = resolve(provider, id)?;
    Ok((id, endpoint))
}

// With a lossless endpoint name within the selected provider namespace,
// a newer sequence cannot resolve to the retired endpoint.
proof fn recovered_mount_endpoint_differs<Endpoint>(
    provider: u64, old_id: u128, new_id: u128, retired: Endpoint, fresh: Endpoint,
    valid: spec_fn(u64, u128, Endpoint) -> bool,
)
    requires
        old_id != new_id,
        valid(provider, old_id, retired), valid(provider, new_id, fresh),
        forall|a: u128, b: u128, endpoint: Endpoint|
            #[trigger] valid(provider, a, endpoint) && #[trigger] valid(provider, b, endpoint)
                ==> a == b,
    ensures retired != fresh,
{
}

// Represent the 22 URL-safe base64 indices for a 16-byte UUID. The
// first 20 indices consume 120 bits, and the final two consume the
// remaining byte followed by four fixed zero bits.
fn fskit_uuid_sextet_payload(id: u128) -> (payload: (u128, u16))
    ensures
        payload.0 == id >> 8,
        payload.1 < 4096,
        (payload.0 << 8) | ((payload.1 >> 4) as u128) == id,
{
    let first = id >> 8;
    let last = ((id & 0xff) as u16) << 4;
    assert((first << 8) | ((last >> 4) as u128) == id && last < 4096)
        by (bit_vector) requires
            first == id >> 8,
            last == (((id & 0xff) as u16) << 4),
    ;
    (first, last)
}

proof fn same_fskit_sextet_payload_has_same_uuid(
    a: u128, b: u128, first: u128, last: u16,
)
    requires
        (first << 8) | ((last >> 4) as u128) == a,
        (first << 8) | ((last >> 4) as u128) == b,
    ensures a == b,
{
}


fn fskit_native_suffix(id: u128) -> (suffix: (u8, u8))
    ensures suffix.0 == ((id >> 2) & 0x3f) as u8,
        suffix.1 == ((id & 3) << 4) as u8,
{
    (fskit_uuid_index(id, 20), fskit_uuid_index(id, 21))
}

fn fskit_recovered_filename_pair(a: u128, b: u128) -> (names: (Vec<u8>, Vec<u8>))
    requires a != b,
    ensures names.0@ != names.1@,
{
    let old = crate::fskit_name::fskit_uuid_filename_bytes(a);
    let fresh = crate::fskit_name::fskit_uuid_filename_bytes(b);
    proof {
        if old@ == fresh@ {
            crate::fskit_name::equal_fskit_filenames_have_equal_uuid(a, b, old@);
        }
    }
    (old, fresh)
}

// Durable v8 names use a single ASCII case. Fixed-width Base32 retains
// its final five bits even when the filesystem treats case as equal.
fn split_durable_fskit_uuid(id: u128) -> (parts: (u128, u8))
    ensures parts.1 < 32, (parts.0 << 5) | parts.1 as u128 == id,
{
    let high = id >> 5;
    let low = (id & 31) as u8;
    assert(low < 32 && (high << 5) | low as u128 == id)
        by (bit_vector) requires high == id >> 5, low == ((id & 31) as u8);
    (high, low)
}

proof fn equal_durable_fskit_digits_preserve_uuid(
    a: u128, b: u128, same_high: u128, same_low: u8,
)
    requires
        (same_high << 5) | same_low as u128 == a,
        (same_high << 5) | same_low as u128 == b,
    ensures a == b,
{
}


fn fskit_durable_recovered_filename_pair(a: u128, b: u128) -> (names: (Vec<u8>, Vec<u8>))
    requires a != b,
    ensures names.0@ != names.1@, names.0@.len() == 26, names.1@.len() == 26,
        forall|i: int| 0 <= i < 26 ==> (48 <= #[trigger] names.0@[i] <= 57 || 97 <= names.0@[i] <= 118),
        forall|i: int| 0 <= i < 26 ==> (48 <= #[trigger] names.1@[i] <= 57 || 97 <= names.1@[i] <= 118),
{
    let old = crate::fskit_name::fskit_durable_filename_bytes(a);
    let fresh = crate::fskit_name::fskit_durable_filename_bytes(b);
    proof {
        if old@ == fresh@ {
            crate::fskit_name::equal_durable_fskit_names_have_equal_uuid(a, b, old@);
        }
    }
    (old, fresh)
}

// ASCII case folding preserves the lengths, so a retained legacy name
// and a new durable name also remain distinct within one namespace.
fn fskit_legacy_and_durable_filename_pair(a: u128, b: u128) -> (names: (Vec<u8>, Vec<u8>))
    ensures names.0@.len() == 22, names.1@.len() == 26, names.0@ != names.1@,
{
    (
        crate::fskit_name::fskit_uuid_filename_bytes(a),
        crate::fskit_name::fskit_durable_filename_bytes(b),
    )
}

/// The cleanup adapter receives the retired endpoint, which differs from
/// the replacement endpoint under the same directory and exact-name relation.
fn retire_fskit_endpoint_after_recovery(
    retired_sequence: u64, recovered_sequence: u64, replacement_sequence: u64,
    namespace: u64, retired_root: u64, directory: u64,
) -> (selected: (Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>, Vec<u8>, Vec<u8>))
    requires
        retired_sequence <= recovered_sequence, recovered_sequence < replacement_sequence,
        namespace < (1u64 << 58),
    ensures
        selected.0@ == (retired_root, Seq::<u8>::empty()),
        selected.1@ == (directory, selected.2@),
        selected.1@ != (directory, selected.3@),
        selected.2@.len() == 26, selected.3@.len() == 26,
{
    let retired_id = mount_namespaced_uuid(retired_sequence, namespace);
    let replacement_id = mount_namespaced_uuid(replacement_sequence, namespace);
    assert(retired_id != replacement_id);
    let (retired, replacement) = fskit_durable_recovered_filename_pair(retired_id, replacement_id);
    let lease = (Ghost((retired_root, Seq::<u8>::empty())), Ghost((directory, retired@)));
    let (root, endpoint) = crate::mount_retirement::remove_selected_paths(
        &lease,
        |lease: &(Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>)|
            -> (paths: (Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>))
            ensures paths == *lease,
        { *lease },
        |root: Ghost<(u64, Seq<u8>)>, endpoint: Ghost<(u64, Seq<u8>)>|
            -> (outcome: (Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>))
            ensures outcome == (root, endpoint),
        { (root, endpoint) },
    );
    (root, endpoint, retired, replacement)
}

}
