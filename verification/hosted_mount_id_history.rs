//! Trace the retired-ID exclusion through mount reservations and publication.
use std::collections::HashMap;
use vstd::prelude::*;
use vstd::std_specs::hash::hash_map_inv;

use crate::hosted_mount_cold_header::{
    capture_replayed_mount_header, read_captured_cold_mount_watermark, replay_cold_mount_projection,
    read_indexed_mount_component, read_indexed_mount_record, retain_replayed_projection, walk_indexed_mount_projection,
};

verus! {

broadcast use vstd::std_specs::hash::group_hash_axioms;

use crate::mount_watermark_codec::decoded_mount_watermark;

struct ReservationAttempt {
    observed_namespace: u64,
    observed_sequence: u64,
    registry_checked: bool,
    deliver: bool,
}

use crate::{ObjectId, RootState};

/// The durable head and the watermark projected from that same head.
#[derive(Clone, Copy)]
pub(super) struct DurableMountRoot {
    pub(super) root: RootState,
    pub(super) sequence: u64,
}

pub(super) struct WorkerCommit {
    pub(super) sampled: DurableMountRoot,
    pub(super) replacement: ObjectId,
    pub(super) observed_sequence: u64,
    pub(super) registry_checked: bool,
    /// True only when this caller received the worker's validated receipt.
    pub(super) deliver: bool,
}

enum DurableRootStep {
    Reservation(WorkerCommit),
    Unrelated,
}

pub(super) open spec fn worker_commits(before: DurableMountRoot, attempt: WorkerCommit) -> bool {
    attempt.registry_checked && attempt.observed_sequence == attempt.sampled.sequence
        && attempt.sampled.root == before.root && attempt.sampled.sequence == before.sequence
        && before.sequence < u64::MAX && before.root.generation.value() < u64::MAX
}

/// A root conflict leaves the effective head intact. An accepted publication
/// advances the head even if receipt validation or delivery later fails.
pub(super) open spec fn worker_step(before: DurableMountRoot, attempt: WorkerCommit, after: DurableMountRoot) -> bool {
    if worker_commits(before, attempt) {
        after.root.commit == attempt.replacement
            && after.root.generation.value() as int == before.root.generation.value() as int + 1
            && after.sequence as int == before.sequence as int + 1
    } else {
        after == before
    }
}

spec fn durable_root_step(before: DurableMountRoot, step: DurableRootStep, after: DurableMountRoot) -> bool {
    match step {
        DurableRootStep::Reservation(attempt) => worker_step(before, attempt, after),
        DurableRootStep::Unrelated => after.sequence == before.sequence
            && after.root.generation.value() as int == before.root.generation.value() as int + 1,
    }
}

spec fn delivered_commit(roots: Seq<DurableMountRoot>, attempts: Seq<DurableRootStep>, i: int) -> bool {
    attempts[i] matches DurableRootStep::Reservation(attempt)
    && worker_commits(roots[i], attempt) && attempt.deliver
}

proof fn monotone_worker_history(roots: Seq<DurableMountRoot>, attempts: Seq<DurableRootStep>, lo: int, hi: int)
    requires roots.len() == attempts.len() + 1, 0 <= lo <= hi < roots.len(),
        forall|i: int| 0 <= i < attempts.len() ==>
            #[trigger] durable_root_step(roots[i], attempts[i], roots[i + 1]),
    ensures roots[lo].sequence <= roots[hi].sequence,
        roots[lo].root.generation.value() <= roots[hi].root.generation.value(),
    decreases hi - lo,
{
    if lo < hi {
        monotone_worker_history(roots, attempts, lo, hi - 1);
        let index = hi - 1;
        assert(roots.len() == attempts.len() + 1 && 0 <= index < attempts.len());
        assert(durable_root_step(roots[index], attempts[index], roots[index + 1]));
    }
}

/// A publication receipt must name the exact successor of the sampled root
/// and cannot be used to issue an ID for a comparison miss or a conflict.
pub(super) fn delivered_worker_sequence(
    before: DurableMountRoot, after: DurableMountRoot, attempt: WorkerCommit,
    receipt: Option<RootState>,
) -> (out: Option<u64>)
    requires worker_step(before, attempt, after),
        receipt.is_some() ==> worker_commits(before, attempt),
    ensures out == if attempt.deliver && receipt == Some(after.root) && worker_commits(before, attempt) {
            Some(after.sequence)
        } else { None },
        out matches Some(sequence) ==> sequence == after.sequence && sequence > before.sequence
            && worker_commits(before, attempt) && attempt.deliver,
{
    let receipt = receipt?;
    if !attempt.deliver || !receipt.commit.same(&after.root.commit)
        || receipt.generation.get() != after.root.generation.get()
    {
        return None;
    }
    proof { receipt.generation.same_value(after.root.generation); }
    let validated = crate::kv_commit_receipt::validate(Some(attempt.sampled.root), attempt.replacement, receipt);
    validated.ok()?;
    Some(after.sequence)
}

proof fn delivered_worker_history(roots: Seq<DurableMountRoot>, attempts: Seq<DurableRootStep>, first: int, later: int)
    requires roots.len() == attempts.len() + 1, 0 <= first < later < attempts.len(),
        forall|i: int| 0 <= i < attempts.len() ==>
            #[trigger] durable_root_step(roots[i], attempts[i], roots[i + 1]),
        delivered_commit(roots, attempts, first), delivered_commit(roots, attempts, later),
    ensures roots[0].sequence < roots[first + 1].sequence < roots[later + 1].sequence,
        roots[0].root.generation.value() < roots[first + 1].root.generation.value()
            < roots[later + 1].root.generation.value(),
{
    monotone_worker_history(roots, attempts, 0, first);
    monotone_worker_history(roots, attempts, first + 1, later);
    assert(durable_root_step(roots[first], attempts[first], roots[first + 1]));
    assert(durable_root_step(roots[later], attempts[later], roots[later + 1]));
}

spec fn reservation_commits(attempt: ReservationAttempt, namespace: u64, frontier: u64) -> bool {
    attempt.registry_checked && attempt.observed_namespace == namespace
        && attempt.observed_sequence == frontier && frontier < u64::MAX
}

spec fn reservation_frontier(attempts: Seq<ReservationAttempt>, count: nat, namespace: u64, initial: u64) -> u64
    decreases count,
{
    if count == 0 { initial } else {
        let prior = reservation_frontier(attempts, (count - 1) as nat, namespace, initial);
        if reservation_commits(attempts[count - 1], namespace, prior) {
            (prior + 1) as u64
        } else { prior }
    }
}

spec fn reservation_receipts(attempts: Seq<ReservationAttempt>, count: nat, namespace: u64, initial: u64) -> Seq<u64>
    decreases count,
{
    if count == 0 { Seq::empty() } else {
        let prior = reservation_frontier(attempts, (count - 1) as nat, namespace, initial);
        let receipts = reservation_receipts(attempts, (count - 1) as nat, namespace, initial);
        let attempt = attempts[count - 1];
        if reservation_commits(attempt, namespace, prior) && attempt.deliver {
            receipts.push((prior + 1) as u64)
        } else { receipts }
    }
}

spec fn delivered_after(
    issued: Seq<(u64, u128)>, namespace: u64, recovered: u64, frontier: u64,
) -> bool {
    &&& forall|i: int| 0 <= i < issued.len() ==> {
        let (sequence, id) = #[trigger] issued[i];
        &&& recovered < sequence <= frontier
        &&& (id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62) == sequence as u128
        &&& (((id >> 80) << 10) | ((id >> 66) & 0x3ff)) == namespace as u128
    }
    &&& forall|i: int, j: int| 0 <= i < j < issued.len() ==>
        (#[trigger] issued[i]).0 < (#[trigger] issued[j]).0
}

/// Consecutive recoveries compose when each boot recovers at least the
/// last committed sequence of its predecessor.
proof fn mount_receipts_remain_distinct_across_recovery(
    receipts: Seq<Seq<(u64, u128)>>, frontiers: Seq<u64>, highs: Seq<u64>,
    namespace: u64, first: int, later: int, i: int, j: int,
)
    requires
        receipts.len() == frontiers.len() == highs.len(),
        0 <= first < later < receipts.len(),
        0 <= i < receipts[first].len(),
        0 <= j < receipts[later].len(),
        forall|boot: int| 0 <= boot < receipts.len()
            ==> delivered_after(#[trigger] receipts[boot], namespace, frontiers[boot], highs[boot]),
        forall|boot: int| 0 <= boot < frontiers.len() ==> #[trigger] frontiers[boot] <= highs[boot],
        forall|boot: int| 0 <= boot + 1 < frontiers.len() && 0 <= boot
            ==> #[trigger] highs[boot] <= frontiers[boot + 1],
    ensures receipts[first][i].0 < receipts[later][j].0,
        receipts[first][i].1 != receipts[later][j].1,
{
    assert(highs[first] <= frontiers[later]) by {
        retained_frontier_after_boots(frontiers, highs, first, later);
    }
    assert(delivered_after(receipts[first], namespace, frontiers[first], highs[first]));
    assert(delivered_after(receipts[later], namespace, frontiers[later], highs[later]));
}

proof fn retained_frontier_after_boots(frontiers: Seq<u64>, highs: Seq<u64>, first: int, later: int)
    requires
        frontiers.len() == highs.len(),
        0 <= first < later < frontiers.len(),
        forall|boot: int| 0 <= boot < frontiers.len() ==> #[trigger] frontiers[boot] <= highs[boot],
        forall|boot: int| 0 <= boot + 1 < frontiers.len() && 0 <= boot
            ==> #[trigger] highs[boot] <= frontiers[boot + 1],
    ensures highs[first] <= frontiers[later],
    decreases later - first,
{
    if later > first + 1 {
        retained_frontier_after_boots(frontiers, highs, first, later - 1);
        assert(frontiers[later - 1] <= highs[later - 1]);
        assert(highs[later - 1] <= frontiers[later]);
    } else {
        assert(highs[first] <= frontiers[first + 1]);
    }
}

/// Interleave checked attempts on one recovered store. An attempt can see
/// a stale row while another commits. Losing a successful result consumes
/// the sequence without producing an ID for publication.
fn replay_reservations(
    namespace: u64, recovered: u64, attempts: &[ReservationAttempt],
) -> (out: (u64, Vec<(u64, u128)>))
    requires namespace < (1u64 << 58),
    ensures recovered <= out.0, delivered_after(out.1@, namespace, recovered, out.0),
        out.0 == reservation_frontier(attempts@, attempts@.len(), namespace, recovered),
        out.1@.map(|_, item: (u64, u128)| item.0)
            == reservation_receipts(attempts@, attempts@.len(), namespace, recovered),
{
    use crate::mount_watermark_codec::{accept_mount_watermark, mount_namespaced_uuid, next_mount_watermark};
    let mut frontier = recovered;
    let mut issued = Vec::<(u64, u128)>::new();
    let mut i = 0;
    while i < attempts.len()
        invariant i <= attempts.len(), namespace < (1u64 << 58), recovered <= frontier,
            delivered_after(issued@, namespace, recovered, frontier),
            frontier == reservation_frontier(attempts@, i as nat, namespace, recovered),
            issued@.map(|_, item: (u64, u128)| item.0)
                == reservation_receipts(attempts@, i as nat, namespace, recovered),
        decreases attempts.len() - i,
    {
        let attempt = &attempts[i];
        let ghost prior = issued@;
        let ghost previous_frontier = frontier;
        if attempt.registry_checked && attempt.observed_namespace == namespace
            && attempt.observed_sequence == frontier
        {
            if let Some((_, next)) = next_mount_watermark(namespace, frontier) {
                frontier = next;
                if let Some((selected_namespace, sequence)) = accept_mount_watermark(namespace, next, attempt.deliver) {
                    let id = mount_namespaced_uuid(sequence, selected_namespace);
                    issued.push((sequence, id));
                    assert forall|k: int| 0 <= k < issued@.len() implies {
                        let (seq, wire) = #[trigger] issued@[k];
                        &&& recovered < seq <= frontier
                        &&& (wire & 0x3fff_ffff_ffff_ffff) | (((wire >> 64) & 3) << 62) == seq as u128
                        &&& (((wire >> 80) << 10) | ((wire >> 66) & 0x3ff)) == namespace as u128
                    } by {
                        if k < prior.len() { assert(issued@[k] == prior[k]); }
                    }
                    assert forall|j: int, k: int| 0 <= j < k < issued@.len() implies
                        (#[trigger] issued@[j]).0 < (#[trigger] issued@[k]).0 by {
                        assert(issued@[j] == prior[j]);
                        if k < prior.len() { assert(issued@[k] == prior[k]); }
                        else { assert(prior[j].0 <= previous_frontier); }
                    }
                }
            }
        }
        proof {
            reveal_with_fuel(reservation_frontier, 2);
            reveal_with_fuel(reservation_receipts, 2);
            assert(frontier == reservation_frontier(attempts@, i as nat + 1, namespace, recovered));
            assert(issued@.map(|_, item: (u64, u128)| item.0) =~=
                reservation_receipts(attempts@, i as nat + 1, namespace, recovered));
        }
        i += 1;
    }
    (frontier, issued)
}

/// Replay two boots using their own checked reservation attempts. A boot
/// that supplies a missing, malformed, foreign or regressed durable row
/// is refused by the same decoder used for live reservations.
fn replay_post_restart_reservations(
    namespace: u64, initial: u64, first_attempts: &[ReservationAttempt],
    recovered_row: Option<&[u8]>, later_attempts: &[ReservationAttempt],
) -> (out: Option<(Vec<(u64, u128)>, Vec<(u64, u128)>)>)
    requires namespace < (1u64 << 58),
    ensures
        out.is_some() == match recovered_row {
            Some(row) => match decoded_mount_watermark(row@) {
                Some((owner, recovered)) => owner == namespace
                    && reservation_frontier(first_attempts@, first_attempts@.len(), namespace, initial) <= recovered,
                None => false,
            },
            None => false,
        },
        out matches Some((first, later)) ==> forall|i: int, j: int|
            0 <= i < first@.len() && 0 <= j < later@.len()
            ==> (#[trigger] first@[i]).0 < (#[trigger] later@[j]).0
                && first@[i].1 != later@[j].1,
{
    let (committed, first) = replay_reservations(namespace, initial, first_attempts);
    let Ok(Some((owner, recovered))) =
        crate::mount_watermark_codec::read_mount_watermark_row(recovered_row)
    else { return None; };
    if owner != namespace { return None; }
    if recovered < committed { return None; }
    let (later_committed, later) = replay_reservations(namespace, recovered, later_attempts);
    proof {
        let histories = seq![first@, later@];
        let frontiers = seq![initial, recovered];
        let highs = seq![committed, later_committed];
        assert forall|boot: int| 0 <= boot < histories.len()
            implies delivered_after(#[trigger] histories[boot], namespace, frontiers[boot], highs[boot]) by {
            assert(boot == 0 || boot == 1);
        }
        assert forall|boot: int| 0 <= boot < frontiers.len()
            implies #[trigger] frontiers[boot] <= highs[boot] by {
            assert(boot == 0 || boot == 1);
        }
        assert forall|boot: int| 0 <= boot + 1 < frontiers.len() && 0 <= boot
            implies #[trigger] highs[boot] <= frontiers[boot + 1] by {
            assert(boot == 0);
        }
        assert forall|i: int, j: int| 0 <= i < first@.len() && 0 <= j < later@.len()
            implies (#[trigger] first@[i]).0 < (#[trigger] later@[j]).0
                && first@[i].1 != later@[j].1 by {
            mount_receipts_remain_distinct_across_recovery(histories, frontiers, highs, namespace, 0, 1, i, j);
        }
    }
    Some((first, later))
}

/// Replay from the System watermark selected by the exact acknowledged
/// journal frame and the retained arena.
#[verifier::spinoff_prover]
fn replay_reservations_from_retained_watermark<P: Ord, D, C, H, Load, W>(
    namespace: u64, initial: u64, first_attempts: &[ReservationAttempt],
    recovered: &crate::hosted_recovered_roots::Loaded<P>,
    graph: &crate::hosted_kv_root_publication::Graph<P>, system: &P, load: Load,
    scheme: crate::root_wire::Scheme,
    ack: crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation, W>>,
    frame: crate::ArenaLocation, limit: u64,
    Ghost(journal): Ghost<Seq<u8>>,
    Ghost(decode): Ghost<D>, Ghost(recode): Ghost<C>, Ghost(hash): Ghost<H>,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, crate::ArenaLocation>>,
    predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals, version: crate::ObjectFormatVersion,
    Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>, Ghost(expected): Ghost<Seq<u8>>,
    later_attempts: &[ReservationAttempt],
) -> (out: Result<Option<(Vec<(u64, u128)>, Vec<(u64, u128)>)>, ()>)
    where D: Fn(&[u8]) -> Option<P>, C: Fn(&P) -> Vec<u8>,
        H: Fn([u8; 8], u64, &[u8]) -> [u8; 32],
        Load: Fn(&P, ObjectId) -> Result<std::sync::Arc<crate::ObjectRecord>, ()> + Copy,
    requires
        recovered.journal@ matches Some((_, bytes)) && bytes == journal,
        crate::hosted_journal_scan::recovered(
            recovered.history@, journal, recovered.end, limit, scheme, decode, recode, hash),
        ack.binding().1 == Some(crate::group_receipt::Publication::Journal(frame)),
        recovered.history@[*system] == (ack.binding().0.binding().0, frame.offset),
        frame.offset as int + 52 + frame.payload_len <= journal.len(),
        journal.subrange(frame.offset as int, frame.offset as int + 52)
            == crate::arena_frame::header_bytes(crate::arena_frame::ROOT_MAGIC,
                crate::arena_frame::FRAME_VERSION, frame.payload_len, frame.checksum),
        crate::hosted_recovered_roots::retained(recovered, image, index, scheme),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        recovered.history@.contains_key(*system),
        graph.selected.binding().2 == recovered.history@[*system].0,
        graph.records@.dom().subset_of(recovered.records@.dom()),
        forall|id: ObjectId| #[trigger] graph.records@.contains_key(id)
            ==> recovered.records@[id] == graph.records@[id],
        graph.links(*system, graph.selected.binding().1, graph.records@[graph.component], version),
        forall|id: ObjectId| #[trigger] load.requires((system, id)),
        forall|id: ObjectId, record: std::sync::Arc<crate::ObjectRecord>|
            graph.records@.contains_key(id) && #[trigger] load.ensures((system, id), Ok(record))
                ==> crate::hosted_journal_history::media_record(image, (id, index[id]), scheme, *record),
        namespace < (1u64 << 58),
        crate::delta_writer::encodes(graph.records@[graph.component], version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1,
        rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@ == expected && expected.len() == 16,
    ensures
        out.is_ok() ==> crate::frame_scan::authentic(
            journal, frame.offset,
            journal.subrange(frame.offset as int + 52, frame.offset as int + 52 + frame.payload_len),
            crate::arena_frame::ROOT_MAGIC,
            crate::arena_frame::FRAME_VERSION, limit, hash)
            && frame.offset as int + 52 + frame.payload_len <= recovered.end,
        out.is_ok() ==> out.ok().unwrap().is_some() == match decoded_mount_watermark(expected) {
            Some((owner, recovered)) => owner == namespace
                && reservation_frontier(first_attempts@, first_attempts@.len(), namespace, initial) <= recovered,
            None => false,
        },
        out matches Ok(Some((first, later))) ==> forall|i: int, j: int|
            0 <= i < first@.len() && 0 <= j < later@.len()
            ==> (#[trigger] first@[i]).0 < (#[trigger] later@[j]).0
                && first@[i].1 != later@[j].1,
{
    proof {
        let start = frame.offset as int;
        let header_end = start + 52;
        let end = header_end + frame.payload_len;
        let journal_body = journal.subrange(header_end, end);
        assert(journal_body.len() == frame.payload_len);
        assert(journal.subrange(start, end)
            =~= journal.subrange(start, header_end) + journal_body);
        crate::hosted_recovered_roots::acknowledged_owner_frame(
            recovered.history@, journal, recovered.end, limit, scheme,
            decode, recode, hash, *system, ack, frame, journal_body,
        );
    }
    let bytes = crate::hosted_kv_root_publication::read_watermark_row_from_retained_arena(
        recovered, graph, system, load, predecessor, totals, version, scheme,
        Ghost(image), Ghost(index), Ghost(rows), Ghost(expected),
    )?;
    Ok(replay_post_restart_reservations(
        namespace, initial, first_attempts, Some(bytes.as_slice()), later_attempts,
    ))
}

/// Publish only an ID backed by a successful full-row reservation. For the
/// old namespace, recovery bounds the retired sequence. A fresh namespace
/// excludes that ID independently of its starting sequence.
pub(super) fn reserve_and_publish_after_recovery<E, Commit>(
    live: &mut HashMap<u128, u64>, retired: u128, retired_namespace: u64, retired_sequence: u64,
    namespace: u64, sequence: u64, allocation: u64, pending: bool,
    checked_registry: Result<(), E>, exhausted: E, commit: Commit,
) -> (out: Result<Option<u128>, E>)
    where Commit: FnOnce(Vec<u8>, Vec<u8>) -> Result<bool, E>,
    requires
        hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        namespace < (1u64 << 58),
        (retired >> 76) & 0xf == 8 && namespace == retired_namespace ==> retired_sequence <= sequence,
        (((retired >> 80) << 10) | ((retired >> 66) & 0x3ff)) == retired_namespace as u128,
        ((retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)) == retired_sequence as u128,
        forall|expected: Vec<u8>, replacement: Vec<u8>|
            decoded_mount_watermark(expected@) == Some((namespace, sequence))
            && decoded_mount_watermark(replacement@) == Some((namespace, (sequence + 1) as u64))
            ==> #[trigger] commit.requires((expected, replacement)),
    ensures
        hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        checked_registry matches Err(error) ==> out == Err(error),
        match out {
            Ok(Some(id)) => id != retired && final(live)@ == old(live)@.insert(id, allocation)
                && (((id >> 80) << 10) | ((id >> 66) & 0x3ff)) == namespace as u128
                && ((id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62)) == (sequence + 1) as u128
                && (exists|expected: Vec<u8>, replacement: Vec<u8>|
                    #[trigger] commit.ensures((expected, replacement), Ok(true))
                    && decoded_mount_watermark(expected@) == Some((namespace, sequence))
                    && decoded_mount_watermark(replacement@) == Some((namespace, (sequence + 1) as u64))),
            _ => final(live)@ == old(live)@,
        },
{
    checked_registry?;
    let reserved = crate::hosted_mount_generation::reserve_from_native_watermark_rows(
        namespace, sequence, exhausted, commit,
    )?;
    let Some(issued) = reserved else { return Ok(None); };
    assert(issued != retired) by {
        if issued == retired {
            assert(namespace == retired_namespace);
            assert(retired_sequence <= sequence);
            assert(retired_sequence as u128 == (sequence + 1) as u128);
        }
    }
    if publish_mount_without_reviving_retired_id(live, retired, issued, allocation, pending) {
        Ok(Some(issued))
    } else {
        Ok(None)
    }
}

// ID issuance supplies inequality with the retired full-width UUID.
fn publish_mount_without_reviving_retired_id(
    live: &mut HashMap<u128, u64>, retired: u128, issued: u128,
    allocation: u64, pending: bool,
) -> (published: bool)
    requires
        hash_map_inv(old(live)),
        !old(live)@.contains_key(retired),
        issued != retired,
    ensures
        hash_map_inv(final(live)),
        !final(live)@.contains_key(retired),
        published == (!pending && !old(live)@.contains_key(issued)),
        final(live)@ == if published {
            old(live)@.insert(issued, allocation)
        } else { old(live)@ },
{
    let available = crate::mount_reservation::mount_id_available(
        &issued, pending,
        |key: &u128| -> (present: bool)
            requires *key == issued,
            ensures present == live@.contains_key(issued),
        { live.contains_key(key) },
    );
    if available {
        crate::mount_reservation::publish_live_row(
            live, &issued, &allocation,
            |table: &mut HashMap<u128, u64>, key: &u128, lease: &u64|
                requires hash_map_inv(old(table)), *key == issued, *lease == allocation,
                ensures hash_map_inv(final(table)), final(table)@ == old(table)@.insert(*key, *lease),
            {
                let _ = table.insert(*key, *lease);
            },
        );
    }
    available
}

// Each successful post-restart reservation is beyond the recovered watermark.
// Publication can skip a candidate without reviving a retired identifier.
pub(super) fn publish_mount_history_without_reviving_retired_id(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)],
)
    requires
        hash_map_inv(old(live)),
        !old(live)@.contains_key(retired),
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
{
    let mut i = 0usize;
    while i < admissions.len()
        invariant
            i <= admissions.len(), hash_map_inv(live), !live@.contains_key(retired),
            retired_sequence <= recovered,
            (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
                == retired_sequence as u128,
            forall|index: int| 0 <= index < admissions.len() ==>
                recovered < admissions@[index].0
                && ((admissions@[index].1 & 0x3fff_ffff_ffff_ffff)
                    | (((admissions@[index].1 >> 64) & 3) << 62)) == admissions@[index].0 as u128,
        decreases admissions.len() - i,
    {
        let (next, issued, allocation, pending) = admissions[i];
        publish_after_recovering_mount_sequence(
            live, retired, retired_sequence, recovered, next, issued, allocation, pending,
        );
        i += 1;
    }
}

// Use the live-table lookup and management selectors after arbitrary
// replacement publications beyond the recovered mount watermark.
pub(super) fn cold_mount_publications_refuse_retired_management(
    retired: u128, retired_sequence: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)],
    missing: String, revoke_missing: String, stale: String,
) -> (out: (Result<u64, String>, Result<u64, String>))
    requires
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out == (Err(missing), Err(revoke_missing)),
{
    let mut live = HashMap::<u128, u64>::new();
    publish_mount_history_without_reviving_retired_id(
        &mut live, retired, retired_sequence, recovered, admissions,
    );
    let selected = crate::storage_lease_requester::resolve_from_live_table(
        &live, &retired,
        |table: &HashMap<u128, u64>, id: &u128| -> (lease: Option<u64>)
            requires hash_map_inv(table), !table@.contains_key(*id),
            ensures lease.is_none(),
        { table.get(id).copied() },
        |_: u64| -> (result: Result<u64, String>) requires false { Ok(0) },
    );
    crate::hosted_mount_admission::refuse_missing_mount_management(
        selected, missing, revoke_missing, stale,
    )
}

pub(super) open spec fn restart_row_bytes(row: Result<Option<Vec<u8>>, String>) -> Result<Option<Seq<u8>>, String> {
    match row {
        Err(error) => Err(error),
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => Ok(Some(bytes@)),
    }
}

pub(super) open spec fn restart_lookup_outcome(
    row: Result<Option<Seq<u8>>, String>, namespace: u64, recovered: u64,
    missing_row: String, malformed_row: String, inconsistent_row: String,
    missing: String, revoke_missing: String,
) -> Result<(Result<u64, String>, Result<u64, String>), String> {
    match row {
        Err(error) => Err(error),
        Ok(None) => Err(missing_row),
        Ok(Some(bytes)) => match decoded_mount_watermark(bytes) {
            None => Err(malformed_row),
            Some((ns, seq)) => if ns == namespace && seq == recovered {
                Ok((Err(missing), Err(revoke_missing)))
            } else {
                Err(inconsistent_row)
            },
        },
    }
}

#[verifier::opaque]
pub(super) open spec fn recovered_management_result(
    roots: &crate::hosted_recovered_roots::Loaded<u64>, system: u64, recovered_root: crate::RootState,
    index: Map<crate::ObjectId, crate::ArenaLocation>, version: crate::ObjectFormatVersion,
    chunked: crate::ObjectFormatVersion, maximum: u32, namespace: u64, recovered: u64,
    out: Result<(Result<u64, String>, Result<u64, String>), String>, missing: String, revoke_missing: String,
) -> bool {
        &&& (roots.history@.get(system) matches Some(entry) && entry.0 == recovered_root)
        &&& exists|state: crate::ObjectId, component: crate::ObjectId, chain: crate::delta_chain::Chain, end: Option<crate::ObjectId>, overlay: crate::overlay::OverlayMap,
            bytes: Vec<u8>|
            #[trigger] crate::hosted_mount_cold_header::retained_projection_chain(roots,version,crate::composite_validation::refusal,chain,end)
            && #[trigger] index.contains_key(component)
            && (crate::header_graph::state_edge(roots.records@[recovered_root.commit]) matches Some(edge)
                && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns))
            && (#[trigger] crate::header_graph::kv_edge(roots.records@[state]) matches Some(edge)
                && edge.fields() == (b"kv"@,component,crate::ReferenceKind::Owns))
            && (if chain.newest_first@.len() > 0 {
                chain.newest_first@[0].object == component
            } else { end == Some(component) })
            && overlay.ordered_snapshot()
            && #[trigger] overlay.presence(crate::hosted_mount_generation::mount_watermark_address()) ==
                crate::projection_recovery::after_chain(chain.newest_first@,chain.newest_first@.len() as nat,
                    crate::hosted_mount_generation::mount_watermark_address())
            && #[trigger] decoded_mount_watermark(bytes@) == Some((namespace,recovered))
            && (match overlay.value_at(crate::hosted_mount_generation::mount_watermark_address()) {
                Some(Some(value)) => bytes@ == value@,
                Some(None) => false,
                None => chain.tree.is_some()
                    && crate::hosted_mount_cold_header::retained_checkpoint_value(roots,
                        crate::hosted_mount_generation::mount_watermark_address(),version,chunked,crate::composite_validation::check,maximum,bytes),
            })
            && out == Ok((Err(missing),Err(revoke_missing)))
}

// Carry the exact identity from checked retirement into the cold
// registry, including the first management requests after publication.
#[verifier::rlimit(45)]
fn retirement_receipt_binds_cold_management_lookup<M,H,I>(
    callbacks: &crate::runtime_work_state::State, connections: &crate::runtime_work_state::State,
    callback_matches: bool, connection_matches: bool, endpoint_matches: bool,
    id: u128, lease: u64, listener: u64, exit: &Result<(), ()>, current: Option<u64>,
    drain_error: String, replaced: String, cleanup: Result<(), String>,
    removed: bool, absent: bool, removal_error: String,
    retired_sequence: u64, namespace: u64, recovered: u64,
    roots: &crate::hosted_recovered_roots::Loaded<u64>, system: u64,
    recovered_root: crate::RootState, missing_root: String, version: crate::ObjectFormatVersion, malformed_header: String, replay_error: String,
    chunked: crate::ObjectFormatVersion, file_version: crate::ObjectFormatVersion, maximum: u32,
    checkpoint_error: String,
    reader: &crate::read_admission::Reader<M>,
    index: &std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    format: crate::indexed_frame::Format, hash: H, identify: I,
    missing_row: String, malformed_row: String, inconsistent_row: String,
    admissions: &[(u64, u128, u64, bool)],
    missing: String, revoke_missing: String, stale: String,
) -> (out: Result<(Result<u64, String>, Result<u64, String>), String>)
    where M: crate::positional_read::Media,
        H: Fn([u8;8],u64,&[u8]) -> [u8;32] + Copy,
        I: Fn(&crate::ObjectRecord) -> [u8;32] + Copy,
    requires
        crate::hosted_recovered_roots::retained(roots,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        roots.history@.contains_key(system) ==> roots.history@[system].0 == recovered_root,
        retired_sequence <= recovered,
        (id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62) == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out.is_ok() ==> {
        &&& callbacks.parts() == (true, 0usize)
        &&& connections.parts() == (true, 0usize)
        &&& callback_matches && connection_matches && endpoint_matches
        &&& !exit.is_ok() && listener == lease
        &&& match current {
            None => true,
            Some(allocation) => allocation == lease && cleanup.is_ok() && removed && absent,
        }
        &&& recovered_management_result(
            roots,system,recovered_root,index@,version,chunked,maximum,namespace,recovered,out,missing,revoke_missing,
        )
    },
{
    hide(crate::hosted_mount_cold_header::retained_projection_chain);
    hide(crate::composite_validation::canonical);
    hide(crate::hosted_mount_cold_header::retained_checkpoint_value);
    hide(crate::hosted_mount_cold_header::retained_checkpoint_bytes);
    hide(crate::hosted_mount_cold_header::retained_chunk_bytes);
    let retired = crate::hosted_runtime_work::native_mount_revocation_receipt(
        callbacks, connections, callback_matches, connection_matches, endpoint_matches,
        id, lease, listener, exit, current, drain_error, replaced, cleanup,
        removed, absent, removal_error,
    );
    let receipt = crate::mount_shutdown::MountRevocation::from_retirement(retired)?;
    assert(callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize));
    assert(callback_matches && connection_matches && endpoint_matches && !exit.is_ok() && listener == lease);
    assert(match current {
        None => true,
        Some(allocation) => allocation == lease && cleanup.is_ok() && removed && absent,
    });
    let retired = receipt.mount_id();
    assert(retired == id);
    recovered_management_lookup(
        retired, retired_sequence, namespace, recovered, roots, system, recovered_root,
        missing_root, version, malformed_header, replay_error, chunked, file_version, maximum,
        checkpoint_error, reader, index, format, hash, identify, missing_row, malformed_row, inconsistent_row,
        admissions, missing, revoke_missing, stale,
    )
}

// Verify recovered lookup independently of the checked retirement receipt.
#[verifier::rlimit(45)]
fn recovered_management_lookup<M,H,I>(
    retired: u128,
    retired_sequence: u64, namespace: u64, recovered: u64,
    roots: &crate::hosted_recovered_roots::Loaded<u64>, system: u64,
    recovered_root: crate::RootState, missing_root: String, version: crate::ObjectFormatVersion, malformed_header: String, replay_error: String,
    chunked: crate::ObjectFormatVersion, file_version: crate::ObjectFormatVersion, maximum: u32,
    checkpoint_error: String,
    reader: &crate::read_admission::Reader<M>,
    index: &std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    format: crate::indexed_frame::Format, hash: H, identify: I,
    missing_row: String, malformed_row: String, inconsistent_row: String,
    admissions: &[(u64, u128, u64, bool)],
    missing: String, revoke_missing: String, stale: String,
) -> (out: Result<(Result<u64, String>, Result<u64, String>), String>)
    where M: crate::positional_read::Media,
        H: Fn([u8;8],u64,&[u8]) -> [u8;32] + Copy,
        I: Fn(&crate::ObjectRecord) -> [u8;32] + Copy,
    requires
        crate::hosted_recovered_roots::retained(roots,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        roots.history@.contains_key(system) ==> roots.history@[system].0 == recovered_root,
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out.is_ok() ==> {
        &&& recovered_management_result(
            roots,system,recovered_root,index@,version,chunked,maximum,namespace,recovered,out,missing,revoke_missing,
        )
    },
{
    hide(crate::hosted_mount_cold_header::retained_projection_chain);
    hide(crate::composite_validation::canonical);
    hide(crate::hosted_mount_cold_header::retained_checkpoint_value);
    hide(crate::hosted_mount_cold_header::retained_checkpoint_bytes);
    hide(crate::hosted_mount_cold_header::retained_chunk_bytes);
    let selected_root = *roots.roots.get(&system).ok_or_else(|| missing_root.clone())?;
    assert(selected_root == recovered_root);
    let (state, component) =
        read_indexed_mount_component(roots,&system,selected_root,version,reader,index,format,hash,identify)
            .map_err(|_| malformed_header.clone())?;
    proof {
        crate::hosted_recovered_roots::retained_system_kv_chain(
            roots, reader.file.image(), index@, format.scheme, system, state, component,
        );
    }
    let (namespace_bytes, key_bytes) = crate::mount_watermark_codec::mount_watermark_location();
    let key = crate::encoding::composite(namespace_bytes, key_bytes);
    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());
    let (chain,Ghost(end)) =
        walk_indexed_mount_projection(roots,&system,component,version,crate::composite_validation::refusal,
            malformed_header,reader,index,format,hash,identify)?;
    let load = |id: crate::ObjectId| -> (out: Result<std::sync::Arc<crate::ObjectRecord>, ()>)
        requires crate::hosted_recovered_roots::retained(roots,reader.file.image(),index@,format.scheme),
            vstd::std_specs::btree::btree_map_inv(index),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        ensures out matches Ok(record) ==> roots.records@.contains_key(id)
            && record.same_contents(&roots.records@[id]),
    {
        read_indexed_mount_record(roots,&system,id,reader,index,format,hash,identify)
    };
    let chunk = |_: crate::ObjectId, length: u64, record: &crate::ObjectRecord|
        -> (out: Result<Vec<u8>, ()>)
        requires vstd::std_specs::btree::btree_map_inv(&roots.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id: crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id: crate::ObjectId,record: std::sync::Arc<crate::ObjectRecord>|
                #[trigger] load.ensures((id,),Ok(record)) ==> roots.records@.contains_key(id)
                    && record.same_contents(&roots.records@[id]),
        ensures out matches Ok(bytes) ==>
            crate::hosted_mount_cold_header::retained_chunk_bytes(roots,record,length,maximum,bytes),
    {
        crate::hosted_mount_cold_header::read_retained_chunked_value(roots,record,length,maximum,file_version,load)
    };
    let replayed = replay_cold_mount_projection(
        &system, component, chain, roots, version, chunked, crate::composite_validation::check, chunk, load,
    );
    let (projection, _) = retain_replayed_projection(replayed, replay_error)?;
    let captured = capture_replayed_mount_header(selected_root, component, &projection);
    let point = read_captured_cold_mount_watermark(
        system, &captured, key.as_slice(), roots, version, chunked, crate::composite_validation::check,
        chunk, load, checkpoint_error, missing_root.clone(),
    );
    assert(point matches Ok((root,_)) ==> root == Some(recovered_root));
    let result = crate::hosted_mount_boot_recovery::cold_lookup_from_projected_row(
        point, recovered_root, missing_root, retired, retired_sequence, namespace, recovered, admissions,
        missing_row, malformed_row, inconsistent_row, missing, revoke_missing, stale,
    );
    proof {
        if result.is_ok() {
            reveal(recovered_management_result);
            assert(point matches Ok((_,Some(bytes))) && decoded_mount_watermark(bytes@) == Some((namespace,recovered)));
            let bytes = point->Ok_0.1->Some_0;
            if projection.overlay.value_at(key@).is_none() {
                crate::hosted_mount_cold_header::forget_chunk_adapter(
                    roots,key@,version,chunked,crate::composite_validation::check,chunk,maximum,bytes,
                );
            }
            assert(crate::hosted_mount_cold_header::retained_projection_chain(roots,version,crate::composite_validation::refusal,chain,end));
            assert(projection.overlay.presence(key@) ==
                crate::projection_recovery::after_chain(chain.newest_first@,chain.newest_first@.len() as nat,key@));
        }
    }
    result
}

// A recovered allocator advances past the retired sequence on every
// successful issue. Keep the full UUID when intersecting with the live map.
fn publish_after_recovering_mount_sequence(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64,
    recovered: u64, next: u64, issued: u128, allocation: u64, pending: bool,
) -> (published: bool)
    requires
        hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= recovered, recovered < next,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        (issued & 0x3fff_ffff_ffff_ffff) | (((issued >> 64) & 3) << 62)
            == next as u128,
    ensures
        hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        published == (!pending && !old(live)@.contains_key(issued)),
        published ==> issued != retired && final(live)@.contains_key(issued)
            && final(live)@[issued] == allocation,
{
    assert(issued != retired);
    publish_mount_without_reviving_retired_id(live, retired, issued, allocation, pending)
}


/// A cold registry cannot revive the retired ID, and an old credential
/// submitted to a selected replacement has no accepted operation.
/// The digest projections describe the concrete listener and request.
fn cold_mount_history_refuses_previous_callback(
    retired: u128, retired_sequence: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)], replacement: u128,
    installed_digest: [u8; 32], previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
) -> (result: Option<crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>>)
    requires
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
        installed_digest@ != previous_digest@,
    ensures
        replacement == retired ==> result.is_none(),
        result matches Some(admission) ==> admission is Unauthorized,
{
    let mut live = HashMap::<u128, u64>::new();
    publish_mount_history_without_reviving_retired_id(
        &mut live, retired, retired_sequence, recovered, admissions,
    );
    let allocation = *live.get(&replacement)?;
    let (_, admission) = crate::lease_model::previous_credential_cannot_enter_fresh_listener(
        (), allocation, operation, true, true, &installed_digest,
        &previous_digest, previous_digest,
        |supplied: &[u8; 32]| -> (digest: [u8; 32])
            requires *supplied == previous_digest,
            ensures digest == previous_digest,
        { *supplied },
        |expected: &[u8; 32], actual: &[u8; 32]| -> (equal: bool)
            ensures equal == (expected@ == actual@),
        {
            if expected.as_slice() != actual.as_slice() { return false; }
            assert(expected@ =~= actual@);
            true
        },
    );
    Some(admission)
}


/// Exhibit both outcomes on the same replacement after a fresh reservation.
fn cold_mount_replacement_accepts_its_own_callback(
    retired: u128, retired_sequence: u64, recovered: u64, next: u64,
    issued: u128, allocation: u64, own_digest: [u8; 32], previous_digest: [u8; 32],
    old_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    own_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
) -> (result: (
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
))
    requires
        retired_sequence <= recovered < next,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        (issued & 0x3fff_ffff_ffff_ffff) | (((issued >> 64) & 3) << 62)
            == next as u128,
        own_digest@ != previous_digest@,
    ensures
        result.0 is Unauthorized,
        result.1 matches crate::storage_callback::Admission::Accepted(grant)
            && grant.binding().0 == allocation,
{
    let mut table = HashMap::<u128, u64>::new();
    let published = publish_after_recovering_mount_sequence(
        &mut table, retired, retired_sequence, recovered, next, issued, allocation, false,
    );
    assert(published);
    let selected = *table.get(&issued).unwrap();
    let (_, old) = crate::lease_model::previous_credential_cannot_enter_fresh_listener(
        (), selected, old_operation, true, true, &own_digest, &previous_digest, previous_digest,
        |supplied: &[u8; 32]| -> (digest: [u8; 32])
            requires *supplied == previous_digest,
            ensures digest == previous_digest,
        { *supplied },
        |expected: &[u8; 32], actual: &[u8; 32]| -> (equal: bool)
            ensures equal == (expected@ == actual@),
        {
            if expected.as_slice() != actual.as_slice() { return false; }
            assert(expected@ =~= actual@);
            true
        },
    );
    let authenticated = crate::storage_callback::authenticates_live_lease(
        true,
        || -> (accepted: bool) ensures accepted {
            crate::storage_callback::compare_credential(
                &own_digest, &own_digest,
                |supplied: &[u8; 32]| -> (digest: [u8; 32])
                    requires *supplied == own_digest,
                    ensures digest == own_digest,
                { *supplied },
                |expected: &[u8; 32], actual: &[u8; 32]| -> (equal: bool)
                    requires expected@ == actual@,
                    ensures equal,
                {
                    let expected_bytes = expected.as_slice();
                    let actual_bytes = actual.as_slice();
                    assert(expected_bytes@ =~= actual_bytes@);
                    expected_bytes == actual_bytes
                },
            )
        },
    );
    let (_, own) = crate::storage_callback::admit_request(
        (), selected, true, authenticated, true, own_operation,
    );
    (old, own)
}


/// Carry both generation-specific endpoint names with their callback outcomes.
fn cold_fskit_replacement_preserves_endpoint_and_callback_separation(
    retired_sequence: u64, recovered: u64, next: u64, namespace: u64,
    allocation: u64, own_digest: [u8; 32], previous_digest: [u8; 32],
    old_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    own_operation: crate::storage_filesystem::StorageFilesystemOperationV1,
) -> (result: (
    Vec<u8>, Vec<u8>,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
    crate::storage_callback::Admission<u64, crate::storage_filesystem::StorageFilesystemOperationV1>,
))
    requires retired_sequence <= recovered < next, namespace < (1u64 << 58),
        own_digest@ != previous_digest@,
    ensures result.0@ != result.1@,
        result.0@.len() == 26, result.1@.len() == 26,
        result.2 is Unauthorized,
        result.3 matches crate::storage_callback::Admission::Accepted(grant)
            && grant.binding().0 == allocation,
{
    let retired = crate::mount_watermark_codec::mount_namespaced_uuid(retired_sequence, namespace);
    let replacement = crate::mount_watermark_codec::mount_namespaced_uuid(next, namespace);
    assert(retired != replacement);
    let (old_name, new_name) =
        crate::hosted_mount_generation::mount_endpoint_restart::fskit_durable_recovered_filename_pair(
            retired, replacement,
        );
    let (old, own) = cold_mount_replacement_accepts_its_own_callback(
        retired, retired_sequence, recovered, next, replacement, allocation,
        own_digest, previous_digest, old_operation, own_operation,
    );
    (old_name, new_name, old, own)
}


}
