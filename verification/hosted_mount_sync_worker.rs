//! Administrative mount sync across queued cancellation and revocation.
use crate::hosted_runtime_work::{
    cancelled_mount_waiter_keeps_queued_admission, finish_admitted_mount_effect,
};
use crate::runtime_work_state::State;
use vstd::prelude::*;
use crate::hosted_mount_admission::hosted_mount_registry_history::reply_delivery as sync_reply_delivery;

verus! {

// A successful receipt requires the flush of the selected backing's store.
fn mount_sync_receipt_requires_retained_store(
    id: u64, lease: &u64, target: u64, store: Option<&u64>, flushed: Result<(), u8>,
) -> (receipt: Result<u64, u8>)
    ensures receipt == match store {
        Some(_) => match flushed { Ok(()) => Ok(id), Err(error) => Err(error) },
        None => Err(0),
    },
{
    crate::worker::sync_selected(id, lease, target, store,
        |actual_target: u64, actual_store: Option<&u64>| -> (out: Result<(), u8>)
            requires actual_target == target, actual_store == store,
            ensures out == if store.is_some() { flushed } else { Err(0) },
        {
            crate::worker::flush_retained_store(actual_store, actual_target,
                || -> (error: u8) ensures error == 0 { 0 },
                |retained: &u64, selected: u64| -> (out: Result<(), u8>)
                    requires Some(retained) == store, selected == target,
                    ensures out == flushed,
                { flushed },
            )
        },
        |_| (),
    )
}

// Before the mutation lock completes, the caller still owns the callback
// permit. Sealing can observe that permit, and cancellation releases it.
fn cancel_mount_sync_while_waiting_for_lock<Notify: FnOnce()>(
    state: &mut State, peers: usize, notify: Notify,
) -> (drained: bool)
    requires
        old(state).parts() == (false, peers),
        peers < usize::MAX,
        peers == 0 ==> notify.requires(()),
    ensures
        final(state).parts() == (true, peers),
        drained == (peers == 0),
        peers == 0 ==> notify.ensures((), ()),
{
    let callback = state.admit_permit(|| -> (live: bool) ensures live { true }, || ());
    assert(callback.is_some());
    state.close();
    let before_cancellation = state.observe_drain();
    assert(before_cancellation.is_none());
    let released = state.release_and_notify(notify);
    assert(released.is_some());
    state.observe_drain().is_some()
}

// A failed post-lock handoff produces no scheduler work. Once revocation
// seals the gate, only the rejected request's release can remove its count.
fn reject_mount_sync_after_lock<Notify: FnOnce()>(
    state: &mut State, peers: usize, live: bool, retained: bool, notify: Notify,
) -> (result: (u8, bool))
    requires
        old(state).parts().0,
        old(state).parts().1 as int == peers as int + 1,
        peers < usize::MAX,
        !live || !retained,
        peers == 0 ==> notify.requires(()),
    ensures
        result == (if live { 2u8 } else { 1u8 }, peers == 0),
        final(state).parts() == (true, peers),
        peers == 0 ==> notify.ensures((), ()),
{
    let work = crate::worker::Queued::prepare_sync(((), ()), live, retained, 1u8, 2u8);
    let Err(error) = work else { proof { assert(false); } return (0, false); };
    let before_release = state.observe_drain();
    assert(before_release.is_none());
    let released = state.release_and_notify(notify);
    assert(released.is_some());
    (error, state.observe_drain().is_some())
}

// Revocation observes a counted sync before lock handoff. Both cancelling
// that waiter and resuming it after sealing release only its admission.
fn revoke_mount_sync_before_handoff(
    id: u64, allocation: u64, cancel: bool, peer: bool, connection: bool,
    current: Option<u64>, cleanup: Result<(), String>, removed: bool, absent: bool,
)
    -> (observed: (bool, Result<u64, String>))
    ensures observed.0 == (!peer && !connection),
        observed.1.is_ok() == match current {
            None => true,
            Some(other) => other == allocation && cleanup.is_ok() && removed && absent,
        },
        observed.1.is_ok() ==> observed.1 == Ok(id),
{
    let mut callbacks = State::new();
    let mut connections = State::new();
    if connection {
        let admitted = connections.admit();
        assert(admitted);
    }
    connections.close();
    let peers = if peer { 1usize } else { 0usize };
    if peer {
        let admitted = callbacks.admit();
        assert(admitted);
    }
    let drained = if cancel {
        cancel_mount_sync_while_waiting_for_lock(&mut callbacks, peers, || ())
    } else {
        let admitted = callbacks.admit();
        assert(admitted);
        callbacks.close();
        let (error, drained) =
            reject_mount_sync_after_lock(&mut callbacks, peers, false, true, || ());
        assert(error == 1);
        drained
    };
    let receipt = crate::hosted_runtime_work::native_mount_revocation_receipt(
        &callbacks, &connections, true, true, true, id, allocation, allocation,
        &Err::<(), ()>(()), Some(allocation),
        String::new(), String::new(), Ok(()), true, true, String::new(),
    );
    assert(receipt.is_ok() == (!peer && !connection));
    if peer {
        let released = callbacks.release_and_notify(|| ());
        assert(released.is_some());
    }
    if connection {
        let released = connections.release_and_notify(|| ());
        assert(released.is_some());
    }
    let receipt = crate::hosted_runtime_work::native_mount_revocation_receipt(
        &callbacks, &connections, true, true, true, id, allocation, allocation,
        &Err::<(), ()>(()), current,
        String::new(), String::new(), cleanup, removed, absent, String::new(),
    );
    (drained && !connection, receipt)
}

// The checked post-lock constructor and worker boundary preserve exactly
// the resources chosen for the platform scheduler.
fn run_prepared_mount_sync<P, C, R, Run>(payload: P, callback: C, run: Run)
    -> (out: Option<R>)
    where Run: FnOnce(P, &C) -> R,
    requires run.requires((payload, &callback)),
    ensures out matches Some(result) && run.ensures((payload, &callback), result),
{
    let work = crate::worker::Queued::prepare_sync((payload, callback), true, true, (), ()).ok()?;
    let ghost admitted = work;
    let scheduled = work.submit(
        |selected: crate::worker::Queued<P, C>| -> (scheduled: crate::worker::Queued<P, C>)
            ensures scheduled == selected
        { selected },
    );
    assert(scheduled == admitted);
    Some(scheduled.run(run))
}

// A cancelled administrative sync can still start its queued worker.
// The original callback keeps the sealed gate occupied until that worker refuses.
fn refuse_cancelled_queued_mount_sync<E, Notify, Flush>(
    state: &mut State, peers: usize, id: u64, allocation: u64, guard: u64,
    target: u64, backing: u64, stale: E, notify: Notify, flush: Flush,
) -> (result: (Result<u64, E>, bool))
    where E: Copy, Notify: FnOnce(), Flush: FnOnce(u64, u64) -> Result<(), E>,
    requires
        !old(state).parts().0,
        old(state).parts().1 as int == peers as int + 1,
        peers == 0 ==> notify.requires(()),
        flush.requires((target, backing)),
    ensures
        result == (Err(stale), peers == 0),
        final(state).parts() == (true, peers),
        peers == 0 ==> notify.ensures((), ()),
{
    let payload = (guard, (id, allocation, target, backing));
    let queued = crate::worker::Queued::prepare_sync((payload, allocation), true, true, (), ());
    assert(queued.is_ok());
    let queued = queued.ok().unwrap();
    let queued = cancelled_mount_waiter_keeps_queued_admission(state, peers, queued, ());
    let permit = state.admit_permit(|| -> (live: bool) ensures live { true }, || ());
    assert(permit.is_none());
    let receipt = queued.run(
        |work: (u64, (u64, u64, u64, u64)), callback: &u64| -> (receipt: Option<Result<u64, E>>)
            requires work == (guard, (id, allocation, target, backing)), *callback == allocation,
            ensures receipt.is_none(),
        {
            crate::worker::Worker::new(work.0, work.1).retain(*callback).acquire_and_run(
                |_: &(u64, u64, u64, u64)| -> (admission: Option<()>) ensures admission == permit { permit },
                |_, _| true,
                |_: &(), _: &(u64, u64), selected: (u64, u64, u64, u64)|
                    -> (out: Result<u64, E>)
                    requires selected == (id, allocation, target, backing),
                {
                    crate::worker::sync_selected(selected.0, &selected.1, selected.2, selected.3,
                        flush, |_| ())
                },
            ).1
        },
    );
    let released = state.release_and_notify(notify);
    assert(released.is_some());
    (receipt.unwrap_or(Err(stale)), state.observe_drain().is_some())
}

// Once sync has entered the effect gate, revocation must drain the
// selected worker even if the requester can no longer receive its result.
fn finish_sync_before_revocation_drain<E: Copy, Notify: FnOnce(), Complete: FnOnce(&u64)>(
    state: &mut State, peers: usize, mount_id: u64, allocation: u64,
    guard: u64, target: u64, store: Option<&u64>, missing: E,
    authority: Result<(), E>, checkpoint: Result<(), E>,
    complete: Complete, notify: Notify,
) -> (receipt: Result<u64, E>)
    requires
        peers as int + 2 <= usize::MAX,
        !old(state).parts().0,
        old(state).parts().1 as int == peers as int + 1,
        store.is_some() && authority.is_ok() && checkpoint.is_ok() ==> complete.requires((&allocation,)),
        peers == 0 ==> notify.requires(()),
    ensures
        final(state).parts() == (true, peers),
        receipt == match store {
            None => Err(missing),
            Some(_) => match authority {
                Err(error) => Err(error),
                Ok(()) => match checkpoint { Ok(()) => Ok(mount_id), Err(error) => Err(error) },
            },
        },
        receipt == Ok(mount_id) ==> complete.ensures((&allocation,), ()),
        peers == 0 ==> notify.ensures((), ()),
{
    let effect = (mount_id, allocation, target, store);
    finish_admitted_mount_effect(
        state, peers, guard, allocation, effect,
        |_: &(), retained: &(u64, u64), selected: (u64, u64, u64, Option<&u64>)|
            -> (result: Result<u64, E>)
            requires *retained == (guard, allocation), selected == effect,
            ensures
                result == match store {
                    None => Err(missing),
                    Some(_) => match authority {
                        Err(error) => Err(error),
                        Ok(()) => match checkpoint { Ok(()) => Ok(mount_id), Err(error) => Err(error) },
                    },
                },
                result == Ok(mount_id) ==> complete.ensures((&allocation,), ()),
        {
            crate::worker::sync_destination(
                selected,
                |destination: (u64, u64, u64, Option<&u64>)|
                    -> (fields: (u64, u64, u64, Option<&u64>))
                    requires destination == effect,
                    ensures fields == effect,
                { destination },
                |selected_target: u64, selected_store: Option<&u64>| -> (flushed: Result<(), E>)
                    requires selected_target == target, selected_store == store,
                    ensures flushed == match store {
                        None => Err(missing),
                        Some(_) => match authority { Ok(()) => checkpoint, Err(error) => Err(error) },
                    },
                {
                    crate::worker::flush_retained_store(
                        selected_store, selected_target,
                        || -> (error: E) ensures error == missing { missing },
                        |retained: &u64, actual_target: u64| -> (result: Result<(), E>)
                            requires Some(retained) == store, actual_target == target,
                            ensures result == match authority { Ok(()) => checkpoint, Err(error) => Err(error) },
                        {
                            crate::durable_explicit_flush::flush_then_checkpoint(
                                (retained, actual_target),
                                |state: (&u64, u64)| -> (out: Result<(&u64, u64), E>)
                                    requires Some(state.0) == store, state.1 == target,
                                    ensures out == match authority {
                                        Ok(()) => Ok(state), Err(error) => Err(error),
                                    },
                                { match authority { Ok(()) => Ok(state), Err(error) => Err(error) } },
                                |state: (&u64, u64)| -> (out: Result<(), E>)
                                    requires Some(state.0) == store, state.1 == target,
                                    ensures out == checkpoint,
                                { checkpoint },
                            )
                        },
                    )
                },
                complete,
            )
        },
        notify,
    )
}


// Construct both the acknowledged and failed-checkpoint executions on a
// real counted gate. Drain becomes observable only after unrelated work also releases.
fn mount_sync_drain_witnesses(id: u64, allocation: u64)
    -> (observed: (Result<u64, u8>, Result<u64, u8>))
    ensures observed == (Ok(id), Err(1)),
{
    let backing = 7u64;
    let mut accepted = State::new();
    let accepted_callback = accepted.admit();
    assert(accepted_callback);
    let peer = accepted.admit();
    assert(peer);
    let success = finish_sync_before_revocation_drain(
        &mut accepted, 1, id, allocation, 2, 3, Some(&backing), 0, Ok(()), Ok(()),
        |_| (), || (),
    );
    let mut connections = State::new();
    connections.close();
    let pending_receipt = crate::hosted_runtime_work::native_mount_revocation_receipt(
        &accepted, &connections, true, true, true,
        id, allocation, allocation, &Err::<(), ()>(()), Some(allocation),
        String::new(), String::new(), Ok(()), true, true, String::new(),
    );
    assert(pending_receipt.is_err());
    let peer_released = accepted.release_and_notify(|| ());
    assert(peer_released.is_some());
    let completed_receipt = crate::hosted_runtime_work::native_mount_revocation_receipt(
        &accepted, &connections, true, true, true,
        id, allocation, allocation, &Err::<(), ()>(()), Some(allocation),
        String::new(), String::new(), Ok(()), true, true, String::new(),
    );
    assert(completed_receipt == Ok(id));

    let mut failed = State::new();
    let failed_callback = failed.admit();
    assert(failed_callback);
    let refused = finish_sync_before_revocation_drain(
        &mut failed, 0, id, allocation, 2, 3, Some(&backing), 0, Ok(()), Err(1),
        |_| (), || (),
    );
    let retired_after_failure = crate::hosted_runtime_work::native_mount_revocation_receipt(
        &failed, &connections, true, true, true,
        id, allocation, allocation, &Err::<(), ()>(()), Some(allocation),
        String::new(), String::new(), Ok(()), true, true, String::new(),
    );
    assert(retired_after_failure == Ok(id));
    (success, refused)
}

// A caller that loses its wait handle can never turn late worker entry
// into an effect; only the original queued count is released.
fn cancelled_sync_with_live_peer(
    id: u128, allocation: u64,
    namespace: u64, retired_sequence: u64, recovered: u64, admissions: &[(u64, u128, u64, bool)],
    recovered_roots: &crate::hosted_recovered_roots::Loaded<u64>, system: u64, component: crate::ObjectId,
    Ghost(recovered_root): Ghost<crate::RootState>, recovered_row: Vec<u8>,
    record: &crate::ObjectRecord, predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals, version: crate::ObjectFormatVersion,
    Ghost(delta_rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(arena): Ghost<(Seq<u8>, Map<crate::ObjectId, crate::ArenaLocation>,
        crate::root_wire::Scheme, crate::ObjectId, crate::ObjectId)>,
    Ghost(rows_by_root): Ghost<Map<crate::RootState, Seq<u8>>>, history: Ghost<Seq<(u64, u64)>>, indices: Ghost<(int, int)>,
) -> (out: (Result<u64, u8>, bool))
    requires
        crate::hosted_recovered_roots::retained(recovered_roots, arena.0, arena.1, arena.2),
        crate::header_graph::state_edge(recovered_roots.records@[recovered_root.commit])
            matches Some(edge) && edge.fields() == (b"state"@, arena.3, crate::ReferenceKind::Owns),
        crate::header_graph::kv_edge(recovered_roots.records@[arena.3])
            matches Some(edge) && edge.fields() == (b"kv"@, arena.4, crate::ReferenceKind::Owns),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        recovered_roots.roots@.get(system) == Some(recovered_root), component == arena.4,
        recovered_roots.history@.get(system) matches Some(entry) && entry.0 == recovered_root,
        namespace < (1u64 << 58),
        ((id >> 80) << 10) | ((id >> 66) & 0x3ff) == namespace as u128,
        recovered < u64::MAX,
        rows_by_root.contains_key(recovered_root),
        recovered_row@ == rows_by_root[recovered_root],
        crate::hosted_record_roundtrip::same_fields(*record, recovered_roots.records@[component]),
        crate::delta_writer::encodes(*record, version,
            predecessor.head, predecessor.depth, predecessor.bytes, delta_rows, totals),
        delta_rows.len() == 1,
        delta_rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        delta_rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@ == recovered_row@ && recovered_row.len() == 16,
        crate::mount_watermark_codec::decoded_mount_watermark(rows_by_root[recovered_root])
            == Some((namespace, recovered)),
        0 <= (indices@).0 <= (indices@).1 < (history@).len(),
        (history@)[(indices@).0] == (namespace, retired_sequence),
        (history@)[(indices@).1] == (namespace, recovered),
        forall|i: int| 0 <= i < (history@).len() - 1 ==> {
            &&& (#[trigger] (history@)[i]).0 == (history@)[i + 1].0
            &&& (history@)[i].1 <= (history@)[i + 1].1
        },
        (id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out == (Err(1u8), false),
{
    let mut state = State::new();
    let queued = state.admit();
    let peer = state.admit();
    assert(queued && peer);
    let refused = refuse_cancelled_queued_mount_sync(&mut state, 1, allocation, allocation, 2, 3, 4, 1u8,
        || (), |_, _| Ok(()));
    let mut connections = State::new();
    connections.close();
    let pending = crate::hosted_runtime_work::native_mount_revocation_receipt(
        &state, &connections, true, true, true,
        id, allocation, allocation, &Err::<(), ()>(()), Some(allocation),
        String::new(), String::new(), Ok(()), true, true, String::new(),
    );
    assert(pending.is_err());
    let released = state.release_and_notify(|| ());
    assert(released.is_some());
    let retired = crate::hosted_runtime_work::native_mount_revocation_receipt(
        &state, &connections, true, true, true,
        id, allocation, allocation, &Err::<(), ()>(()), Some(allocation),
        String::new(), String::new(), Ok(()), true, true, String::new(),
    );
    assert(retired == Ok(id));
    let retired_id = retired.unwrap();
    // The startup adapter must certify that both tables start empty and
    // that the first lookup still observes that empty live table.
    use std::collections::HashMap;
    use vstd::std_specs::hash::hash_map_inv;
    broadcast use vstd::std_specs::hash::group_hash_axioms;

    let pending = HashMap::<u128, u64>::new();
    let mut live = HashMap::<u128, u64>::new();
    let restarted = crate::lease_model::fresh_boot_mount_lookup(
        pending, &live, &retired_id,
        |pending: &HashMap<u128, u64>| -> (empty: bool)
            requires hash_map_inv(pending),
            ensures empty == pending@.is_empty(),
        { pending.is_empty() },
        |live: &&HashMap<u128, u64>| -> (empty: bool)
            requires hash_map_inv(*live),
            ensures empty == (*live)@.is_empty(),
        { live.is_empty() },
        |live: &&HashMap<u128, u64>, key: &u128| -> (entry: Option<u64>)
            requires hash_map_inv(*live), (*live)@ == Map::empty(), *key == id,
            ensures entry.is_none(),
        { live.get(key).copied() },
        |lease: u64| -> Result<u64, u8> { Ok(lease) },
    );
    assert(restarted == Some(Ok(None)));
    let ghost row_bytes = recovered_row@;
    let from_record = crate::hosted_kv_root_publication::read_cold_watermark_delta(
        record, predecessor, totals, version, Ghost(delta_rows), Ghost(row_bytes),
    );
    let Ok((decoded_namespace, decoded_sequence)) = from_record else { return refused; };
    assert((decoded_namespace, decoded_sequence) == (namespace, recovered));
    let sequence = crate::hosted_mount_generation::read_mount_sequence_at_root(
        recovered_roots, system, decoded_namespace, decoded_sequence, component, 2u8, 3u8,
        |root: crate::RootState, selected: crate::ObjectId, key: Vec<u8>| -> (row: Result<Option<Vec<u8>>, u8>)
            requires root == recovered_root, selected == component,
                key@ == crate::hosted_mount_generation::mount_watermark_address(),
            ensures row matches Ok(Some(bytes)) && bytes@ == row_bytes,
        { Ok(Some(recovered_row)) },
        Ghost(recovered_root), Ghost(rows_by_root[recovered_root]), Ghost(arena),
    );
    assert(sequence == Ok(recovered));
    let recovered = sequence.ok().unwrap();
    let recovered = crate::hosted_mount_generation::recover_mount_sequence_from_history(
        namespace, retired_sequence, recovered, history, indices,
    );
    let reservation = crate::hosted_mount_id_history::reserve_and_publish_after_recovery(
        &mut live, retired_id, namespace, retired_sequence, namespace, recovered, allocation,
        false, Ok(()), 2u8,
        |_: Vec<u8>, _: Vec<u8>| -> (committed: Result<bool, u8>)
            ensures committed == Ok(true),
        { Ok(true) },
    );
    if let Ok(Some(replacement)) = reservation {
        assert(replacement != retired_id);
    }
    crate::hosted_mount_id_history::publish_mount_history_without_reviving_retired_id(
        &mut live, retired_id, retired_sequence, recovered, admissions,
    );
    let after_publication = live.get(&retired_id);
    assert(after_publication.is_none());
    refused
}

// A later recovered root can contain other changes. Read the watermark
// through its overlay/checkpoint selection before issuing a replacement.
fn publish_after_projected_watermark_recovery<Checkpoint, Commit>(
    roots: &crate::hosted_recovered_roots::Loaded<u64>, system: u64,
    root: crate::RootState, overlay: &crate::overlay::OverlayMap, checkpoint: Checkpoint,
    live: &mut std::collections::HashMap<u128, u64>, retired: u128,
    namespace: u64, acknowledged: u64, allocation: u64, commit: Commit,
) -> (out: Result<Option<u128>, u8>)
    where Checkpoint: FnOnce(crate::RootState, &[u8]) -> Result<Option<Vec<u8>>, u8>,
        Commit: FnOnce(Vec<u8>, Vec<u8>) -> Result<bool, u8>,
    requires
        vstd::std_specs::btree::btree_map_inv(&roots.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::hash::hash_map_inv(old(live)),
        !old(live)@.contains_key(retired),
        namespace < (1u64 << 58),
        ((retired >> 80) << 10) | ((retired >> 66) & 0x3ff) == namespace as u128,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == acknowledged as u128,
        forall|key: &[u8]| key@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] checkpoint.requires((root, key)),
        forall|key: &[u8], row: Vec<u8>|
            key@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] checkpoint.ensures((root, key), Ok(Some(row)))
            ==> exists|sequence: u64| sequence >= acknowledged
                && crate::mount_watermark_codec::decoded_mount_watermark(row@) == Some((namespace, sequence)),
        overlay.value_at(crate::hosted_mount_generation::mount_watermark_address())
            matches Some(Some(row)) ==> exists|sequence: u64| sequence >= acknowledged
                && crate::mount_watermark_codec::decoded_mount_watermark(row@) == Some((namespace, sequence)),
        forall|before: Vec<u8>, next: Vec<u8>|
            (crate::mount_watermark_codec::decoded_mount_watermark(before@) matches Some((ns, sequence))
                && ns == namespace && acknowledged <= sequence
                && crate::mount_watermark_codec::decoded_mount_watermark(next@)
                    == Some((namespace, (sequence + 1) as u64)))
            ==> #[trigger] commit.requires((before, next)),
    ensures
        !final(live)@.contains_key(retired),
        roots.roots@.get(system) == Some(root)
            && overlay.value_at(crate::hosted_mount_generation::mount_watermark_address()) == Some(None)
            ==> out == Err(3u8) && final(live)@ == old(live)@,
        out matches Ok(Some(id)) ==> id != retired && final(live)@ == old(live)@.insert(id, allocation)
            && (((id >> 80) << 10) | ((id >> 66) & 0x3ff)) == namespace as u128
            && exists|before: Vec<u8>, next: Vec<u8>|
                #[trigger] commit.ensures((before, next), Ok(true))
                && (crate::mount_watermark_codec::decoded_mount_watermark(before@) matches Some((ns, sequence))
                    && ns == namespace && acknowledged <= sequence
                    && crate::mount_watermark_codec::decoded_mount_watermark(next@)
                        == Some((namespace, (sequence + 1) as u64))
                    && ((id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62)) == (sequence + 1) as u128),
        !(out matches Ok(Some(id))) ==> final(live)@ == old(live)@,
{
    let watermark = crate::hosted_mount_generation::read_later_mount_watermark(
        roots, &system, root, overlay, checkpoint, namespace, acknowledged, 1u8, 2u8, 3u8, 4u8,
    )?;
    assert forall|before: Vec<u8>, next: Vec<u8>|
        crate::mount_watermark_codec::decoded_mount_watermark(before@)
            == Some((watermark.namespace, watermark.sequence))
        && crate::mount_watermark_codec::decoded_mount_watermark(next@)
            == Some((watermark.namespace, (watermark.sequence + 1) as u64))
        implies #[trigger] commit.requires((before, next)) by {};
    crate::hosted_mount_id_history::reserve_and_publish_after_recovery(
        live, retired, namespace, acknowledged, watermark.namespace, watermark.sequence,
        allocation, false, Ok(()), 5u8, commit,
    )
}


// The callback adapter may report a native join failure even if a
// partial filesystem change occurred. It cannot create a success payload.
fn failed_mount_callback_join(error: u8) -> (reply: Result<u64, u8>)
    ensures reply == Err(error),
{
    crate::mount_retirement::resolve_join(
        Err(error),
        |value: u64| -> (reply: Result<u64, u8>) ensures reply == Ok(value) { Ok(value) },
        |failure: u8| -> (reply: Result<u64, u8>) ensures reply == Err(failure) { Err(failure) },
    )
}

fn render_sync_reply_for_the_requested_mount(
    requested: u128, joined: Result<Result<u128, u8>, u8>,
) -> (reply: Result<u128, u8>)
    ensures reply == match joined {
        Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
        Ok(Err(error)) => Err(error),
        Err(_) => Err(2),
    },
{
    let worker = crate::mount_retirement::joined_worker_result(
        joined, |_: u8| -> (error: u8) ensures error == 2 { 2 },
    );
    let receipt = crate::mount_shutdown::check_retirement(
        &requested, worker,
        |id: &u128| -> (subject: u128) ensures subject == *id { *id },
        || -> (error: u8) ensures error == 1 { 1 },
    );
    crate::mount_retirement::render_management_result(
        receipt,
        |id: u128| -> (reply: Result<u128, u8>) ensures reply == Ok(id) { Ok(id) },
        |error: u8| -> (reply: Result<u128, u8>) ensures reply == Err(error) { Err(error) },
    )
}

// Compose the checked result with the retained management correlation and
// recipient. The wrapper and offer stand for the native envelope adapters.
fn correlate_and_offer_sync_receipt<Envelope, Offer, Wrap>(
    requested: u128, joined: Result<Result<u128, u8>, u8>,
    request_id: Option<u64>, owner: Option<u64>, uid: Option<u128>,
    wrap: Wrap, offer: Offer,
) -> (result: bool)
    where Wrap: FnOnce(Option<u64>, Result<u128, u8>) -> Envelope,
        Offer: FnOnce((Option<u64>, Option<u128>), Envelope) -> bool,
    requires
        forall|body: Result<u128,u8>| wrap.requires((request_id, body)),
        forall|body: Result<u128,u8>, envelope: Envelope|
            #[trigger] wrap.ensures((request_id, body), envelope)
            ==> offer.requires(((owner, uid), envelope)),
    ensures
        exists|envelope: Envelope| #[trigger] offer.ensures(((owner, uid), envelope), result)
            && wrap.ensures((request_id, match joined {
                Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                Ok(Err(error)) => Err(error),
                Err(_) => Err(2),
            }), envelope),
{
    let recipient = crate::hosted_broker_reply::reply_recipient::capture_reply_recipient(owner, uid);
    let body = render_sync_reply_for_the_requested_mount(requested, joined);
    let envelope = wrap(request_id, body);
    let ghost retained = envelope;
    let result = offer(recipient, envelope);
    assert(offer.ensures(((owner, uid), retained), result));
    result
}

fn serialize_mount_sync_reply<Payload, Error, Encode, Offer>(
    requested: u128, joined: Result<Result<u128, u8>, u8>,
    request_id: Option<u64>, owner: Option<u64>, uid: Option<u128>,
    encode: Encode, offer: Offer,
) -> (sent: bool)
    where Encode: FnOnce((Option<u64>, Result<u128, u8>)) -> Result<Payload, Error>,
        Offer: FnOnce((Option<u64>, Option<u128>), Payload),
    requires
        forall|body: Result<u128,u8>| encode.requires(((request_id, body),)),
        forall|body: Result<u128,u8>, payload: Payload|
            #[trigger] encode.ensures(((request_id, body),), Ok(payload))
            ==> offer.requires(((owner, uid), payload)),
    ensures
        sent ==> exists|payload: Payload, body: Result<u128,u8>|
            #[trigger] offer.ensures(((owner, uid), payload), ())
            && #[trigger] encode.ensures(((request_id, body),), Ok(payload))
            && body == match joined {
                Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                Ok(Err(error)) => Err(error),
                Err(_) => Err(2),
            },
{
    correlate_and_offer_sync_receipt(
        requested, joined, request_id, owner, uid,
        |id: Option<u64>, body: Result<u128,u8>| -> (envelope: (Option<u64>, Result<u128,u8>))
            ensures envelope == (id, body)
        { (id, body) },
        |recipient: (Option<u64>, Option<u128>), envelope: (Option<u64>, Result<u128,u8>)|
            -> (sent: bool)
            requires recipient == (owner, uid), envelope.0 == request_id,
            ensures sent ==> exists|payload: Payload|
                #[trigger] offer.ensures((recipient, payload), ())
                && encode.ensures((envelope,), Ok(payload)),
        {
            assert(encode.requires(((request_id, envelope.1),)));
            assert(encode.requires((envelope,)));
            crate::kernel_reply_serialization::publish_serialized_reply(
                envelope, encode,
                |payload: Payload|
                    requires offer.requires((recipient, payload)),
                    ensures offer.ensures((recipient, payload), ())
                { offer(recipient, payload); },
            )
        },
    )
}

fn offer_sync_reply_event<Payload, Event, Error, Encode, Make, Bus>(
    requested: u128, joined: Result<Result<u128, u8>, u8>,
    request_id: Option<u64>, owner: Option<u64>, uid: Option<u128>,
    encode: Encode, make: Make, bus: Bus,
) -> (sent: bool)
    where Encode: FnOnce((Option<u64>, Result<u128, u8>)) -> Result<Payload, Error>,
        Make: FnOnce((Option<u64>, Option<u128>), Payload) -> Event,
        Bus: FnOnce(Event),
    requires
        forall|body: Result<u128,u8>| encode.requires(((request_id, body),)),
        forall|body: Result<u128,u8>, payload: Payload|
            #[trigger] encode.ensures(((request_id, body),), Ok(payload))
            ==> make.requires(((owner, uid), payload)),
        forall|event: Event| bus.requires((event,)),
    ensures
        sent ==> exists|event: Event, payload: Payload, body: Result<u128,u8>|
            #[trigger] bus.ensures((event,), ())
            && #[trigger] make.ensures(((owner, uid), payload), event)
            && #[trigger] encode.ensures(((request_id, body),), Ok(payload))
            && body == match joined {
                Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                Ok(Err(error)) => Err(error),
                Err(_) => Err(2),
            },
{
    let offer = |recipient: (Option<u64>, Option<u128>), payload: Payload|
        requires make.requires((recipient, payload)),
        ensures exists|event: Event| #[trigger] make.ensures((recipient, payload), event)
            && #[trigger] bus.ensures((event,), ()),
    {
        crate::hosted_broker_reply::reply_recipient::publish_reply_event(
            payload,
            |value: Payload| -> (event: Event)
                requires make.requires((recipient, value)),
                ensures make.ensures((recipient, value), event)
            { make(recipient, value) },
            bus,
        );
    };
    let sent = serialize_mount_sync_reply(requested, joined, request_id, owner, uid, encode, offer);
    proof {
        if sent {
            let (payload, body) = choose|payload: Payload, body: Result<u128,u8>|
                #[trigger] offer.ensures(((owner, uid), payload), ())
                && #[trigger] encode.ensures(((request_id, body),), Ok(payload))
                && body == match joined {
                    Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(2),
                };
            let event = choose|event: Event| #[trigger] make.ensures(((owner, uid), payload), event)
                && #[trigger] bus.ensures((event,), ());
            assert(bus.ensures((event,), ()));
        }
    }
    sent
}

fn offer_sync_event_to_its_kernel_bus<Payload, Recipient, Bus, Guard, Receipt, Send>(
    bus: &Bus, offered: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload, Recipient>,
    configured: Option<u64>, publisher: u64, public_transport: bool, guard: Option<Guard>,
    sequence: u64, send: Send,
) -> (receipt: Option<Receipt>)
    where Send: FnOnce(&Bus, crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Recipient>) -> Receipt,
    requires forall|event: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Recipient>|
        send.requires((bus, event)),
    ensures
        (configured != Some(publisher) || !public_transport || guard.is_none()) ==> receipt.is_none(),
        configured == Some(publisher) && public_transport && guard.is_some() ==> receipt.is_some(),
        receipt matches Some(observed) ==> exists|event: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Recipient>|
            #[trigger] send.ensures((bus, event), observed)
            && event.body == offered.body && event.recipient == offered.recipient
            && event.stamp == configured && event.sequence == sequence,
{
    let (receipt, Ghost(_event)) = crate::hosted_mount_revoke_reply::broadcast_explicit_mount_reply(
        bus, offered, configured, publisher, public_transport, guard, sequence, send,
    );
    receipt
}

// Compose admission with the serializer and reply constructor. The sender's
// receipt describes its observation of the queued event, not socket delivery.
fn publish_serialized_sync_to_kernel_bus<Payload, Bus, Guard, Receipt, Error, Encode, Send>(
    requested: u128, joined: Result<Result<u128, u8>, u8>, request_id: Option<u64>,
    owner: Option<u64>, uid: Option<u128>, encode: Encode, bus: &Bus,
    configured: Option<u64>, publisher: u64, public_transport: bool, guard: Option<Guard>,
    sequence: u64, send: Send,
) -> (serialized: bool)
    where Encode: FnOnce((Option<u64>, Result<u128, u8>)) -> Result<Payload, Error>,
        Send: FnOnce(&Bus, crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,(Option<u64>, Option<u128>)>) -> Receipt,
    requires
        forall|body: Result<u128,u8>| encode.requires(((request_id, body),)),
        forall|event: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,(Option<u64>,Option<u128>)>|
            send.requires((bus, event)),
    ensures serialized && configured == Some(publisher) && public_transport && guard.is_some()
        ==> exists|event: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,(Option<u64>,Option<u128>)>,
                   receipt: Receipt, body: Result<u128,u8>|
            #[trigger] send.ensures((bus, event), receipt)
            && #[trigger] encode.ensures(((request_id, body),), Ok(event.body))
            && event.recipient == (owner, uid) && event.stamp == configured && event.sequence == sequence
            && body == match joined {
                Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                Ok(Err(error)) => Err(error),
                Err(_) => Err(2),
            },
{
    use crate::hosted_mount_revoke_reply::MountReplyEvent;
    let ghost ready = configured == Some(publisher) && public_transport && guard.is_some();
    let offer = |recipient: (Option<u64>, Option<u128>), payload: Payload|
        ensures ready ==> exists|event: MountReplyEvent<Payload,(Option<u64>,Option<u128>)>, receipt: Receipt|
            #[trigger] send.ensures((bus, event), receipt)
            && event.body == payload && event.recipient == recipient
            && event.stamp == configured && event.sequence == sequence,
    {
        let offered = MountReplyEvent { body: payload, recipient, stamp: None, sequence: 0 };
        let result = offer_sync_event_to_its_kernel_bus(
            bus, offered, configured, publisher, public_transport, guard, sequence, send,
        );
        assert(ready ==> result.is_some());
    };
    let serialized = serialize_mount_sync_reply(requested, joined, request_id, owner, uid, encode, offer);
    proof {
        if serialized && ready {
            let (payload, body) = choose|payload: Payload, body: Result<u128,u8>|
                #[trigger] offer.ensures(((owner, uid), payload), ())
                && #[trigger] encode.ensures(((request_id, body),), Ok(payload))
                && body == match joined {
                    Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(2),
                };
            let (event, receipt) = choose|event: MountReplyEvent<Payload,(Option<u64>,Option<u128>)>, receipt: Receipt|
                #[trigger] send.ensures((bus, event), receipt)
                && event.body == payload && event.recipient == (owner, uid)
                && event.stamp == configured && event.sequence == sequence;
            assert(encode.ensures(((request_id, body),), Ok(event.body)));
            assert(send.ensures((bus, event), receipt));
        }
    }
    serialized
}

// The subscription returns the observed event itself. Native mount egress
// then requires that event's kernel-bus stamp and exact connection owner.
fn select_native_sync_reply<Payload, Match>(
    observed: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>,
    configured: Option<u64>, connection_owner: u128, matches: Match,
) -> (selected: Option<crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>>)
    where Match: FnOnce(&crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>) -> bool,
    requires matches.requires((&observed,)),
    ensures selected matches Some(event) ==> event == observed
        && matches.ensures((&observed,), true)
        && configured.is_some() && observed.stamp == configured
        && observed.recipient == Some(connection_owner),
{
    use crate::hosted_mount_revoke_reply::MountReplyEvent;
    let event = crate::bus_publication::matching_event(observed, matches)?;
    let admitted = crate::native_topic_policy::admits_mount_reply(
        &event, b"astrid.v1.admin.response.storage.mount.sync",
        |candidate: &MountReplyEvent<Payload,Option<u128>>| -> (authentic: bool)
            ensures authentic == (configured.is_some() && candidate.stamp == configured)
        {
            crate::kernel_reply_stamp::select(
                configured.as_ref(), candidate.stamp.as_ref(),
                |expected: &u64, actual: &u64| -> (same: bool)
                    ensures same == (*expected == *actual)
                { *expected == *actual },
            ).is_some()
        },
    );
    if !admitted || !crate::native_recipient::management_owner(event.recipient, connection_owner) {
        return None;
    }
    Some(event)
}

// Follow a selected native reply through the real bounded FIFO operations.
// Later arrivals append behind it, or overflow terminates the queue.
fn enqueue_selected_sync_reply<Payload, Match>(
    queue: &mut crate::native_delivery_queue::DeliveryQueue<
        crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>>,
    observed: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>,
    configured: Option<u64>, connection_owner: u128, matches: Match,
    ahead: usize, charge: usize, slots: usize, budget: usize,
    schedule: &[bool],
    mut arrivals: Vec<(crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>, usize, bool)>,
) -> (out: Option<crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>>)
    where Match: FnOnce(&crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,Option<u128>>) -> bool,
    requires old(queue).contents().len() == ahead, ahead < usize::MAX,
        matches.requires((&observed,)),
    ensures out matches Some(reply) ==> reply == observed
        && configured.is_some() && observed.stamp == configured
        && observed.recipient == Some(connection_owner)
        && !final(queue).terminal(),
{
    let event = select_native_sync_reply(observed, configured, connection_owner, matches)?;
    if !queue.enqueue(event, charge, slots, budget, false) {
        return None;
    }
    let mut remaining = ahead;
    let mut step = 0;
    while remaining > 0 || (step < schedule.len() && schedule[step])
        invariant
            !queue.terminal(), remaining <= ahead, step <= schedule.len(),
            remaining < queue.contents().len(),
            queue.contents()[remaining as int] == (observed, charge),
        decreases schedule.len() - step, remaining,
    {
        let ghost pending = queue.contents();
        let arrival = if step < schedule.len() {
            let next = schedule[step];
            step += 1;
            next
        } else {
            false
        };
        if arrival {
            let Some((event, bytes, overflow)) = arrivals.pop() else { return None; };
            if !queue.enqueue(event, bytes, slots, budget, overflow) {
                assert(queue.terminal() && queue.contents().len() == 0);
                return None;
            }
            assert(queue.contents()[remaining as int] == pending[remaining as int]);
        } else {
            assert(remaining > 0);
            let received = queue.receive();
            assert(received matches crate::native_delivery_queue::Receipt::Event(_));
            assert(queue.contents()[remaining - 1] == pending[remaining as int]);
            remaining -= 1;
        }
    }
    assert(remaining == 0);
    match queue.receive() {
        crate::native_delivery_queue::Receipt::Event(reply) => Some(reply),
        _ => None,
    }
}

// Host UID observations and the device guard are supplied by the writer.
// The poll receives precisely the dequeued event and can be consumed once.
fn poll_dequeued_sync_reply<Payload, R, Guard>(
    event: crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,(Option<u128>,Option<[u8;32]>)>,
    owner: u128, captured: Option<&[u8;32]>, current: Option<&[u8;32]>, require_uid: bool,
    guard: Guard,
) -> (out: Option<R>)
    where Guard: FnOnce(crate::hosted_mount_revoke_reply::MountReplyEvent<Payload,(Option<u128>,Option<[u8;32]>)>) -> Option<R>,
    requires guard.requires((event,)),
    ensures out.is_some() ==> event.recipient.0 == Some(owner)
        && guard.ensures((event,), out)
        && match captured {
            Some(uid) => (current matches Some(live) && live@ == uid@)
                && (event.recipient.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && event.recipient.1.is_none(),
        },
{
    if !crate::native_recipient::management_owner(event.recipient.0, owner)
        || !crate::native_transport_identity::allows(captured, current, event.recipient.1.as_ref(), require_uid)
    {
        return None;
    }
    let mut operation = Some(event);
    let mut outcome = None;
    crate::native_transport_identity::poll_once_under_device_guard(&mut operation, &mut outcome, guard);
    assert(operation.is_none());
    outcome
}

// A completed sync frame consists of its own length prefix and exact body,
// and reaches completion only after the observed guarded flush.
fn write_and_flush_selected_sync_frame(
    event: &crate::hosted_mount_revoke_reply::MountReplyEvent<Vec<u8>,(Option<u128>,Option<[u8;32]>)>,
    writes: &[sync_reply_delivery::MountWritePoll],
    flushes: &[sync_reply_delivery::MountFlushPoll],
) -> (completed: Option<(usize, usize)>)
    ensures completed matches Some((used, flushed)) ==>
        sync_reply_delivery::write_prefix_authorized(writes@, used as int)
        && sync_reply_delivery::write_prefix_segment_bounded(writes@, used as int, event.body@.len() as int + 4)
        && sync_reply_delivery::write_prefix_bytes(writes@, used as int)
            == event.body@.len() + 4
        && sync_reply_delivery::flush_completed(flushes@, flushed as int),
{
    let (prefix, body) = crate::native_frame_segments::prepare_wire_body(event.body.as_slice())?;
    let (frame, used) = sync_reply_delivery::write_scoped_mount_reply(&prefix, body, writes)?;
    let flushed = sync_reply_delivery::flush_scoped_mount_reply(&frame, flushes)?;
    assert(body@ == event.body@);
    assert(prefix@.len() == 4);
    Some((used, flushed))
}

// Advancing an admitted reply uses the same event that passed the owner and
// current-principal checks. Individual I/O polls carry fresh observations.
fn complete_dequeued_sync_reply(
    event: crate::hosted_mount_revoke_reply::MountReplyEvent<Vec<u8>, (Option<u128>, Option<[u8; 32]>)>,
    owner: u128, captured: Option<&[u8; 32]>, current: Option<&[u8; 32]>, require_uid: bool,
    writes: &[sync_reply_delivery::MountWritePoll],
    flushes: &[sync_reply_delivery::MountFlushPoll],
) -> (completed: Option<(usize, usize)>)
    ensures completed matches Some((used, flushed)) ==>
        event.recipient.0 == Some(owner)
        && (match captured {
            Some(uid) => (current matches Some(live) && live@ == uid@)
                && (event.recipient.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && event.recipient.1.is_none(),
        })
        && sync_reply_delivery::write_prefix_authorized(writes@, used as int)
        && sync_reply_delivery::write_prefix_segment_bounded(writes@, used as int, event.body@.len() as int + 4)
        && sync_reply_delivery::write_prefix_bytes(writes@, used as int) == event.body@.len() + 4
        && sync_reply_delivery::flush_completed(flushes@, flushed as int),
{
    let admit = |selected: crate::hosted_mount_revoke_reply::MountReplyEvent<Vec<u8>, (Option<u128>, Option<[u8; 32]>)>|
        -> (result: Option<_>)
        ensures result == Some(selected),
    {
        Some(selected)
    };
    let selected = poll_dequeued_sync_reply(event, owner, captured, current, require_uid, admit)?;
    write_and_flush_selected_sync_frame(&selected, writes, flushes)
}

}
