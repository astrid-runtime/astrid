//! Compose the permit mint with the deadline observation used by the runtime gate.
use crate::runtime_work_state::State;
use vstd::prelude::*;

#[path = "hosted_mount_registry_history.rs"]
pub(crate) mod hosted_mount_registry_history;

#[path = "hosted_mount_refusal.rs"]
mod hosted_mount_refusal;

verus! {

fn mount_gate_mints_only_the_selected_permit<T>(
    state: &mut State, live: bool, selected: T,
) -> (permit: Option<T>)
    ensures
        permit == (if !old(state).parts().0 && old(state).parts().1 < usize::MAX && live {
            Some(selected)
        } else { None }),
        final(state).parts().0 == old(state).parts().0,
        final(state).parts().1 as int == old(state).parts().1 as int
            + if permit.is_some() { 1int } else { 0int },
{
    state.admit_permit(
        || -> (accepted: bool) ensures accepted == live { live },
        || -> (value: T) ensures value == selected { selected },
    )
}

// Compose the two checked operations called while the production gate is locked.
fn mount_gate_admits_only_a_live_deadline<T>(
    state: &mut State, deadline: crate::storage_callback::IdleDeadline<u64>,
    within_idle: bool, wall: Option<u64>, selected: T,
) -> (permit: Option<T>)
    ensures
        permit == (if !old(state).parts().0 && old(state).parts().1 < usize::MAX
            && deadline.monotonic.is_some() && (crate::storage_callback::ClockObservation {
                within_idle, now: wall, expires: deadline.epoch_secs,
            }).valid() { Some(selected) } else { None }),
        final(state).parts().0 == old(state).parts().0,
        final(state).parts().1 as int == old(state).parts().1 as int
            + if permit.is_some() { 1int } else { 0int },
{
    let live = move || -> (allowed: bool)
        ensures allowed == (deadline.monotonic.is_some() && (crate::storage_callback::ClockObservation {
            within_idle, now: wall, expires: deadline.epoch_secs,
        }).valid()),
    {
        let mut sampled = deadline;
        sampled.observe(within_idle, wall)
    };
    state.admit_permit(live, || -> (value: T) ensures value == selected { selected })
}

// Even a successful renewal by already admitted work cannot reopen a sealed gate.
fn renewing_after_seal_cannot_admit_another_permit<T>(
    state: &mut State,
    deadline: &mut crate::storage_callback::IdleDeadline<u64>,
    renewed: (u64, u64),
    selected: T,
) -> (permit: Option<T>)
    requires
        old(deadline).monotonic.is_some(),
        old(deadline).epoch_secs > 0,
        renewed.1 > 0,
    ensures
        permit.is_none(),
        final(state).parts() == (true, old(state).parts().1),
        final(deadline).monotonic == Some(renewed.0),
        final(deadline).epoch_secs == renewed.1,
{
    state.close();
    deadline.renew(true, Some(0),
        || -> (replacement: Option<(u64, u64)>) ensures replacement == Some(renewed)
        { Some(renewed) },
    );
    // Give the second request a valid clock observation despite the seal.
    let sampled = crate::storage_callback::IdleDeadline {
        monotonic: deadline.monotonic,
        epoch_secs: deadline.epoch_secs,
    };
    mount_gate_admits_only_a_live_deadline(state, sampled, true, Some(0), selected)
}

// Compose the guarded requester observation with the exact live-table dispatch.
fn select_sync_under_captured_requester<Table, L, E, Lookup, Authorize>(
    aliases: &std::collections::HashMap<u64, u64>,
    principals: &std::collections::HashMap<u64, u64>,
    alias: &u64, expected: Option<u64>, table: &Table, mount_id: &u64,
    lookup: Lookup, authorize: Authorize,
) -> (out: Option<Result<Option<L>, E>>)
    where Lookup: FnOnce(&Table, &u64) -> Option<L>,
        Authorize: FnOnce(Option<u64>, L) -> Result<L, E>,
    requires
        vstd::std_specs::hash::hash_map_inv(aliases),
        vstd::std_specs::hash::hash_map_inv(principals),
        lookup.requires((table, mount_id)),
        forall|lease: L| lookup.ensures((table, mount_id), Some(lease))
            ==> authorize.requires((expected, lease)),
    ensures
        out.is_some() == (aliases@.get(*alias) == expected
            && (expected matches Some(uid) ==> principals@.get(uid) == Some(*alias))),
        out == Some(Ok(None)) ==> lookup.ensures((table, mount_id), None),
        out matches Some(Ok(Some(lease))) ==> exists|observed: L|
            #[trigger] lookup.ensures((table, mount_id), Some(observed))
                && authorize.ensures((expected, observed), Ok(lease)),
        out matches Some(Err(error)) ==> exists|observed: L|
            #[trigger] lookup.ensures((table, mount_id), Some(observed))
                && authorize.ensures((expected, observed), Err(error)),
{
    broadcast use vstd::std_specs::hash::group_hash_axioms;
    crate::principal_binding::with_captured_alias(
        aliases, principals, alias, expected,
        |requester: Option<u64>| -> (selected: Result<Option<L>, E>)
            requires requester == expected,
            ensures
                selected == Ok(None) ==> lookup.ensures((table, mount_id), None),
                selected matches Ok(Some(lease)) ==> exists|observed: L|
                    #[trigger] lookup.ensures((table, mount_id), Some(observed))
                        && authorize.ensures((requester, observed), Ok(lease)),
                selected matches Err(error) ==> exists|observed: L|
                    #[trigger] lookup.ensures((table, mount_id), Some(observed))
                        && authorize.ensures((requester, observed), Err(error)),
        {
            crate::storage_lease_requester::resolve_from_live_table(
                table, mount_id, lookup,
                |observed: L| -> (selected: Result<L, E>)
                    requires lookup.ensures((table, mount_id), Some(observed)),
                    ensures authorize.ensures((requester, observed), selected),
                { authorize(requester, observed) },
            )
        },
    )
}

// Specify the pending durable attribution change using the existing
// pinned-audit contract. The audit keeps the captured UID independently
// of the directory observation that permits later storage selection.
fn mount_sync_audit_and_selection<Table, L, E, Observe, Lookup, Authorize>(
    aliases: &std::collections::HashMap<u64, u64>,
    principals: &std::collections::HashMap<u64, u64>,
    alias: &u64, captured: Option<u64>, table: &Table, id: &u64,
    observe_alias: Observe, lookup: Lookup, authorize: Authorize,
) -> (out: (Option<u64>, Option<Result<Option<L>, E>>))
    where Observe: FnOnce() -> Option<u64>, Lookup: FnOnce(&Table, &u64) -> Option<L>,
        Authorize: FnOnce(Option<u64>, L) -> Result<L, E>,
    requires
        vstd::std_specs::hash::hash_map_inv(aliases),
        vstd::std_specs::hash::hash_map_inv(principals),
        lookup.requires((table, id)),
        forall|lease: L| lookup.ensures((table, id), Some(lease))
            ==> authorize.requires((captured, lease)),
    ensures
        out.0 == captured,
        out.1.is_some() == (aliases@.get(*alias) == captured
            && (captured matches Some(uid) ==> principals@.get(uid) == Some(*alias))),
        out.1 matches Some(Ok(Some(lease))) ==> exists|observed: L|
            #[trigger] lookup.ensures((table, id), Some(observed))
                && authorize.ensures((captured, observed), Ok(lease)),
{
    let audit_uid = crate::audit_principal_uid::UidAttribution::Pinned(captured).resolve(observe_alias);
    let selected = select_sync_under_captured_requester(
        aliases, principals, alias, captured, table, id, lookup, authorize,
    );
    (audit_uid, selected)
}

// Administrative sync checks the backing lock, then obtains a fresh permit
// for the same lease before it can produce a completion receipt.
pub(super) fn administrative_sync_receipt<E: Copy, Complete: FnOnce(&u64)>(
    lease: u64, target: u64, backing: u64, backing_lock: u64,
    guard: u64, live: bool, held_callback: u64,
    permit: Option<u64>, authority: Result<(), E>, checkpoint: Result<(), E>, complete: Complete,
) -> (result: Option<Result<u64, E>>)
    requires authority.is_ok() && checkpoint.is_ok() ==> complete.requires((&lease,)),
    ensures
        result.is_some() == (live && guard == backing_lock && held_callback == lease && permit == Some(lease)),
        result == Some(Ok(lease)) ==> complete.ensures((&lease,), ()),
        result matches Some(receipt) ==> receipt == match authority {
            Ok(()) => match checkpoint { Ok(()) => Ok(lease), Err(error) => Err(error) },
            Err(error) => Err(error),
        },
{
    sync_receipt_for_allocation(
        lease, lease, target, backing, backing_lock, guard, live, held_callback,
        permit, authority, checkpoint, complete,
    )
}

fn sync_receipt_for_allocation<E: Copy, Complete: FnOnce(&u64)>(
    mount_id: u64, allocation: u64, target: u64, backing: u64, backing_lock: u64,
    guard: u64, live: bool, held_callback: u64,
    permit: Option<u64>, authority: Result<(), E>, checkpoint: Result<(), E>, complete: Complete,
) -> (result: Option<Result<u64, E>>)
    requires authority.is_ok() && checkpoint.is_ok() ==> complete.requires((&allocation,)),
    ensures
        result.is_some() == (live && guard == backing_lock && held_callback == allocation && permit == Some(allocation)),
        result == Some(Ok(mount_id)) ==> complete.ensures((&allocation,), ()),
        result matches Some(receipt) ==> receipt == match authority {
            Ok(()) => match checkpoint { Ok(()) => Ok(mount_id), Err(error) => Err(error) },
            Err(error) => Err(error),
        },
{
    use crate::storage_callback::{OperationClass, prepare_worker};
    use crate::storage_filesystem::StorageFilesystemOperationV1 as Op;
    let issued = crate::storage_callback::Issued {
        scope: (allocation, target),
        backing: (backing, backing_lock),
    };
    let (scope, issued_backing) = issued.scope_and_backing();
    let backing_with_lock = crate::worker::match_sync_backing(
        (backing, backing_lock), issued_backing,
        |queued: &(u64, u64), issued: &(u64, u64)| -> (matches: bool)
            ensures matches == (*queued == *issued),
        { queued == issued }, (),
    ).ok()?;
    let selected = (scope.0, scope.1, backing_with_lock.0, backing_with_lock.1);
    let worker = prepare_worker(Some(guard), live, selected, Op::Sync,
        |held: &u64, destination: &(u64, u64, u64, u64)| -> (matches: bool)
            ensures matches == (*held == destination.3)
        { *held == destination.3 })?;
    let worker = worker.retain_matching(held_callback,
        |admitted: &u64, destination: &((u64, u64, u64, u64), Op, OperationClass)| -> (matches: bool)
            ensures matches == (*admitted == destination.0.0)
        { *admitted == destination.0.0 })?;
    let (_, receipt) = worker.acquire_and_run(
        |destination: &((u64, u64, u64, u64), Op, OperationClass)| -> (fresh: Option<u64>)
            requires destination.0 == selected
            ensures fresh == permit
        { permit },
        |admitted: &u64, destination: &((u64, u64, u64, u64), Op, OperationClass)| -> (matches: bool)
            ensures matches == (*admitted == destination.0.0)
        { *admitted == destination.0.0 },
        |_: &u64, held: &(Option<u64>, u64), destination: ((u64, u64, u64, u64), Op, OperationClass)|
            -> (receipt: Result<u64, E>)
            requires held == &(Some(guard), held_callback), destination.0 == selected
            ensures receipt == match authority {
                Ok(()) => match checkpoint { Ok(()) => Ok(mount_id), Err(error) => Err(error) },
                Err(error) => Err(error),
            },
                receipt.is_ok() ==> complete.ensures((&allocation,), ()),
        {
            crate::worker::sync_destination(
                destination.0,
                |retained: (u64, u64, u64, u64)| -> (fields: (u64, u64, u64, u64))
                    requires retained == selected,
                    ensures fields == (mount_id, allocation, target, backing),
                { (mount_id, retained.0, retained.1, retained.2) },
                |actual_target: u64, actual_backing: u64| -> (flushed: Result<(), E>)
                    requires actual_target == target, actual_backing == backing
                    ensures flushed == match authority { Ok(()) => checkpoint, Err(error) => Err(error) }
                {
                    crate::durable_explicit_flush::flush_then_checkpoint(
                        (actual_target, actual_backing),
                        |state: (u64, u64)| -> (out: Result<(u64, u64), E>)
                            requires state == (target, backing),
                            ensures out == match authority { Ok(()) => Ok(state), Err(error) => Err(error) },
                        { match authority { Ok(()) => Ok(state), Err(error) => Err(error) } },
                        |state: (u64, u64)| -> (out: Result<(), E>)
                            requires state == (target, backing),
                            ensures out == checkpoint,
                        { checkpoint },
                    )
                },
                |lease: &u64|
                    requires *lease == allocation, complete.requires((&allocation,)),
                    ensures complete.ensures((&allocation,), ()),
                { complete(&allocation) },
            )
        },
    );
    receipt
}

// Consume the exact authorized table row. Its public ID and allocation
// identity remain distinct even when an ID is reused by a later allocation.
fn sync_selected_row<E: Copy, Complete: FnOnce(&u64)>(
    selection: Option<Result<Option<(u64, u64, u64, u64, u64)>, E>>,
    guard: u64, live: bool, held_callback: u64, permit: Option<u64>,
    authority: Result<(), E>, checkpoint: Result<(), E>, complete: Complete,
) -> (out: Option<Result<u64, E>>)
    requires
        authority.is_ok() && checkpoint.is_ok() ==> match selection {
            Some(Ok(Some((_, allocation, _, _, _)))) => complete.requires((&allocation,)),
            _ => true,
        },
    ensures match selection {
        Some(Ok(Some((mount_id, allocation, _, _, lock)))) => {
            &&& out.is_some() == (live && guard == lock
                && held_callback == allocation && permit == Some(allocation))
            &&& (out == Some(Ok(mount_id)) ==> complete.ensures((&allocation,), ()))
            &&& (out matches Some(receipt) ==> receipt == match authority {
                Ok(()) => match checkpoint { Ok(()) => Ok(mount_id), Err(error) => Err(error) },
                Err(error) => Err(error),
            })
        },
        _ => out.is_none(),
    },
{
    let Some(Ok(Some((mount_id, allocation, target, backing, lock)))) = selection
        else { return None; };
    crate::hosted_runtime_work::started_mount_worker_receives_queued_pair(
        ((mount_id, allocation, target, backing, lock), guard),
        held_callback,
        |owned: ((u64, u64, u64, u64, u64), u64), callback: &u64|
            -> (receipt: Option<Result<u64, E>>)
            requires owned == ((mount_id, allocation, target, backing, lock), guard),
                *callback == held_callback,
            ensures
                receipt.is_some() == (live && owned.1 == owned.0.4
                    && *callback == owned.0.1 && permit == Some(owned.0.1)),
                receipt == Some(Ok(owned.0.0)) ==> complete.ensures((&owned.0.1,), ()),
                receipt matches Some(result) ==> result == match authority {
                    Ok(()) => match checkpoint { Ok(()) => Ok(owned.0.0), Err(error) => Err(error) },
                    Err(error) => Err(error),
                },
        {
            let ((id, lease, target, backing, lock), guard) = owned;
            sync_receipt_for_allocation(
                id, lease, target, backing, lock, guard, live, *callback,
                permit, authority, checkpoint, complete,
            )
        },
    )
}

// Preserve the admitted audit identity through the selected row and worker receipt.
fn sync_from_live_registry<Table, Observe, Lookup, Authorize, Complete>(
    aliases: &std::collections::HashMap<u64, u64>,
    principals: &std::collections::HashMap<u64, u64>,
    alias: &u64, requester: Option<u64>, table: &Table, id: &u64,
    observe_alias: Observe, lookup: Lookup, authorize: Authorize, complete: Complete,
    guard: u64, live: bool, held_callback: u64, permit: Option<u64>,
    authority: Result<(), u8>, checkpoint: Result<(), u8>, join_error: Option<u8>,
) -> (out: (Option<u64>, Option<Result<u64, u8>>))
    where Observe: FnOnce() -> Option<u64>,
        Lookup: FnOnce(&Table, &u64) -> Option<(u64, u64, u64, u64, u64)>,
        Authorize: FnOnce(Option<u64>, (u64, u64, u64, u64, u64))
            -> Result<(u64, u64, u64, u64, u64), u8>,
        Complete: FnOnce(&u64),
    requires
        vstd::std_specs::hash::hash_map_inv(aliases),
        vstd::std_specs::hash::hash_map_inv(principals),
        lookup.requires((table, id)),
        forall|row: (u64, u64, u64, u64, u64)| lookup.ensures((table, id), Some(row))
            ==> authorize.requires((requester, row)),
        forall|row: (u64, u64, u64, u64, u64)| #[trigger] lookup.ensures((table, id), Some(row))
            ==> row.0 == *id,
        forall|row: (u64, u64, u64, u64, u64), allowed: (u64, u64, u64, u64, u64)|
            #[trigger] authorize.ensures((requester, row), Ok(allowed)) ==> allowed == row,
        forall|row: (u64, u64, u64, u64, u64)| lookup.ensures((table, id), Some(row))
            && authority.is_ok() && checkpoint.is_ok() ==> complete.requires((&row.1,)),
    ensures
        out.0 == requester,
        join_error matches Some(error) ==> (out.1.is_some() ==> out.1 == Some(Err(error))),
        out.1 matches Some(Ok(mount_id)) ==> {
            &&& aliases@.get(*alias) == requester
            &&& (requester matches Some(uid) ==> principals@.get(uid) == Some(*alias))
            &&& mount_id == *id && join_error.is_none()
            &&& authority.is_ok() && checkpoint.is_ok() && live
            &&& exists|row: (u64, u64, u64, u64, u64)|
                #[trigger] lookup.ensures((table, id), Some(row))
                && authorize.ensures((requester, row), Ok(row))
                && guard == row.4 && held_callback == row.1 && permit == Some(row.1)
                && complete.ensures((&row.1,), ())
        },
{
    let (audit_uid, selection) = mount_sync_audit_and_selection(
        aliases, principals, alias, requester, table, id, observe_alias, lookup, authorize,
    );
    let receipt = sync_selected_row(
        selection, guard, live, held_callback, permit, authority, checkpoint, complete,
    );
    let receipt = match receipt {
        Some(worker) => {
            let joined = if let Some(error) = join_error { Err(error) } else { Ok(worker) };
            Some(crate::mount_shutdown::finish_sync_join(
                id, joined,
                |error: u8| -> (refusal: u8) ensures refusal == error { error },
                || -> (wrong_mount: u8) ensures wrong_mount == 255 { 255 },
            ))
        },
        None => None,
    };
    (audit_uid, receipt)
}

// A direct store's mount receipt observes each authoritative barrier and
// the subsequent index checkpoint on its selected backing.
fn mount_sync_after_direct_barriers(
    mount_id: u64, allocation: u64, target: u64, backing: u64, lock: u64,
    guard: u64, live: bool, callback: u64, permit: Option<u64>,
    arena: Result<(), u8>, representations: Result<(), u8>, roots: Result<(), u8>,
    volume: Option<u64>, volume_barrier: Result<(), u8>, checkpoint: Result<(), u8>,
    arena_matches: bool, roots_match: bool, representations_match: bool, backing_error: u8,
) -> (receipt: Option<Result<u64, u8>>)
    ensures receipt == if live && guard == lock && callback == allocation && permit == Some(allocation) {
        Some(if !arena_matches || !roots_match || !representations_match { Err(backing_error) } else { match arena {
            Err(error) => Err(error),
            Ok(()) => match representations {
                Err(error) => Err(error),
                Ok(()) => match roots {
                    Err(error) => Err(error),
                    Ok(()) => match if volume.is_some() { volume_barrier } else { Ok(()) } {
                        Err(error) => Err(error),
                        Ok(()) => match checkpoint { Ok(()) => Ok(mount_id), Err(error) => Err(error) },
                    },
                },
            },
        } })
    } else { None },
{
    let backing_result = crate::durable_explicit_flush::retain_flush_backing(
        volume,
        |_: &Option<u64>| -> (result: Result<(), u8>)
            ensures result == if arena_matches && roots_match && representations_match { Ok(()) } else { Err(backing_error) },
        {
            crate::durable_explicit_flush::validate_authority_backing(
                arena_matches, roots_match, representations_match, backing_error,
            )
        },
    );
    let authority = match backing_result {
        Err(error) => Err(error),
        Ok(selected_volume) => {
            assert(selected_volume == volume);
            crate::durable_explicit_flush::flush_direct_authority(
                || -> (out: Result<(), u8>) ensures out == arena { arena },
                || -> (out: Result<(), u8>) ensures out == representations { representations },
                || -> (out: Result<(), u8>) ensures out == roots { roots },
                || -> (out: Result<(), u8>)
                    ensures out == if volume.is_some() { volume_barrier } else { Ok(()) },
                {
                    crate::durable_explicit_flush::flush_selected_volume(
                        selected_volume,
                        |selected: u64| -> (result: Result<(), u8>)
                            requires selected_volume == Some(selected),
                            ensures result == volume_barrier,
                        { volume_barrier },
                    )
                },
            )
        },
    };
    sync_receipt_for_allocation(
        mount_id, allocation, target, backing, lock, guard, live, callback,
        permit, authority, checkpoint, |_| (),
    )
}

/// A mount using a prepared volume boundary can acknowledge only once
/// namespace publication and both barriers have reached that same backing.
fn mount_sync_after_prepared_volume_footer(
    id: u64, lease: u64, volume: u64, boundary: crate::hosted_volume_footer::Boundary,
    checkpoint: Result<(), u8>,
    namespace: Result<(), u8>, records: Result<(), u8>, write_footer: Result<(), u8>,
    flush_footer: Result<(), u8>,
) -> (receipt: Result<u64, u8>)
    ensures receipt.is_ok() ==> receipt == Ok(id) && namespace.is_ok() && records.is_ok()
        && write_footer.is_ok() && flush_footer.is_ok() && checkpoint.is_ok(),
{
    let durable = |selected: u64| -> (result: Result<(), u8>)
        requires selected == volume,
        ensures result.is_ok() ==> records.is_ok() && write_footer.is_ok() && flush_footer.is_ok(),
    {
        let backing = (selected, boundary);
        let mut confirmed = crate::hosted_volume_footer::FlushState::Required;
        let record_barrier = |same: &(u64, crate::hosted_volume_footer::Boundary)| -> (out: Result<(), u8>)
            requires *same == backing, ensures out == records,
        { records };
        let footer_write = |same: &(u64, crate::hosted_volume_footer::Boundary)| -> (out: Result<(), u8>)
            requires *same == backing, ensures out == write_footer,
        { write_footer };
        let footer_barrier = |same: &(u64, crate::hosted_volume_footer::Boundary)| -> (out: Result<(), u8>)
            requires *same == backing, ensures out == flush_footer,
        { flush_footer };
        let result = crate::hosted_volume_footer::confirm_prepared(
            &mut confirmed, &backing, record_barrier, footer_write, footer_barrier,
        );
        proof {
            if let Ok(value) = result {
                assert(value == ());
                assert(result == Ok(()));
                assert(record_barrier.ensures((&backing,), Ok(())));
                assert(footer_write.ensures((&backing,), Ok(())));
                assert(footer_barrier.ensures((&backing,), Ok(())));
            }
        }
        result
    };
    let authority = crate::hosted_volume_reclaim_cleanup::sync_published(volume,
        |original: u64| -> (out: Result<u64, u8>)
            ensures out == match namespace { Ok(()) => Ok(original), Err(error) => Err(error) },
        { match namespace { Ok(()) => Ok(original), Err(error) => Err(error) } },
        durable,
    );
    let retained = crate::durable_explicit_flush::flush_then_checkpoint(
        volume,
        |selected: u64| -> (result: Result<u64, u8>)
            ensures result == match authority { Ok(()) => Ok(selected), Err(error) => Err(error) },
        { match authority { Ok(()) => Ok(selected), Err(error) => Err(error) } },
        |selected: u64| -> (result: Result<(), u8>)
            requires selected == volume, ensures result == checkpoint,
        { checkpoint },
    );
    crate::worker::sync_receipt(id, &lease, retained, |_| ())
}

/// A validated cache and a successful rebuild expose the same arena authority.
pub(crate) fn recover_mount_sync_arena(
    cached: Option<u64>, scanned: Result<u64, u8>, published: Result<(), u8>, durable_arena: u64,
) -> (recovered: Result<u64, u8>)
    requires
        cached.is_some() ==> cached == Some(durable_arena),
        scanned.is_ok() ==> scanned == Ok(durable_arena),
    ensures
        recovered == if cached.is_some() {
            Ok(durable_arena)
        } else {
            match scanned {
                Err(error) => Err(error),
                Ok(_) => match published {
                    Ok(()) => Ok(durable_arena),
                    Err(error) => Err(error),
                },
            }
        },
{
    crate::checkpoint_rebuild::select(
        cached,
        || -> (out: Result<u64, u8>) ensures out == scanned { scanned },
        |_: &u64| -> (out: Result<(), u8>) ensures out == published { published },
    )
}

fn windows_probe_receives_the_selected_lease_endpoint(lease: &(u64, u64)) -> (selection: (&(u64, u64), u64))
    ensures selection == (lease, lease.1),
{
    crate::mount_retirement::select_endpoint_probe(
        lease,
        |lease: &(u64, u64)| -> (path: u64) ensures path == lease.1, { lease.1 },
        |path: u64| -> (probe_target: u64) ensures probe_target == path, { path },
    )
}

// The completed probe must have been constructed for this lease's callback
// path before its result can supply an endpoint witness.
fn windows_endpoint_witness<E>(
    lease: &(u64, u64), launch: impl FnOnce(u64) -> u64,
    observe: impl FnOnce(u64) -> Result<(), E>,
) -> (witness: Result<&(u64, u64), E>)
    requires
        launch.requires((lease.1,)),
        forall|work: u64| #[trigger] launch.ensures((lease.1,), work) ==> observe.requires((work,)),
    ensures
        exists|work: u64, outcome: Result<(), E>|
            #[trigger] launch.ensures((lease.1,), work) && #[trigger] observe.ensures((work,), outcome)
            && witness == match outcome { Ok(()) => Ok(lease), Err(error) => Err(error) },
{
    let (selected, work) = crate::mount_retirement::select_endpoint_probe(
        lease,
        |lease: &(u64, u64)| -> (path: u64) ensures path == lease.1 { lease.1 },
        launch,
    );
    assert(launch.ensures((lease.1,), work));
    let outcome = observe(work);
    assert(observe.ensures((work,), outcome));
    let absent = crate::mount_retirement::EndpointAbsent::observe(selected, outcome)?;
    Ok(absent.into_lease())
}

// The blocking probe contributes absence only when it completed and the
// native observation reported absence. Worker and native errors are distinct.
fn windows_blocking_probe_hands_off_absence<JoinError, L>(
    joined: Result<Result<bool, u8>, JoinError>, lease: L, join_error: u8,
) -> (witness: Result<Option<L>, u8>)
    ensures witness == match joined {
        Ok(Ok(false)) => Ok(Some(lease)),
        Ok(Ok(true)) => Ok(None),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(join_error),
    },
{
    let observed = crate::mount_retirement::joined_worker_result(
        joined,
        |_: JoinError| -> (error: u8) ensures error == join_error { join_error },
    );
    crate::mount_retirement::settle_endpoint_probe(observed, lease)
}

// The outer timeout cannot convert a still-present endpoint or a probe error
// into the absence evidence that retirement requires.
fn windows_endpoint_wait_witness<E, Elapsed>(
    lease: &(u64, u64), wait: Result<Result<(), E>, Elapsed>, timeout_error: E,
) -> (witness: Result<&(u64, u64), E>)
    ensures witness == match wait {
        Ok(Ok(())) => Ok(lease),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(timeout_error),
    },
{
    windows_endpoint_witness(
        lease,
        |path: u64| -> (work: u64) ensures work == path { path },
        |work: u64| -> (outcome: Result<(), E>)
            requires work == lease.1,
            ensures outcome == match wait { Ok(observed) => observed, Err(_) => Err(timeout_error) },
        {
            crate::mount_retirement::endpoint_wait_result(
                wait,
                |_: Elapsed| -> (error: E) ensures error == timeout_error { timeout_error },
            )
        },
    )
}

// A finite prefix of the bounded wait either reaches the first terminal
// observation or has seen only presence. In the latter case it has no receipt.
fn windows_endpoint_probe_prefix<L: Copy>(
    samples: &[Result<Result<bool, u8>, u8>], lease: L, join_error: u8,
) -> (out: Option<(usize, Result<L, u8>)>)
    ensures
        match out {
            None => forall|i: int| 0 <= i < samples.len() ==> #[trigger] samples@[i] == Ok(Ok(true)),
            Some((terminal, result)) => {
                &&& terminal < samples.len()
                &&& forall|i: int| 0 <= i < terminal ==> #[trigger] samples@[i] == Ok(Ok(true))
                &&& match samples@[terminal as int] {
                    Ok(Ok(false)) => result == Ok(lease),
                    Ok(Err(error)) => result == Err(error),
                    Err(_) => result == Err(join_error),
                    Ok(Ok(true)) => false,
                }
            },
        },
{
    let mut i = 0;
    while i < samples.len()
        invariant
            i <= samples.len(),
            forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true)),
        decreases samples.len() - i,
    {
        match windows_blocking_probe_hands_off_absence(samples[i], lease, join_error) {
            Ok(Some(witness)) => return Some((i, Ok(witness))),
            Err(error) => return Some((i, Err(error))),
            Ok(None) => { i += 1; },
        }
    }
    None
}

// Convert the first terminal blocking-probe observation to the exact nested
// wait result. A prefix containing only presence can end only by timeout.
pub(super) fn windows_endpoint_wait_from_prefix(
    samples: &[Result<Result<bool, u8>, u8>], join_error: u8,
) -> (wait: Result<Result<(), u8>, ()>)
    ensures
        (forall|i: int| 0 <= i < samples.len() ==> #[trigger] samples@[i] == Ok(Ok(true))) ==> wait == Err(()),
        wait == Ok(Ok(())) ==> exists|i: int|
            0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
            && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
        forall|i: int| 0 <= i < samples.len()
            && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true)))
            ==> match #[trigger] samples@[i] {
                Ok(Ok(false)) => wait == Ok(Ok(())),
                Ok(Err(error)) => wait == Ok(Err(error)),
                Err(_) => wait == Ok(Err(join_error)),
                Ok(Ok(true)) => true,
            },
{
    let terminal = windows_endpoint_probe_prefix(samples, (), join_error);
    let wait = match terminal {
        Some((_, Ok(()))) => Ok(Ok(())),
        Some((_, Err(error))) => Ok(Err(error)),
        None => Result::Err(()),
    };
    proof {
        if let Some((j, result)) = terminal {
            assert(samples@[j as int] != Ok(Ok(true)));
            if wait == Ok(Ok(())) {
                assert(result.is_ok());
                assert(samples@[j as int] == Ok(Ok(false)));
                assert(exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                    && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true)))) by {
                    assert(samples@[j as int] == Ok(Ok(false)));
                }
            }
        }
        assert forall|i: int| 0 <= i < samples.len()
            && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true)))
            implies match #[trigger] samples@[i] {
                Ok(Ok(false)) => wait == Ok(Ok(())),
                Ok(Err(error)) => wait == Ok(Err(error)),
                Err(_) => wait == Ok(Err(join_error)),
                Ok(Ok(true)) => true,
            } by {
            if samples@[i] != Ok(Ok(true)) {
                match terminal {
                    None => { assert(samples@[i] == Ok(Ok(true))); },
                    Some((j, _)) => {
                        if i < j {
                            assert(samples@[i] == Ok(Ok(true)));
                        } else if j < i {
                            assert(samples@[j as int] == Ok(Ok(true)));
                        }
                    },
                }
            }
        }
    }
    wait
}

// Interpret a captured wait trace through the same timeout and witness
// decisions as the runtime. A still-present prefix can only expire.
pub(super) fn windows_endpoint_witness_from_prefix<'a>(
    samples: &[Result<Result<bool, u8>, u8>], lease: &'a (u64, u64),
    join_error: u8, timeout_error: u8,
) -> (witness: Result<&'a (u64, u64), u8>)
    ensures
        witness.is_ok() ==> witness == Ok(lease) && exists|i: int|
            0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
            && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
        (forall|i: int| 0 <= i < samples.len() ==> #[trigger] samples@[i] == Ok(Ok(true)))
            ==> witness == Err(timeout_error),
        forall|i: int| 0 <= i < samples.len()
            && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true)))
            ==> match #[trigger] samples@[i] {
                Ok(Ok(false)) => witness == Ok(lease),
                Ok(Err(error)) => witness == Err(error),
                Err(_) => witness == Err(join_error),
                Ok(Ok(true)) => true,
            },
{
    let terminal = windows_endpoint_probe_prefix(samples, lease.0, join_error);
    let wait: Result<Result<(), u8>, ()> = match terminal {
        Some((_, Ok(_))) => Ok(Ok(())),
        Some((_, Err(error))) => Ok(Err(error)),
        None => Err(()),
    };
    assert(terminal.is_none() ==> wait == Err(()));
    let witness = windows_endpoint_wait_witness(lease, wait, timeout_error);
    proof {
        if let Some((j, result)) = terminal {
            assert(samples@[j as int] != Ok(Ok(true)));
            if witness.is_ok() {
                assert(result.is_ok());
                assert(samples@[j as int] == Ok(Ok(false)));
                assert(exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                    && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true)))) by {
                    assert(samples@[j as int] == Ok(Ok(false)));
                }
            }
        }
        assert forall|i: int| 0 <= i < samples.len()
            && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true)))
            implies match #[trigger] samples@[i] {
                Ok(Ok(false)) => witness == Ok(lease),
                Ok(Err(error)) => witness == Err(error),
                Err(_) => witness == Err(join_error),
                Ok(Ok(true)) => true,
            } by {
            if samples@[i] != Ok(Ok(true)) {
                match terminal {
                    None => { assert(samples@[i] == Ok(Ok(true))); },
                    Some((j, _)) => {
                        if i < j {
                            assert(samples@[i] == Ok(Ok(true)));
                        } else if j < i {
                            assert(samples@[j as int] == Ok(Ok(true)));
                        }
                    },
                }
            }
        }
    }
    witness
}

// The Windows pre-cleanup observation passes the exact listener and
// connection evidence on success. A timeout or probe error stops the adapter.
fn windows_endpoint_observation_preserves_drain(
    endpoint: Result<(), String>, listener: u64, connections: u64,
) -> (outcome: Result<(u64, u64), String>)
    ensures match endpoint {
        Ok(()) => outcome == Ok((listener, connections)),
        Err(error) => outcome == Err(error),
    },
{
    crate::mount_retirement::endpoint_observed(endpoint, (listener, connections))
}

// Compose the Windows wait gate with the same receipt path used after
// native drain. Success still requires matching observations for this lease.
pub(super) fn windows_mount_revocation_receipt<V>(
    endpoint: Result<u64, String>, callbacks: &State, connections: &State,
    callback_matches: bool, connection_matches: bool,
    id: u64, lease: u64, listener: u64, exit: &Result<V, ()>, current: Option<u64>,
    drain_error: String, replaced: String, cleanup: Result<(), String>, removed: bool, absent: bool,
    removal_error: String,
) -> (receipt: Result<u64, String>)
    ensures receipt == match endpoint {
        Err(error) => Err(error),
        Ok(endpoint_lease) => if callbacks.parts() != (true, 0usize) || connections.parts() != (true, 0usize)
            || !callback_matches || !connection_matches || endpoint_lease != lease || exit.is_ok() || listener != lease {
                Err(drain_error)
            } else {
                match current {
                    None => Ok(id),
                    Some(other) if other != lease => Err(replaced),
                    Some(_) => match cleanup {
                        Err(error) => Err(error),
                        Ok(()) => if removed && absent { Ok(id) } else { Err(removal_error) },
                    },
                }
            },
    },
{
    let endpoint_lease = endpoint?;
    crate::hosted_runtime_work::native_mount_revocation_receipt(
        callbacks, connections, callback_matches, connection_matches, endpoint_lease == lease, id, lease, listener,
        exit, current, drain_error, replaced, cleanup, removed, absent, removal_error,
    )
}

// Status and sync require a live target. Explicit revoke uses its separate
// target selector. Neither selector can turn the absent entry into a lease.
pub(super) fn refuse_missing_mount_management<L>(
    selected: Result<Option<L>, String>, missing: String, revoke_missing: String, stale: String,
) -> (result: (Result<L, String>, Result<L, String>))
    requires selected == Ok(None),
    ensures result == (Err(missing), Err(revoke_missing)),
{
    let ghost expected = missing;
    let ghost expected_revoke = revoke_missing;
    let live = crate::storage_lease_requester::require_live_entry(
        selected,
        || -> (error: String) ensures error == expected { missing },
        stale,
        |_: &L| -> (live: bool) requires false { false },
    );
    let revoke = crate::mount_retirement::retirement_target(
        Ok(None),
        || -> (error: String) ensures error == expected_revoke { revoke_missing },
    );
    (live, revoke)
}

// Compose the Unix receipt with the fresh-table gate and exact-ID lookup.
fn revoked_mount_is_missing_after_unix_restart<V, P, Table, L, PendingEmpty, LiveEmpty, Lookup, Authorize>(
    callbacks: &State, connections: &State, callback_matches: bool, connection_matches: bool,
    id: u64, lease: u64, listener: u64, exit: &Result<V, ()>, current: Option<u64>,
    drain_error: String, replaced: String, cleanup: Result<(), String>, removed: bool, absent: bool,
    removal_error: String, pending: P, live: Table,
    pending_empty: PendingEmpty, live_empty: LiveEmpty, lookup: Lookup, authorize: Authorize,
    missing: String, revoke_missing: String, stale: String,
) -> (result: Result<Option<(Result<L, String>, Result<L, String>)>, String>)
    where PendingEmpty: FnOnce(&P) -> bool, LiveEmpty: FnOnce(&Table) -> bool,
        Lookup: FnOnce(&Table, &u64) -> Option<L>, Authorize: FnOnce(L) -> Result<L, String>,
    requires pending_empty.requires((&pending,)), live_empty.requires((&live,)),
        live_empty.ensures((&live,), true) ==> lookup.requires((&live, &id)),
        live_empty.ensures((&live,), true) ==> forall|entry: L|
            !lookup.ensures((&live, &id), Some(entry)),
    ensures result.is_ok() ==> callbacks.parts() == (true, 0usize)
            && connections.parts() == (true, 0usize)
            && callback_matches && connection_matches && exit.is_err() && listener == lease,
        result.is_ok() ==> match current {
            None => true,
            Some(observed) => observed == lease && cleanup.is_ok() && removed && absent,
        },
        result matches Ok(Some(refused)) ==> refused == (Err(missing), Err(revoke_missing))
            && pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), true),
{
    let receipt = crate::hosted_runtime_work::native_mount_revocation_receipt(
        callbacks, connections, callback_matches, connection_matches, true,
        id, lease, listener, exit, current, drain_error, replaced, cleanup, removed, absent, removal_error,
    )?;
    assert(receipt == id);
    let selected = crate::lease_model::fresh_boot_mount_lookup(
        pending, live, &receipt, pending_empty, live_empty, lookup, authorize,
    );
    let Some(selected) = selected else { return Ok(None); };
    assert(selected == Ok(None));
    Ok(Some(refuse_missing_mount_management(selected, missing, revoke_missing, stale)))
}

// Windows also requires an endpoint observation for the retiring lease.
fn revoked_mount_is_missing_after_windows_restart<V, P, Table, L, PendingEmpty, LiveEmpty, Lookup, Authorize>(
    endpoint: Result<u64, String>, callbacks: &State, connections: &State, callback_matches: bool, connection_matches: bool,
    id: u64, lease: u64, listener: u64, exit: &Result<V, ()>, current: Option<u64>,
    drain_error: String, replaced: String, cleanup: Result<(), String>, removed: bool, absent: bool,
    removal_error: String, pending: P, live: Table,
    pending_empty: PendingEmpty, live_empty: LiveEmpty, lookup: Lookup, authorize: Authorize,
    missing: String, revoke_missing: String, stale: String,
) -> (result: Result<Option<(Result<L, String>, Result<L, String>)>, String>)
    where PendingEmpty: FnOnce(&P) -> bool, LiveEmpty: FnOnce(&Table) -> bool,
        Lookup: FnOnce(&Table, &u64) -> Option<L>, Authorize: FnOnce(L) -> Result<L, String>,
    requires pending_empty.requires((&pending,)), live_empty.requires((&live,)),
        live_empty.ensures((&live,), true) ==> lookup.requires((&live, &id)),
        live_empty.ensures((&live,), true) ==> forall|entry: L|
            !lookup.ensures((&live, &id), Some(entry)),
    ensures endpoint matches Err(error) ==> result == Err(error),
        result.is_ok() ==> callbacks.parts() == (true, 0usize)
            && connections.parts() == (true, 0usize)
            && callback_matches && connection_matches && endpoint == Ok(lease) && exit.is_err() && listener == lease,
        result.is_ok() ==> match current {
            None => true,
            Some(observed) => observed == lease && cleanup.is_ok() && removed && absent,
        },
        result matches Ok(Some(refused)) ==> refused == (Err(missing), Err(revoke_missing))
            && pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), true),
{
    let receipt = windows_mount_revocation_receipt(
        endpoint, callbacks, connections, callback_matches, connection_matches,
        id, lease, listener, exit, current, drain_error, replaced, cleanup, removed, absent, removal_error,
    )?;
    assert(receipt == id);
    let selected = crate::lease_model::fresh_boot_mount_lookup(
        pending, live, &receipt, pending_empty, live_empty, lookup, authorize,
    );
    let Some(selected) = selected else { return Ok(None); };
    assert(selected == Ok(None));
    Ok(Some(refuse_missing_mount_management(selected, missing, revoke_missing, stale)))
}

// A timed-out or failed endpoint observation cannot produce a retirement
// acknowledgement for a selected, still-registered lease.
fn endpoint_refusal_withholds_retirement_receipt(
    mount: u64, root: u64, endpoint: Result<(), String>,
) -> (receipt: Result<u64, String>)
    requires endpoint.is_err(),
    ensures receipt == Err(endpoint.unwrap_err()),
{
    use crate::mount_retirement::{RegistryObservation, cleanup_and_acknowledge, cleanup_mount_resources};
    cleanup_and_acknowledge(mount, &root, RegistryObservation::Selected, String::new(),
        |path: &u64| -> (outcome: Result<(), String>)
            requires path == &root
            ensures outcome == endpoint
        {
            cleanup_mount_resources(path, &root,
                |_: &u64| -> (result: Result<(), String>) ensures result == endpoint { endpoint },
                |_: &u64| -> (result: Result<(), String>) ensures result == Ok(()) { Ok(()) },
                |_: &u64| -> (result: Result<(), String>) ensures result == Ok(()) { Ok(()) },
                |_: &u64| -> (result: Result<(), String>) ensures result == Ok(()) { Ok(()) },
            )
        },
        |id: &u64, path: &u64| -> (removed: Result<(), String>)
            requires id == &mount, path == &root
            ensures removed == Ok(())
        { Ok(()) },
    )
}

// Volume queries have no serialization guard. Both permits must belong
// to this lease before the worker can read from its selected backing.
fn mount_volume_checks_both_permits(
    lease: u64, backing: u64, callback: u64, fresh: Option<u64>,
) -> (result: Option<(u64, u64)>)
    ensures result == if callback == lease && fresh == Some(lease) {
        Some((lease, backing))
    } else { None },
{
    let selected = (lease, backing);
    let worker = crate::worker::Worker::new((), selected).retain_matching(
        callback,
        |permit: &u64, selected: &(u64, u64)| -> (matches: bool)
            ensures matches == (*permit == selected.0)
        { *permit == selected.0 },
    )?;
    let (_, result) = worker.acquire_and_run(
        |selected: &(u64, u64)| -> (admission: Option<u64>)
            requires *selected == (lease, backing)
            ensures admission == fresh
        { fresh },
        |permit: &u64, selected: &(u64, u64)| -> (matches: bool)
            ensures matches == (*permit == selected.0)
        { *permit == selected.0 },
        |_: &u64, held: &((), u64), selected: (u64, u64)| -> (read: (u64, u64))
            requires held.1 == callback, selected == (lease, backing)
            ensures read == selected
        { selected },
    );
    result
}

}
