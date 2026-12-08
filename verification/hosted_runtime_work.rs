//! Compose production admission, shutdown, release and the drain observation.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

fn mount_shutdown_signal_uses_the_sealed_lease<L, Callbacks, Connections, Signal>(
    lease: &L, callbacks: Callbacks, connections: Connections, signal: Signal,
)
    where Callbacks: FnOnce(&L), Connections: FnOnce(&L), Signal: FnOnce(&L),
    requires
        callbacks.requires((lease,)),
        callbacks.ensures((lease,), ()) ==> connections.requires((lease,)),
        callbacks.ensures((lease,), ()) && connections.ensures((lease,), ())
            ==> signal.requires((lease,)),
    ensures callbacks.ensures((lease,), ()), connections.ensures((lease,), ()),
        signal.ensures((lease,), ()),
{
    crate::mount_shutdown::seal_before_signal(lease, callbacks, connections, signal)
}

// A started task receives exactly the queued resources and callback permit.
fn started_mount_worker_receives_queued_pair<P, C>(payload: P, callback: C)
    -> (parts: (P, C))
    ensures parts == (payload, callback),
{
    crate::worker::handoff(crate::worker::Queued::new(payload, callback),
        |work: crate::worker::Queued<P, C>| -> (parts: (P, C))
            ensures parts == work.binding()
        { work.into_parts() })
}

// The exact mount receives the completion update after a successful sync.
fn complete_mount_sync<I, L, E, Complete>(id: I, lease: &L, complete: Complete)
    -> (result: Result<I, E>)
    where Complete: FnOnce(&L),
    requires complete.requires((lease,)),
    ensures result == Ok(id), complete.ensures((lease,), ()),
{
    crate::worker::sync_receipt(id, lease, Ok(()), complete)
}

// The native flush callback must receive the target paired with this backing.
fn mount_sync_selects_backing(id: u64, lease: &u64, target: u64, backing: u64, observed: bool)
    -> (receipt: Result<u64, (u64, u64)>)
    ensures receipt == if observed { Ok(id) } else { Err((target, backing)) },
{
    crate::worker::sync_selected(id, lease, target, backing,
        |selected: u64, store: u64| -> (result: Result<(), (u64, u64)>)
            ensures result == if observed { Ok(()) } else { Err((selected, store)) }
        { if observed { Ok(()) } else { Err((selected, store)) } },
        |_| (),
    )
}

// Administrative sync checks the backing lock, then obtains a fresh permit
// for the same lease before it can produce a completion receipt.
fn administrative_sync_receipt<E>(
    lease: u64, backing_lock: u64, guard: u64, live: bool, held_callback: u64,
    permit: Option<u64>, completion: Result<(), E>,
) -> (result: Option<Result<u64, E>>)
    ensures
        result.is_some() == (live && guard == backing_lock && held_callback == lease && permit == Some(lease)),
        result matches Some(receipt) ==> receipt == match completion {
            Ok(()) => Ok(lease), Err(error) => Err(error),
        },
{
    use crate::storage_callback::{OperationClass, prepare_worker};
    use crate::storage_filesystem::StorageFilesystemOperationV1 as Op;
    let worker = prepare_worker(Some(guard), live, (lease, backing_lock), Op::Sync,
        |held: &u64, destination: &(u64, u64)| -> (matches: bool)
            ensures matches == (*held == destination.1)
        { *held == destination.1 })?;
    let worker = worker.retain_matching(held_callback,
        |admitted: &u64, destination: &((u64, u64), Op, OperationClass)| -> (matches: bool)
            ensures matches == (*admitted == destination.0.0)
        { *admitted == destination.0.0 })?;
    worker.run_matching(permit,
        |admitted: &u64, destination: &((u64, u64), Op, OperationClass)| -> (matches: bool)
            ensures matches == (*admitted == destination.0.0)
        { *admitted == destination.0.0 },
        |_: &u64, _: &(Option<u64>, u64), destination: ((u64, u64), Op, OperationClass)|
            -> (receipt: Result<u64, E>)
            ensures receipt == match completion { Ok(()) => Ok(destination.0.0), Err(error) => Err(error) },
        { crate::worker::sync_receipt(destination.0.0, &destination.0.0, completion, |_| ()) },
    )
}

// The same lease reaches the backend and completion callback, and only
// after the worker's final gate accepts the retained effect.
fn admitted_mount_sync<G, P, L, I: Copy, E, Compare, Sync, Complete>(
    guard: G, permit: Option<P>, lease: &L, id: I,
    compare: Compare, sync: Sync, complete: Complete,
) -> (result: Option<Result<I, E>>)
    where Compare: FnOnce(&P, &&L) -> bool,
        Sync: FnOnce(&P, &G, &L) -> Result<(), E>, Complete: FnOnce(&L),
    requires
        permit matches Some(ref admitted) ==> compare.requires((admitted, &lease)),
        permit matches Some(ref admitted) ==> sync.requires((admitted, &guard, lease)),
        complete.requires((lease,)),
    ensures
        permit.is_none() ==> result.is_none(),
        forall|admitted: P| permit == Some(admitted) && compare.ensures((&admitted, &lease), false)
            && !compare.ensures((&admitted, &lease), true) ==> result.is_none(),
        result matches Some(Ok(receipt)) ==> receipt == id && complete.ensures((lease,), ())
            && exists|admitted: P| permit == Some(admitted)
                && sync.ensures((&admitted, &guard, lease), Ok(())),
        result matches Some(Err(error)) ==> exists|admitted: P| permit == Some(admitted)
            && sync.ensures((&admitted, &guard, lease), Err(error)),
{
    let run = |admitted: &P, held: &G, selected: &L| -> (receipt: Result<I, E>)
        requires permit == Some(*admitted), *held == guard, selected == lease,
        ensures match receipt {
            Ok(value) => value == id && sync.ensures((admitted, held, selected), Ok(()))
                && complete.ensures((selected,), ()),
            Err(error) => sync.ensures((admitted, held, selected), Err(error)),
        },
    {
        let completion = sync(admitted, held, selected);
        let ghost observed = completion;
        let receipt = crate::worker::sync_receipt(id, selected, completion, complete);
        proof {
            match observed {
                Ok(value) => {
                    assert(observed == Ok(value));
                    assert(sync.ensures((admitted, held, selected), observed));
                },
                Err(error) => {
                    assert(observed == Err(error));
                    assert(sync.ensures((admitted, held, selected), observed));
                },
            }
        }
        receipt
    };
    crate::worker::Worker::new(guard, lease).run_matching(permit, compare, run)
}

// A bit per failing stage gives the report a distinguishable error value
// for every combination of successful and failed shutdown operations.
fn shutdown_failure_coverage(mount: bool, mcp: bool, pack: bool, close: bool)
    -> (result: Result<(),u8>)
    ensures result == if !mount && !mcp && !pack && !close {
        Ok(())
    } else {
        Err(((if mount { 1u8 } else { 0u8 }) + (if mcp { 2u8 } else { 0u8 })
            + (if pack { 4u8 } else { 0u8 }) + (if close { 8u8 } else { 0u8 })) as u8)
    },
{
    let producers = crate::mount_shutdown::combine_producer_results(
        if mount { Err(1u8) } else { Ok(()) },
        if mcp { Err(2u8) } else { Ok(()) },
        |a: u8,b: u8| -> (combined: u8) requires a == 1 && b == 2, ensures combined == 3 { a + b },
    );
    let storage = crate::retained_shutdown_outcome::pack_and_close(
        if pack { Err(4u8) } else { Ok(()) },
        if close { Err(8u8) } else { Ok(()) },
        |a: u8,b: u8| -> (combined: u8) requires a == 4 && b == 8, ensures combined == 12 { a + b },
    );
    crate::retained_shutdown_outcome::finish(
        storage, producers.err(),
        |durable: u8,producer: u8| -> (combined: u8)
            requires durable <= 12 && producer <= 3, ensures combined == durable + producer
        { durable + producer },
        |earlier: u8| -> (reported: u8) ensures reported == earlier { earlier },
    )
}

// If all four shutdown operations fail, each reaches the final report
// through the same functions used by native shutdown and finalization.
fn report_all_shutdown_failures<
    E,
    Producers: FnOnce(E,E) -> E,
    Storage: FnOnce(E,E) -> E,
    Report: FnOnce(E,E) -> E,
>(
    mount: E, mcp: E, pack: E, close: E,
    producers: Producers, storage: Storage, report: Report,
) -> (result: Result<(),E>)
    requires producers.requires((mount,mcp)), storage.requires((pack,close)),
        forall|producer: E, durable: E| producers.ensures((mount,mcp), producer)
            && storage.ensures((pack,close), durable) ==> report.requires((durable,producer)),
    ensures result matches Err(reported) && exists|producer: E, durable: E|
        producers.ensures((mount,mcp), producer) && storage.ensures((pack,close), durable)
            && report.ensures((durable,producer), reported),
{
    let producer_result = crate::mount_shutdown::combine_producer_results(Err(mount), Err(mcp), producers);
    let durable_result = crate::retained_shutdown_outcome::pack_and_close(Err(pack), Err(close), storage);
    crate::retained_shutdown_outcome::finish(durable_result, producer_result.err(), report, |error| error)
}

// Join both producer results, then carry an ancillary failure through a
// successful retained pack and close.
fn successful_pack_reports_producer_failures<E, Both: FnOnce(E,E) -> E, Report: FnOnce(E) -> E>(
    mounts: Result<(),E>, mcp: Result<(),E>, both: Both, report: Report,
) -> (result: Result<(),E>)
    requires match (mounts, mcp) {
        (Err(first), Err(second)) => both.requires((first,second))
            && forall|error: E| both.ensures((first,second), error) ==> report.requires((error,)),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => report.requires((error,)),
        (Ok(()), Ok(())) => true,
    },
    ensures match (mounts, mcp) {
        (Err(first), Err(second)) => result matches Err(reported) && exists|error: E|
            both.ensures((first,second), error) && report.ensures((error,), reported),
        (Err(error), Ok(())) | (Ok(()), Err(error)) =>
            result matches Err(reported) && report.ensures((error,), reported),
        (Ok(()), Ok(())) => result == Ok(()),
    },
{
    let producers = crate::mount_shutdown::combine_producer_results(mounts, mcp, both);
    let mut pending = None;
    if let Err(error) = producers {
        crate::retained_shutdown_outcome::record(&mut pending, error, |previous, _| previous);
    }
    crate::retained_shutdown_outcome::finish(Ok(()), pending, |error, _| error, report)
}

// Compose retained custody's error recording with a successful pack and close.
fn report_retained_shutdown_failures<E, Merge: FnOnce(E,E) -> E, Report: FnOnce(E) -> E>(
    first: E, second: E, merge: Merge, report: Report,
) -> (result: Result<(),E>)
    requires merge.requires((first,second)),
        forall|error: E| merge.ensures((first,second), error) ==> report.requires((error,)),
    ensures result matches Err(reported) && exists|error: E|
        merge.ensures((first,second), error) && report.ensures((error,), reported),
{
    let mut pending = None;
    crate::retained_shutdown_outcome::record(&mut pending, first, |previous, error| previous);
    crate::retained_shutdown_outcome::record(&mut pending, second, merge);
    crate::retained_shutdown_outcome::finish(Ok(()), pending, |error, _| error, report)
}

// A later successful cleanup cannot mask the earlier failure on shutdown.
fn mount_retirement_preserves_first_failure<R,E,Report: FnOnce(Vec<E>) -> String>(
    prior: E, receipt: R, report: Report,
) -> (outcome: Result<(),String>)
    requires forall|errors: Vec<E>| errors@ == seq![prior] ==> report.requires((errors,)),
    ensures outcome matches Err(error)
        && exists|errors: Vec<E>| errors@ == seq![prior] && report.ensures((errors,), error),
{
    let mut failures = Vec::<E>::new();
    crate::mount_shutdown::record_retirement(&mut failures, Err::<R,E>(prior));
    crate::mount_shutdown::record_retirement(&mut failures, Ok(receipt));
    crate::mount_shutdown::finish_retirement(failures, report)
}

fn rename_parent_sync_requires_destination<E, Source: FnOnce() -> Result<(), E>>(
    destination: Result<(), E>, sync_source: Source,
) -> (result: Result<(), E>)
    requires destination.is_ok() ==> sync_source.requires(()),
    ensures
        result.is_ok() ==> destination.is_ok() && sync_source.ensures((), result),
        destination.is_err() ==> result == destination,
{
    crate::mount_edit_receipt::flush_after_replace(destination, sync_source)
}

fn unexpected_mount_recovery_keeps_intent<P, F>(
    path: P, previous: [u8; 32], current: [u8; 32], file: F,
) -> (receipt: Option<bool>)
    requires previous != current,
    ensures receipt.is_none(),
{
    use crate::mount_file_recovery::{Mode, select};
    select(path, Mode::RemoveFile, Some(previous), Some((current, file))).requires_receipt()
}

fn close_before_finishing(state: &mut State) -> (drained: bool)
    requires old(state).parts().1 > 0,
    ensures
        final(state).parts().0,
        final(state).parts().1 as int == old(state).parts().1 as int - 1,
        drained == (old(state).parts().1 == 1),
{
    state.close();
    let awaiting = state.drained();
    assert(!awaiting);
    let late = state.admit();
    assert(!late);
    let last = state.release();
    let drained = state.drained();
    assert(last == Some(drained));
    drained
}

// Mount selection consumes the lifecycle gate observation and keeps the
// exact kernel passed to the native snapshot adapter.
fn select_shutdown_mounts<K, L, Snapshot: FnOnce(K) -> Vec<L>, Seal: Fn(&L)>(
    lifecycle: &State, kernel: K, snapshot: Snapshot, seal: Seal,
) -> (result: Option<Vec<L>>)
    requires
        lifecycle.parts() == (true, 0usize) ==> snapshot.requires((kernel,)),
        forall|leases: Vec<L>, i: int| snapshot.ensures((kernel,), leases)
            && 0 <= i < leases@.len() ==> seal.requires((&leases[i],)),
    ensures
        result.is_some() == (lifecycle.parts() == (true, 0usize)),
        result matches Some(mounts) ==>
            (exists|leases: Vec<L>| snapshot.ensures((kernel,), leases) && mounts@ == leases@)
            && (forall|i: int| 0 <= i < mounts@.len() ==> seal.ensures((&mounts[i],), ())),
{
    let Some(drained) = lifecycle.observe_drain() else { return None; };
    let select = |source: K| -> (mounts: Vec<L>)
        requires source == kernel,
        ensures
            exists|leases: Vec<L>| snapshot.ensures((kernel,), leases) && mounts@ == leases@,
            forall|i: int| 0 <= i < mounts@.len() ==> seal.ensures((&mounts[i],), ()),
    { crate::mount_shutdown::select_and_seal(source, snapshot, seal) };
    Some(drained.select(kernel, select))
}

// Shutdown closes issuance, finishes outstanding issuances, then closes
// both gates of each resulting lease before draining any of them.
// No lease can be admitted
// between the issuance drain and storage finalization.
fn shutdown_mounts_before_storage(
    issuance: &mut State,
    leases: &mut Vec<(State, State)>,
    issuance_count: usize,
)
    requires old(issuance).parts().1 == issuance_count,
    ensures
        final(issuance).parts() == (true, 0usize),
        final(leases)@.len() == old(leases)@.len(),
        forall |i: int| 0 <= i < final(leases)@.len() ==>
            (#[trigger] final(leases)@[i].0.parts()) == (true, 0usize)
                && final(leases)@[i].1.parts() == (true, 0usize),
{
    issuance.close();
    drain_sealed_mount(issuance, issuance_count, ());
    let rejected = issuance.admit();
    assert(!rejected);

    let mut i = 0;
    while i < leases.len()
        invariant
            0 <= i <= leases@.len(),
            leases@.len() == old(leases)@.len(),
            forall |j: int| 0 <= j < i ==>
                (#[trigger] leases@[j].0.parts()).0 && leases@[j].1.parts().0,
        decreases leases@.len() - i,
    {
        let lease = &mut leases[i];
        lease.0.close();
        lease.1.close();
        i += 1;
    }

    let mut i = 0;
    while i < leases.len()
        invariant
            0 <= i <= leases@.len(),
            leases@.len() == old(leases)@.len(),
            forall |j: int| 0 <= j < leases@.len() ==>
                (#[trigger] leases@[j].0.parts()).0 && leases@[j].1.parts().0,
            forall |j: int| 0 <= j < i ==>
                (#[trigger] leases@[j].0.parts()) == (true, 0usize)
                    && leases@[j].1.parts() == (true, 0usize),
        decreases leases@.len() - i,
    {
        assert(leases@[i as int].0.parts().0);
        let lease = &mut leases[i];
        let callbacks = lease.0.active_count();
        drain_sealed_mount(&mut lease.0, callbacks, ());
        let connections = lease.1.active_count();
        drain_sealed_mount(&mut lease.1, connections, ());
        i += 1;
    }
}

// Once the production gate seals, an arbitrary number of existing
// admissions can drain, and no intervening admission changes that count.
fn drain_sealed_mount<T>(state: &mut State, mut remaining: usize, id: T) -> (receipt: T)
    requires old(state).parts() == (true, remaining),
    ensures final(state).parts() == (true, 0usize), receipt == id,
{
    while remaining > 0
        invariant state.parts() == (true, remaining),
        decreases remaining,
    {
        let awaiting = state.drained();
        assert(!awaiting);
        let late = state.admit();
        assert(!late);
        let released = state.release();
        assert(released.is_some());
        remaining -= 1;
    }
    let acknowledged = state.observe_drain();
    assert(acknowledged.is_some());
    let late = state.admit();
    assert(!late);
    match acknowledged {
        Some(observation) => observation.acknowledge(id),
        None => { assert(false); id },
    }
}

fn retry_mount_cleanup(
    endpoint: Result<(), u64>, manifest: Result<(), u64>, directory: Result<(), u64>,
) -> (result: Result<(), u64>)
    ensures result == if endpoint.is_err() && endpoint != Err(0) { endpoint }
        else if manifest.is_err() && manifest != Err(0) { manifest }
        else if directory == Err(0) { Ok(()) } else { directory },
{
    use crate::mount_retirement::absent_is_removed;
    let normalize = |outcome: Result<(), u64>| -> (normalized: Result<(), u64>)
        ensures normalized == if outcome == Err(0) { Ok(()) } else { outcome }
    {
        absent_is_removed(outcome, matches!(outcome, Err(0)))
    };
    normalize(endpoint)?;
    normalize(manifest)?;
    normalize(directory)
}

/// A known endpoint failure survives both later cleanup stages unchanged.
fn failed_endpoint_preserves_mount_cleanup_error<E, Manifest, Directory>(
    error: E, root: u64, manifest: Manifest, directory: Directory,
) -> (result: Result<(), E>)
    where Manifest: FnOnce(&u64) -> Result<(), E>, Directory: FnOnce(&u64) -> Result<(), E>,
    ensures result == Err(error),
{
    let manifest_result = crate::mount_retirement::remove_after(Err(error), &root, manifest);
    crate::mount_retirement::remove_after(manifest_result, &root, directory)
}

fn successful_endpoint_forwards_root_to_manifest_and_directory(
    root: u64, manifest: Result<(), String>, directory: Result<(), String>,
) -> (result: Result<(), String>)
    ensures result == match manifest { Err(error) => Err(error), Ok(()) => directory },
{
    use crate::mount_retirement::remove_after;
    let removed = remove_after(Ok(()), &root, |selected: &u64| -> (out: Result<(), String>)
        requires *selected == root
        ensures out == manifest
    { manifest });
    remove_after(removed, &root, |selected: &u64| -> (out: Result<(), String>)
        requires *selected == root
        ensures out == directory
    { directory })
}

// The replacement observed by the registry does not authorize path cleanup
// for a different lease, even after the old lease has fully drained.
fn refuse_replaced_mount_registry_slot<Cleanup, Remove>(
    current: u64, retired: u64, replaced: String, cleanup: Cleanup, remove: Remove,
) -> (result: Result<bool, String>)
    where Cleanup: FnOnce(&u64) -> Result<(), String>, Remove: FnOnce(&u64, &u64) -> Result<(), String>,
    requires current != retired,
    ensures result == Err(replaced),
{
    let observation = crate::mount_retirement::RegistryObservation::observe(Some(current), &retired,
        |left: &u64, right: &u64| -> (matches: bool) ensures matches == (*left == *right)
        { *left == *right });
    crate::mount_retirement::cleanup_before_removal(&retired, &retired, observation, replaced, cleanup, remove)
}

fn finish_selected_mount_receipt<I, L, Cleanup, Remove>(id: I, lease: &L,
    cleanup: Cleanup, remove: Remove) -> (receipt: Result<I, String>)
    where Cleanup: FnOnce(&L) -> Result<(), String>, Remove: FnOnce(&I, &L) -> Result<(), String>,
    requires cleanup.requires((lease,)),
        cleanup.ensures((lease,), Ok(())) ==> remove.requires((&id, lease)),
    ensures match receipt {
        Ok(confirmed) => confirmed == id && cleanup.ensures((lease,), Ok(()))
            && remove.ensures((&id, lease), Ok(())),
        Err(error) => cleanup.ensures((lease,), Err(error))
            || cleanup.ensures((lease,), Ok(())) && remove.ensures((&id, lease), Err(error)),
    },
{
    let outcome = crate::mount_retirement::cleanup_before_removal(&id, lease,
        crate::mount_retirement::RegistryObservation::Selected, String::new(), cleanup, remove);
    crate::mount_retirement::retirement_receipt(id, outcome)
}

fn finish_drained_mount<I, L, Cleanup, Remove>(
    state: &mut State, remaining: usize, id: I, lease: &L, observation: crate::mount_retirement::RegistryObservation, replaced: String, cleanup: Cleanup, remove: Remove,
) -> (result: (I, Result<bool, String>))
    where Cleanup: FnOnce(&L) -> Result<(), String>, Remove: FnOnce(&I, &L) -> Result<(), String>,
    requires
        old(state).parts() == (true, remaining),
        observation is Selected ==> cleanup.requires((lease,)),
        observation is Selected && cleanup.ensures((lease,), Ok(()))
            ==> remove.requires((&id, lease)),
    ensures
        final(state).parts() == (true, 0usize),
        result.0 == id,
        result.1 == Ok(true) ==> cleanup.ensures((lease,), Ok(()))
            && remove.ensures((&id, lease), Ok(())),
        observation is Absent ==> result.1 == Ok(false),
        observation is Replacement ==> result.1 == Err(replaced),
        observation is Selected ==> (match result.1 {
            Err(error) => cleanup.ensures((lease,), Err(error))
                || cleanup.ensures((lease,), Ok(())) && remove.ensures((&id, lease), Err(error)),
            Ok(cleaned) => cleaned,
        }),
{
    let (id, lease) = drain_sealed_mount(state, remaining, (id, lease));
    let invoked = crate::mount_retirement::cleanup_before_removal(&id, lease, observation, replaced, cleanup, remove);
    (id, invoked)
}

// Connection handlers and their detached native workers have separate
// gates. Neither can be admitted after sealing. The retirement receipt
// follows both drains and is bound to the same lease. Drain callbacks
// first, as in native retirement. Listener exit before observing the
// connection drain is enforced by the native adapter.
fn finish_mount_connections<I, L, Cleanup, Remove>(
    connections: &mut State, callbacks: &mut State,
    connection_count: usize, callback_count: usize,
    id: I, lease: &L, observation: crate::mount_retirement::RegistryObservation, replaced: String, cleanup: Cleanup, remove: Remove,
) -> (receipt: (I, Result<bool, String>))
    where Cleanup: FnOnce(&L) -> Result<(), String>, Remove: FnOnce(&I, &L) -> Result<(), String>,
    requires
        old(connections).parts().1 == connection_count,
        old(callbacks).parts().1 == callback_count,
        observation is Selected ==> cleanup.requires((lease,)),
        observation is Selected && cleanup.ensures((lease,), Ok(()))
            ==> remove.requires((&id, lease)),
    ensures
        final(connections).parts() == (true, 0usize),
        final(callbacks).parts() == (true, 0usize),
        receipt.0 == id,
        receipt.1 == Ok(true) ==> cleanup.ensures((lease,), Ok(()))
            && remove.ensures((&id, lease), Ok(())),
        observation is Absent ==> receipt.1 == Ok(false),
        observation is Replacement ==> receipt.1 == Err(replaced),
        observation is Selected ==> (match receipt.1 {
            Err(error) => cleanup.ensures((lease,), Err(error))
                || cleanup.ensures((lease,), Ok(())) && remove.ensures((&id, lease), Err(error)),
            Ok(cleaned) => cleaned,
        }),
{
    callbacks.close();
    connections.close();
    drain_sealed_mount(callbacks, callback_count, ());
    drain_sealed_mount(connections, connection_count, ());
    let (id, lease) = acknowledge_mount_drains(callbacks, connections, (id, lease)).unwrap();
    let invoked = crate::mount_retirement::cleanup_before_removal(&id, lease, observation, replaced, cleanup, remove);
    (id, invoked)
}

// The receipt consumer receives both observations and preserves the
// exact mount subject passed into cleanup.
fn acknowledge_mount_drains<T>(callback_gate: &State, connection_gate: &State, subject: T)
    -> (receipt: Option<T>)
    ensures
        receipt.is_some() == (callback_gate.parts() == (true, 0usize)
            && connection_gate.parts() == (true, 0usize)),
        receipt.is_some() ==> receipt == Some(subject),
{
    let Some(callback) = callback_gate.observe_drain() else { return None; };
    let Some(connection) = connection_gate.observe_drain() else { return None; };
    connection.acknowledge_matching(callback, true, true, subject)
}

fn refuse_mismatched_mount_drain<T>(callback_gate: &State, connection_gate: &State,
    callback_matches: bool, connection_matches: bool, subject: T) -> (receipt: Option<T>)
    ensures
        receipt.is_some() == (callback_gate.parts() == (true, 0usize)
            && connection_gate.parts() == (true, 0usize) && callback_matches && connection_matches),
        receipt.is_some() ==> receipt == Some(subject),
{
    let callback = callback_gate.observe_drain()?;
    let connection = connection_gate.observe_drain()?;
    connection.acknowledge_matching(callback, connection_matches, callback_matches, subject)
}

// Follow the native receipt path from the two observed gates through slot
// identity, cleanup and confirmed removal under the issue lock.
fn native_mount_revocation_receipt(
    callbacks: &State, connections: &State, callback_matches: bool, connection_matches: bool,
    id: u64, lease: u64, listener: Option<u64>, current: Option<u64>,
    drain_error: String, replaced: String, cleanup: Result<(), String>, removal: Result<(), String>,
) -> (receipt: Result<u64, String>)
    ensures receipt == if callbacks.parts() != (true, 0usize) || connections.parts() != (true, 0usize)
        || !callback_matches || !connection_matches || listener != Some(lease) { Err(drain_error) } else {
        match current {
            None => Ok(id),
            Some(other) if other != lease => Err(replaced),
            Some(_) => match cleanup {
                Err(error) => Err(error),
                Ok(()) => match removal { Err(error) => Err(error), Ok(()) => Ok(id) },
            },
        }
    },
{
    use crate::mount_retirement::{RegistryObservation, cleanup_before_removal, retirement_receipt};
    let Some((confirmed, retired)) = crate::mount_retirement::acknowledge_listener_drain(
        listener == Some(lease), (id, lease),
        |subject: (u64, u64)| -> (result: Option<(u64, u64)>)
            requires subject == (id, lease),
            ensures result == if callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
                && callback_matches && connection_matches { Some(subject) } else { None },
        {
            refuse_mismatched_mount_drain(
                callbacks, connections, callback_matches, connection_matches, subject,
            )
        },
    ) else { return Err(drain_error); };
    let observation = RegistryObservation::observe(current, &retired,
        |left: &u64, right: &u64| -> (matches: bool) ensures matches == (*left == *right)
        { *left == *right });
    let outcome = cleanup_before_removal(&confirmed, &retired, observation, replaced,
        |selected: &u64| -> (out: Result<(), String>) requires *selected == lease
            ensures out == cleanup
        { cleanup },
        |receipt_id: &u64, selected: &u64| -> (out: Result<(), String>)
            requires *receipt_id == id, *selected == lease
            ensures out == removal
        { removal },
    );
    retirement_receipt(confirmed, outcome)
}

// A mount callback has separate permits for its lifetime and its backend entry.
// Closing before backend admission rejects the entry even with a retained lease.
fn close_before_mount_effect(state: &mut State)
    requires old(state).parts() == (false, 0usize),
    ensures final(state).parts() == (true, 0usize),
{
    let callback = state.admit_if(|| -> (accepted: bool) ensures accepted { true });
    assert(callback);
    state.close();
    let late = state.admit_if(|| true);
    assert(!late);
    let drained = state.drained();
    assert(!drained);
    let after_callback = state.release();
    assert(after_callback == Some(true));
    let drained = state.drained();
    assert(drained);
}

fn expired_mount_admission_keeps_count(state: &mut State, live: bool) -> (admitted: bool)
    requires old(state).parts().1 < usize::MAX,
    ensures
        admitted == (!old(state).parts().0 && live),
        final(state).parts().0 == old(state).parts().0,
        final(state).parts().1 as int == old(state).parts().1 as int
            + if admitted { 1int } else { 0int },
{
    state.admit_if(|| -> (accepted: bool) ensures accepted == live { live })
}

// The blocking worker retains both counts even if the asynchronous waiter
// is cancelled. The model checks that closing and dropping the first permit
// do not authorize cleanup.
fn close_during_mount_effect(state: &mut State)
    requires old(state).parts() == (false, 0usize),
    ensures final(state).parts() == (true, 0usize),
{
    let callback = state.admit();
    assert(callback);
    let effect = state.admit();
    assert(effect);
    state.close();
    let late = state.admit();
    assert(!late);
    let drained = state.drained();
    assert(!drained);
    let after_effect = state.release_for_drain();
    assert(after_effect == Some(false));
    let drained = state.drained();
    assert(!drained);
    let after_callback = state.release_for_drain();
    assert(after_callback == Some(true));
    let drained = state.drained();
    assert(drained);
}

// Administrative sync and filesystem callbacks move the counted permit
// alongside the serialization guard and the exact effect.
fn mount_worker_retains_admission<G, P, E, R, F>(
    guard: G, permit: P, effect: E, sink: F,
) -> (result: R)
    where F: FnOnce(&(G, P), E) -> R,
    requires sink.requires((&(guard, permit), effect)),
    ensures sink.ensures((&(guard, permit), effect), result),
{
    crate::worker::Worker::new(guard, effect).retain(permit).run(sink)
}

// A queued worker that reaches the gate after sealing cannot invoke its sink.
fn refuse_queued_mount_effect<G, P, E, R, F>(
    state: &mut State, guard: G, callback: P, effect: E, sink: F,
) -> (result: Option<R>)
    where F: FnOnce(&(), &(G, P), E) -> R,
    requires old(state).parts().0,
    ensures result.is_none(), final(state).parts() == old(state).parts(),
{
    let permit = state.admit_permit(|| -> (accepted: bool) ensures accepted { true }, || ());
    crate::worker::Worker::new(guard, effect).retain(callback)
        .run_matching(permit, |_, _| true, sink)
}

// A transport accepted before the listener sees shutdown still needs admission
// from the sealed connection gate before it can start any handler.
fn sealed_mount_listener_closes_accepted_stream<S, Close>(
    gate: &mut State, owner: u64, stream: S, close: Close,
) -> (task: Option<(u64, S, ())>)
    where Close: FnOnce(S),
    requires old(gate).parts().0, close.requires((stream,)),
    ensures task.is_none(), close.ensures((stream,), ()), final(gate).parts() == old(gate).parts(),
{
    let permit = gate.admit_permit(|| -> (live: bool) ensures live { true }, || ());
    crate::mount_retirement::handoff_connection(
        Some(owner), stream,
        || -> (admission: Option<()>) ensures admission == permit { permit }, close,
    )
}

// The scheduling adapter puts authority in the queued task and gives the
// caller only the waiter. Cancelling that waiter cannot drain a sealed gate.
fn cancelled_mount_waiter_keeps_queued_admission<P, W>(
    state: &mut State, payload: P, waiter: W,
) -> (queued: P)
    requires old(state).parts() == (false, 1usize),
    ensures queued == payload, final(state).parts() == (true, 1usize),
{
    let (_cancelled_waiter, queued) = crate::worker::handoff(payload,
        |work: P| -> (scheduled: (W, P)) ensures scheduled == (waiter, work)
        { (waiter, work) });
    state.close();
    let drain = state.observe_drain();
    assert(drain.is_none());
    queued
}

// A discarded job never acquires an effect permit. Releasing its callback
// permit can complete a sealed drain exactly when no peer work remains.
fn discard_queued_mount_callback(state: &mut State, peers: usize) -> (drained: bool)
    requires old(state).parts().0, old(state).parts().1 as int == peers as int + 1,
    ensures final(state).parts() == (true, peers), drained == (peers == 0),
{
    let permit = state.admit_permit(|| -> (live: bool) ensures live { true }, || ());
    assert(permit.is_none());
    let notified = state.release_for_drain();
    assert(notified == Some(peers == 0));
    state.drained()
}

fn last_mount_worker_release_notifies_retirement<Notify: FnOnce()>(state: &mut State, notify: Notify)
    requires old(state).parts() == (true, 1usize), notify.requires(()),
    ensures final(state).parts() == (true, 0usize), notify.ensures((), ()),
{
    let released = state.release_and_notify(notify);
    assert(released.is_some());
    let receipt = state.observe_drain();
    assert(receipt.is_some());
}

fn mount_waiter_is_registered_before_observing_drain(state: &State)
    -> (result: (bool, Option<crate::runtime_work_state::DrainObservation>))
    ensures result.0, result.1.is_some() == (state.parts() == (true, 0usize)),
{
    crate::runtime_work_state::register_then_observe(state, false,
        |_: bool| -> (registered: bool) ensures registered { true },
        |gate: &State, registered: &bool| -> (drained: Option<crate::runtime_work_state::DrainObservation>)
            requires *registered
            ensures drained.is_some() == (gate.parts() == (true, 0usize))
        { gate.observe_drain() },
    )
}

// A permit is present, but the gate identity comparator refuses it.
fn refuse_wrong_mount_gate<G, E, P, R, F, M>(
    guard: G, effect: E, permit: P, compare: M, sink: F,
) -> (result: Option<R>)
    where F: FnOnce(&P, &G, E) -> R, M: FnOnce(&P, &E) -> bool,
    requires
        compare.requires((&permit, &effect)),
        !compare.ensures((&permit, &effect), true),
        sink.requires((&permit, &guard, effect)),
    ensures result.is_none(),
{
    crate::worker::Worker::new(guard, effect).run_matching(Some(permit), compare, sink)
}

// The scheduler can let revoke seal after effect admission and before the
// worker enters its sink. Neither admission count can disappear on sealing.
fn finish_admitted_mount_effect<G, P, E, R, F>(
    state: &mut State, peers: usize, guard: G, callback: P, effect: E, sink: F,
) -> (result: R)
    where F: FnOnce(&(), &(G, P), E) -> R,
    requires
        peers as int + 2 <= usize::MAX,
        !old(state).parts().0,
        old(state).parts().1 as int == peers as int + 1,
        sink.requires((&(), &(guard, callback), effect)),
    ensures
        final(state).parts() == (true, peers),
        sink.ensures((&(), &(guard, callback), effect), result),
{
    let permit = state.admit_permit(|| -> (accepted: bool) ensures accepted { true }, || ());
    assert(permit.is_some());
    state.close();
    let drain = state.observe_drain();
    assert(drain.is_none());
    let result = crate::worker::Worker::new(guard, effect)
        .retain(callback)
        .run_matching(permit, |_, _| -> (matches: bool) ensures matches { true }, sink);
    let after_effect = state.release_for_drain();
    assert(after_effect == Some(false));
    let drain = state.observe_drain();
    assert(drain.is_none());
    let after_callback = state.release_for_drain();
    assert(after_callback == Some(peers == 0));
    let drain = state.observe_drain();
    assert(drain.is_some() == (peers == 0));
    result.unwrap()
}

// Compose the admitted worker, drain acknowledgement, and replacement
// listener under the replacement credential mismatch assumption.
fn revoke_mount_then_restart<'a, G, P, E, R, F, I, L, Q, Cleanup, Remove, S: ?Sized, Hash, Compare>(
    state: &mut State, connections: &mut State, peers: usize, connection_count: usize,
    guard: G, callback: P, effect: E, sink: F,
    revoked_id: I, revoked: &'a L, observation: crate::mount_retirement::RegistryObservation, replaced: String, cleanup: Cleanup, remove: Remove, replacement: &'a L,
    request_id: Q,
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    replacement_live: bool,
    replacement_digest: &[u8; 32],
    previous_credential: &S,
    previous_digest: [u8; 32],
    hash: Hash,
    compare: Compare,
    old_listener_attempts: usize,
) -> (result: (R, I, Result<bool, String>, (Q, crate::storage_callback::Admission<&'a L, crate::storage_filesystem::StorageFilesystemOperationV1>)))
    where F: FnOnce(&(), &(G, P), E) -> R, Cleanup: FnOnce(&L) -> Result<(), String>, Remove: FnOnce(&I, &L) -> Result<(), String>,
        Hash: FnOnce(&S) -> [u8; 32], Compare: FnOnce(&[u8; 32], &[u8; 32]) -> bool,
    requires
        peers as int + 2 <= usize::MAX,
        old(connections).parts().1 == connection_count,
        !old(state).parts().0,
        old(state).parts().1 as int == peers as int + 1,
        sink.requires((&(), &(guard, callback), effect)),
        observation is Selected ==> cleanup.requires((revoked,)),
        observation is Selected && cleanup.ensures((revoked,), Ok(()))
            ==> remove.requires((&revoked_id, revoked)),
        replacement_live ==> hash.requires((previous_credential,)),
        replacement_live ==> forall|digest: [u8; 32]| hash.ensures((previous_credential,), digest)
            ==> digest == previous_digest,
        replacement_live ==> replacement_digest@ != previous_digest@,
        replacement_live ==> compare.requires((replacement_digest, &previous_digest)),
        replacement_live ==> forall|digest: [u8; 32]|
            compare.ensures((replacement_digest, &digest), true) ==> replacement_digest@ == digest@,
    ensures
        final(state).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
        sink.ensures((&(), &(guard, callback), effect), result.0),
        result.1 == revoked_id,
        result.2 == Ok(true) ==> cleanup.ensures((revoked,), Ok(()))
            && remove.ensures((&revoked_id, revoked), Ok(())),
        observation is Absent ==> result.2 == Ok(false),
        observation is Replacement ==> result.2 == Err(replaced),
        observation is Selected ==> (match result.2 {
            Err(error) => cleanup.ensures((revoked,), Err(error))
                || cleanup.ensures((revoked,), Ok(())) && remove.ensures((&revoked_id, revoked), Err(error)),
            Ok(cleaned) => cleaned,
        }),
        result.3.0 == request_id,
        !(result.3.1 is Accepted),
{
    let completed = finish_admitted_mount_effect(state, peers, guard, callback, effect, sink);
    let (receipt, cleanup) = finish_mount_connections(
        connections, state, connection_count, peers, revoked_id, revoked, observation, replaced, cleanup, remove,
    );
    refuse_after_mount_receipt(state, old_listener_attempts);
    let admission = crate::lease_model::previous_credential_cannot_enter_fresh_listener(
        request_id, replacement, operation, replacement_live, true,
        replacement_digest, previous_credential, previous_digest, hash, compare,
    );
    (completed, receipt, cleanup, admission)
}

// After acknowledgement, both new backend admission and continued reply
// transport polling are fenced, for any number of subsequent attempts.
fn refuse_after_mount_receipt(state: &mut State, mut attempts: usize)
    requires old(state).parts() == (true, 0usize),
    ensures final(state).parts() == (true, 0usize),
{
    while attempts != 0
        invariant state.parts() == (true, 0usize),
        decreases attempts,
    {
        let admitted = state.admit();
        assert(!admitted);
        let stale_notice = refuse_closed_mount_reply(state, false);
        assert(stale_notice.is_none());
        let result_reply = refuse_closed_mount_reply(state, true);
        assert(result_reply.is_none());
        attempts -= 1;
    }
}

fn refuse_closed_mount_reply(state: &State, requires_live: bool) -> (result: Option<()>)
    requires state.parts().0,
    ensures result.is_none(),
{
    let observed = state.while_open(|| {
        crate::storage_callback::poll_reply(requires_live, || (), |_| None)
    });
    crate::storage_callback::finish_reply_poll(observed)
}

fn sealed_mount_reply_returns_terminal_denial(state: &State, requires_live: bool, denial: u64)
    -> (result: Result<(), u64>)
    requires state.parts().0,
    ensures result == Err(denial),
{
    let observed = refuse_closed_mount_reply(state, requires_live);
    let ready = match observed { Some(()) => Some(Ok(())), None => None };
    crate::storage_callback::transport_poll_result(
        ready, || -> (out: Result<(), u64>) ensures out == Err(denial) { Err(denial) },
    )
}

// The fixed stale response may survive expiry only while this gate is open.
fn expired_mount_reply_result(state: &State, requires_live: bool, marker: u64)
    -> (result: Option<u64>)
    ensures result == if state.parts().0 || requires_live { None } else { Some(marker) },
{
    let observed = state.while_open(|| -> (out: Option<u64>)
        ensures out == if requires_live { None } else { Some(marker) }
    {
        crate::storage_callback::poll_reply(
            requires_live, || -> (value: u64) ensures value == marker { marker },
            |_| -> (expired: Option<u64>) ensures expired.is_none() { None },
        )
    });
    crate::storage_callback::finish_reply_poll(observed)
}

fn expire_mount_reply_before_poll<T, P, L>(
    poll: P, expired: L,
) -> (result: Option<T>)
    where P: FnOnce() -> T, L: FnOnce(P) -> Option<T>,
    requires expired.requires((poll,)), forall|out: Option<T>| expired.ensures((poll,), out) ==> out.is_none(),
    ensures result.is_none(),
{
    crate::storage_callback::poll_reply(true, poll, expired)
}

// A failure with the stale code but any other message still goes through
// expiry. It cannot disclose the extra message after the deadline.
fn expire_nonconstant_mount_failure<T, P, L>(
    code: String, message: String, stale_message: &str, poll: P, expired: L,
) -> (result: Option<T>)
    where P: FnOnce() -> T, L: FnOnce(P) -> Option<T>,
    requires
        code@ != "stale-lease"@ || message@ != stale_message@,
        expired.requires((poll,)),
        forall|out: Option<T>| expired.ensures((poll,), out) ==> out.is_none(),
    ensures result.is_none(),
{
    let outcome = crate::mount_wire_reply::StorageFilesystemOutcomeV2::Failure(
        crate::mount_wire_reply::StorageFilesystemFailureV1 { code, message },
    );
    let requires_live = outcome.requires_live_lease(stale_message);
    assert(requires_live);
    crate::storage_callback::poll_reply(requires_live, poll, expired)
}

// Volume queries have no serialization guard. The counted callback permit
// still travels with the issued backing through the synchronous sink.
fn mount_volume_retains_admission<P, B, R, F>(
    permit: P, backing: B, sink: F,
) -> (result: R)
    where F: FnOnce(&P, B) -> R,
    requires sink.requires((&permit, backing)),
    ensures sink.ensures((&permit, backing), result),
{
    crate::worker::Worker::new(permit, backing).run(sink)
}

// Model the ownership of one already-counted diagnostic after handoff.
// Rust supplies the two Arc references in the native router and worker.
struct DiagnosticOwners {
    router: bool,
    worker: bool,
}

impl DiagnosticOwners {
    spec fn live(&self) -> bool {
        self.router || self.worker
    }

    fn release_owner(&mut self, worker: bool, state: &mut State)
        requires
            if worker { old(self).worker } else { old(self).router },
            old(state).parts().1 > 0,
        ensures
            final(self).router == (old(self).router && worker),
            final(self).worker == (old(self).worker && !worker),
            final(state).parts().0 == old(state).parts().0,
            final(state).parts().1 as int == old(state).parts().1 as int
                - if final(self).live() { 0int } else { 1int },
    {
        if worker { self.worker = false; } else { self.router = false; }
        if !self.worker && !self.router {
            let released = state.release();
            assert(released.is_some());
        }
    }
}

fn close_during_shared_diagnostic(state: &mut State, worker_exits_first: bool)
    requires old(state).parts() == (false, 0usize),
    ensures final(state).parts() == (true, 0usize),
{
    let admitted = state.admit();
    assert(admitted);
    let mut owners = DiagnosticOwners { router: true, worker: true };
    state.close();
    let late = state.admit();
    assert(!late);
    owners.release_owner(worker_exits_first, state);
    let awaiting = state.drained();
    assert(!awaiting);
    owners.release_owner(!worker_exits_first, state);
    let drained = state.drained();
    assert(drained);
}

// A successful prefix poll accepted by the transport does not authorize
// another poll for the body after this lease's fence has closed.
fn seal_between_reply_polls<T, U, P: FnOnce() -> T, B: FnOnce() -> U>(
    state: &mut State, prefix: P, body: B,
) -> (result: Option<T>)
    requires !old(state).parts().0, prefix.requires(()),
    ensures final(state).parts() == (true, old(state).parts().1),
        result matches Some(value) && prefix.ensures((), value),
{
    let prefix_result = state.while_open(prefix);
    state.close();
    let body_result = state.while_open(body);
    assert(body_result.is_none());
    prefix_result
}

// Exercise the actual frame cursor with a partially accepted prefix, then
// close the same work gate before offering another part or flushing.
fn seal_after_mount_reply_progress<T, W, F>(
    state: &mut State, prefix: &[u8; 4], body: &[u8], written: usize,
    write: W, flush: F,
) -> (result: Option<(Option<T>, Option<T>)>)
    where W: FnOnce(&[u8]) -> T, F: FnOnce() -> T,
    requires !old(state).parts().0, 0 < written <= 4,
        forall|bytes: &[u8]| write.requires((bytes,)),
    ensures final(state).parts() == (true, old(state).parts().1),
        result == Some((None, None)),
{
    let cursor = crate::storage_callback::ReplyCursor::new(prefix, body);
    assert(cursor.offered_len() == 4);
    let advanced = cursor.advance(written);
    state.close();
    let remaining = advanced?.next();
    let write_result = match remaining {
        Some(bytes) => state.while_open(|| write(bytes)),
        None => None,
    };
    let flush_result = state.while_open(flush);
    Some((write_result, flush_result))
}

}
