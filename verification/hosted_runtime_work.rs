//! Compose production admission, shutdown, release and the drain observation.
use crate::hosted_mount_admission::hosted_mount_registry_history::{MountRegistryChange, mount_registry_after};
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

// The same queued resources and borrowed callback permit reach the worker.
pub(super) fn started_mount_worker_receives_queued_pair<P, C, R, Run>(payload: P, callback: C, run: Run)
    -> (result: R)
    where Run: FnOnce(P, &C) -> R,
    requires run.requires((payload, &callback)),
    ensures run.ensures((payload, &callback), result),
{
    crate::worker::Queued::schedule(payload, callback,
        |work: crate::worker::Queued<P, C>| -> (result: R)
            requires run.requires((work.binding().0, &work.binding().1))
            ensures run.ensures((work.binding().0, &work.binding().1), result)
        { work.run(run) })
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
    { crate::mount_shutdown::select_and_seal(source, snapshot, seal).into_leases() };
    drained.select_matching(true, kernel, select)
}

// A locked traversal need not assume it visited every key. Distinct
// observed keys, membership and a matching table count suffice.
proof fn complete_mount_snapshot_keys<L>(live: Map<u128, L>, keys: Seq<u128>)
    requires
        keys.no_duplicates(),
        keys.len() == live.dom().len(),
        forall|i: int| 0 <= i < keys.len() ==> live.contains_key(#[trigger] keys[i]),
    ensures keys.to_set() == live.dom(),
{
    keys.unique_seq_to_set();
    assert forall|key: u128| #[trigger] keys.to_set().contains(key) implies
        live.dom().contains(key) by {
        let i = choose|i: int| 0 <= i < keys.len() && keys[i] == key;
        assert(live.contains_key(keys[i]));
    };
    vstd::set_lib::lemma_subset_equality(keys.to_set(), live.dom());
}

// Snapshot collection is allowed only after the same lifecycle has
// drained and the snapshot adapter accepts its table's reservation guard.
fn select_guarded_shutdown_mounts<L: Copy, Seal: Fn(&L)>(
    lifecycle: &State, table: u64, guard: u64, owner: u64,
    rows: Vec<(u128, L)>, table_count: usize, seal: Seal,
    Ghost(initial): Ghost<Map<u128, L>>,
    Ghost(published): Ghost<Seq<MountRegistryChange<L>>>,
) -> (out: Option<crate::mount_shutdown::SealedSnapshot<L>>)
    requires
        forall|i: int| 0 <= i < rows@.len() ==> seal.requires((&rows@[i].1,)),
        forall|i: int| 0 <= i < rows@.len() ==>
            mount_registry_after(initial, published)
                .get(#[trigger] rows@[i].0) == Some(rows@[i].1),
        table_count == mount_registry_after(initial, published).dom().len(),
        rows@.map_values(|row: (u128, L)| row.0).no_duplicates(),
    ensures
        out.is_some() == (lifecycle.parts() == (true, 0usize) && guard == owner && rows@.len() == table_count),
        out matches Some(sealed) ==> sealed.entries().len() == rows@.len()
            && (forall|i: int| 0 <= i < rows@.len() ==> #[trigger] sealed.entries()[i] == rows@[i].1)
            && (forall|i: int| 0 <= i < rows@.len() ==> seal.ensures((&rows@[i].1,), ())),
        out matches Some(sealed) ==> forall|id: u128| #[trigger]
            mount_registry_after(initial, published).contains_key(id)
            ==> exists|i: int| 0 <= i < sealed.entries().len()
                && #[trigger] rows@[i].0 == id
                && mount_registry_after(initial, published)
                    .get(id) == Some(sealed.entries()[i])
                && seal.ensures((&sealed.entries()[i],), ()),
{
    let Some(drained) = lifecycle.observe_drain() else { return None; };
    let selected = drained.select_matching(
        true, table,
        |selected: u64| -> (snapshot: Option<Vec<(u128, L)>>)
            requires selected == table,
            ensures snapshot == if guard == owner && rows@.len() == table_count { Some(rows) } else { None },
        {
            crate::mount_reservation::bind_registry_writer(
                selected, guard,
                |_: &u64, held: &u64| -> (matches: bool) ensures matches == (*held == owner)
                { *held == owner },
                |_: u64, _: u64| -> (snapshot: Option<Vec<(u128, L)>>)
                    ensures snapshot == if rows@.len() == table_count { Some(rows) } else { None },
                { crate::mount_shutdown::finish_snapshot_rows(rows, table_count) },
            )?
        },
    )??;
    let allocations = crate::mount_shutdown::snapshot_allocations(
            selected.as_slice(),
            |lease: &L| -> (retained: L) ensures retained == *lease { *lease },
    );
    assert forall|i: int| 0 <= i < allocations@.len()
        implies seal.requires((&allocations@[i],)) by {
        assert(allocations@[i] == rows@[i].1);
    };
    let sealed = crate::mount_shutdown::select_and_seal(
        allocations,
        |snapshot: Vec<L>| -> (out: Vec<L>) ensures out == snapshot { snapshot },
        seal,
    );
    proof {
        assert forall|i: int| 0 <= i < rows@.len() implies
            #[trigger] seal.ensures((&rows@[i].1,), ()) by {
            assert(sealed.entries()[i] == rows@[i].1);
            assert(seal.ensures((&sealed.entries()[i],), ()));
        };
        let ghost live = mount_registry_after(initial, published);
        let ghost keys = rows@.map_values(|row: (u128, L)| row.0);
        assert forall|i: int| 0 <= i < keys.len() implies live.contains_key(#[trigger] keys[i]) by {
            assert(keys[i] == rows@[i].0);
        };
        complete_mount_snapshot_keys(live, keys);
        assert forall|id: u128| #[trigger] live.contains_key(id) implies
            exists|i: int| 0 <= i < sealed.entries().len() && #[trigger] rows@[i].0 == id
                && live.get(id) == Some(sealed.entries()[i])
                && seal.ensures((&sealed.entries()[i],), ()) by {
            assert(keys.to_set().contains(id));
            let i = choose|i: int| 0 <= i < keys.len() && keys[i] == id;
            assert(keys[i] == rows@[i].0);
            assert(live.get(rows@[i].0) == Some(rows@[i].1));
        };
    }
    Some(sealed)
}

// A different gate cannot select mounts even when the receipt is a valid drain.
fn foreign_shutdown_drain_cannot_select_mounts<K, L, Select: FnOnce(K) -> L>(
    lifecycle: &State, kernel: K, select: Select,
) -> (selected: Option<L>)
    ensures selected.is_none(),
{
    let Some(drained) = lifecycle.observe_drain() else { return None; };
    drained.select_matching(false, kernel, select)
}

// A writer can stop only with an observation from its own sealed HTTP gate.
fn detached_http_writer_shutdown<W, R, Stop: FnOnce(W) -> R>(
    gate: &State, matches_gate: bool, writer: W, stop: Stop,
) -> (out: Option<R>)
    requires gate.parts() == (true, 0usize) && matches_gate ==> stop.requires((writer,)),
    ensures
        out.is_some() == (gate.parts() == (true, 0usize) && matches_gate),
        out matches Some(stopped) ==> stop.ensures((writer,), stopped),
{
    let Some(drained) = gate.observe_drain() else { return None; };
    drained.select_matching(matches_gate, writer, stop)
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
    drain_sealed_mount(issuance, issuance_count, (), || ());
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
        drain_sealed_mount(&mut lease.0, callbacks, (), || ());
        let connections = lease.1.active_count();
        drain_sealed_mount(&mut lease.1, connections, (), || ());
        i += 1;
    }
}

// Once the production gate seals, an arbitrary number of existing
// admissions can drain, and no intervening admission changes that count.
pub(super) fn drain_sealed_mount<T, Notify: FnOnce()>(
    state: &mut State, mut remaining: usize, id: T, notify: Notify,
) -> (receipt: T)
    requires old(state).parts() == (true, remaining), remaining > 0 ==> notify.requires(()),
    ensures final(state).parts() == (true, 0usize), receipt == id,
        remaining > 0 ==> notify.ensures((), ()),
{
    let initial = remaining;
    while remaining > 1
        invariant
            state.parts() == (true, remaining),
            (remaining > 0) == (initial > 0),
            initial > 0 ==> notify.requires(()),
        decreases remaining,
    {
        let awaiting = state.drained();
        assert(!awaiting);
        let late = state.admit();
        assert(!late);
        let released = state.release_and_notify(|| ());
        assert(released.is_some());
        remaining -= 1;
    }
    if remaining == 1 {
        let released = state.release_and_notify(notify);
        assert(released.is_some());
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
        let absent = |error: &u64| -> (missing: bool) ensures missing == (*error == 0), { *error == 0 };
        let normalized = absent_is_removed(outcome, absent);
        match outcome {
            Err(error) => {
                proof {
                    let missing = choose|missing: bool| #[trigger] absent.ensures((&error,), missing)
                        && normalized == if missing { Ok(()) } else { Err(error) };
                    assert(missing == (error == 0));
                    assert(normalized == if error == 0 { Ok(()) } else { Err(error) });
                    assert(outcome == Err(error));
                    assert((outcome == Err(0)) == (error == 0));
                    assert(normalized == if outcome == Err(0) { Ok(()) } else { outcome });
                }
            },
            Ok(value) => {
                assert(outcome == Ok(value));
                assert(outcome != Err(0));
                assert(normalized == Ok(value));
                assert(normalized == if outcome == Err(0) { Ok(()) } else { outcome });
            },
        }
        normalized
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
    crate::mount_retirement::cleanup_mount_resources(
        &root, &root,
        |_: &u64| -> (out: Result<(), E>) ensures out == Err(error) { Err(error) },
        |_: &u64| Ok(()), manifest, directory,
    )
}

fn successful_endpoint_forwards_root_through_windows_cleanup(
    root: u64, lock: Result<(), String>, manifest: Result<(), String>, directory: Result<(), String>,
) -> (result: Result<(), String>)
    ensures result == match lock {
        Err(error) => Err(error),
        Ok(()) => match manifest { Err(error) => Err(error), Ok(()) => directory },
    },
{
    crate::mount_retirement::cleanup_mount_resources(
        &root, &root,
        |_: &u64| -> (out: Result<(), String>) ensures out == Ok(()) { Ok(()) },
        |selected: &u64| -> (out: Result<(), String>) requires *selected == root ensures out == lock { lock },
        |selected: &u64| -> (out: Result<(), String>) requires *selected == root ensures out == manifest { manifest },
        |selected: &u64| -> (out: Result<(), String>) requires *selected == root ensures out == directory { directory },
    )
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
    let (id, lease) = drain_sealed_mount(state, remaining, (id, lease), || ());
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
    drain_sealed_mount(callbacks, callback_count, (), || ());
    drain_sealed_mount(connections, connection_count, (), || ());
    let (id, lease) = acknowledge_mount_drains(callbacks, connections, (id, lease)).unwrap();
    let invoked = crate::mount_retirement::cleanup_before_removal(&id, lease, observation, replaced, cleanup, remove);
    (id, invoked)
}

// Keep the retirement subject across both drain observations.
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

pub(super) fn refuse_mismatched_mount_drain<T>(callback_gate: &State, connection_gate: &State,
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

// Follow both drains through the exact registry observation and removal.
pub(super) fn native_mount_revocation_receipt<I, V>(
    callbacks: &State, connections: &State, callback_matches: bool, connection_matches: bool,
    endpoint_matches: bool,
    id: I, lease: u64, listener: u64, exit: &Result<V, ()>, current: Option<u64>,
    drain_error: String, replaced: String, cleanup: Result<(), String>, removed: bool, absent: bool, removal_error: String,
) -> (receipt: Result<I, String>)
    ensures receipt == if callbacks.parts() != (true, 0usize) || connections.parts() != (true, 0usize)
        || !callback_matches || !connection_matches || !endpoint_matches || exit.is_ok() || listener != lease { Err(drain_error) } else {
        match current {
            None => Ok(id),
            Some(other) if other != lease => Err(replaced),
            Some(_) => match cleanup {
                Err(error) => Err(error),
                Ok(()) => if removed && absent { Ok(id) } else { Err(removal_error) },
            },
        }
    },
{
    use crate::mount_retirement::{
        ListenerExited, RegistryObservation, observe_locked_cleanup_and_acknowledge, confirm_locked_registry_retirement,
        retire_after_drain, select_listener_exit,
    };
    let (listener, observed) = select_listener_exit(&listener,
        |_: &u64| -> (observed: &Result<V, ()>) ensures observed == exit { exit });
    let evidence = ListenerExited::observe(*listener, observed);
    let drained = crate::mount_retirement::acknowledge_observed_listener(
        evidence, &lease,
        |observed:u64, expected:&u64| -> (matched:bool) ensures matched == (observed == *expected) {
            observed == *expected
        },
        endpoint_matches, (id, lease),
        |subject: (I, u64)| -> (result: Option<(I, u64)>)
            requires subject == (id, lease),
            ensures result == if callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
                && callback_matches && connection_matches { Some(subject) } else { None },
        {
            refuse_mismatched_mount_drain(
                callbacks, connections, callback_matches, connection_matches, subject,
            )
        },
    );
    let ghost expected_drain_error = drain_error;
    retire_after_drain(
        drained,
        || -> (error: String) ensures error == expected_drain_error { drain_error },
        |selected: (I, u64)| -> (out: Result<I, String>)
            requires selected == (id, lease),
            ensures out == match current {
                    None => Ok(id),
                    Some(other) if other != lease => Err(replaced),
                    Some(_) => match cleanup {
                        Err(error) => Err(error),
                        Ok(()) => if removed && absent { Ok(id) } else { Err(removal_error) },
                    },
                },
        {
            let (confirmed, retired) = selected;
            let ghost expected_error = removal_error;
            let observe = |table: &u64, guard: &u64, key: &I, allocation: &u64| -> (observation: RegistryObservation)
                requires *guard == lease, (*key, *allocation) == (id, lease),
                ensures observation == match current {
                    None => RegistryObservation::Absent,
                    Some(other) if other == lease => RegistryObservation::Selected,
                    Some(_) => RegistryObservation::Replacement,
                },
            { RegistryObservation::observe(current, allocation,
                |left: &u64, right: &u64| -> (matches: bool) ensures matches == (*left == *right) { *left == *right }) };
            let clean = |table: &u64, guard: &u64, selected: &u64| -> (out: Result<(), String>)
                requires *guard == lease, *selected == lease, ensures out == cleanup
            { cleanup };
            let remove = |table: &u64, guard: &u64, receipt_id: &I, selected: &u64| -> (out: Result<(), String>)
                requires *guard == lease, (*receipt_id, *selected) == (id, lease),
                ensures match out { Ok(()) => removed && absent, Err(error) => !(removed && absent) && error == expected_error }
            {
                confirm_locked_registry_retirement(
                    receipt_id, guard, receipt_id, selected,
                    |table: &I, guard: &u64, key: &I, allocation: &u64| -> (observed: bool)
                        requires *table == id, *guard == lease, (*key, *allocation) == (id, lease),
                        ensures observed == removed,
                    { removed },
                    |table: &I, guard: &u64, key: &I| -> (observed: bool)
                        requires *table == id, *guard == lease, *key == id,
                        ensures observed == absent,
                    { absent },
                    || -> (error: String) ensures error == expected_error { removal_error.clone() },
                    || -> (error: String) ensures error == expected_error { removal_error.clone() },
                )
            };
            observe_locked_cleanup_and_acknowledge(&lease, &lease, confirmed, &retired, observe, replaced, clean, remove)
        },
    )
}

// Closing before backend admission rejects entry even with a retained lease.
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

// Other callbacks cannot drain a worker that still owns its permits.
fn other_mount_work_cannot_drain_a_held_worker(
    state: &mut State, mut other: usize,
)
    requires !old(state).parts().0, old(state).parts().1 == other + 2,
    ensures final(state).parts() == (true, 2usize),
{
    state.close();
    while other > 0
        invariant state.parts().0, state.parts().1 == other + 2,
        decreases other,
    {
        let observed = state.observe_drain();
        assert(observed.is_none());
        let admitted = state.admit();
        assert(!admitted);
        let released = state.release_for_drain();
        assert(released == Some(false));
        other -= 1;
    }
    let observed = state.observe_drain();
    assert(observed.is_none());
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
pub(super) fn refuse_queued_mount_effect<G, P, E, R, F>(
    state: &mut State, guard: G, callback: P, effect: E, sink: F,
) -> (result: Option<R>)
    where F: FnOnce(&(), &(G, P), E) -> R,
    requires old(state).parts().0,
    ensures result.is_none(), final(state).parts() == old(state).parts(),
{
    let permit = state.admit_permit(|| -> (accepted: bool) ensures accepted { true }, || ());
    crate::worker::Worker::new(guard, effect).retain(callback)
        .acquire_and_run(
            |_: &E| -> (out: Option<()>) ensures out == permit { permit },
            |_, _| true,
            sink,
        ).1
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
pub(super) fn cancelled_mount_waiter_keeps_queued_admission<P, W>(
    state: &mut State, peers: usize, payload: P, waiter: W,
) -> (queued: P)
    requires !old(state).parts().0, old(state).parts().1 as int == peers as int + 1,
    ensures queued == payload, final(state).parts() == (true, old(state).parts().1),
{
    let (_cancelled_waiter, queued) = crate::worker::handoff(payload,
        |work: P| -> (scheduled: (W, P)) ensures scheduled == (waiter, work)
        { (waiter, work) });
    state.close();
    let drain = state.observe_drain();
    assert(drain.is_none());
    queued
}

// After cancellation the scheduled value still owns both the original
// resources and callback permit. The normal return releases that same permit.
fn cancelled_mount_waiter_completes_owned_worker<P, C, W, T, R, Run, Release, Notify>(
    state: &mut State, connections: &State, peers: usize, payload: P, callback: C,
    work: crate::worker::Queued<P, C>, waiter: W, run: Run, release: Release, notify: Notify,
) -> (out: (Option<()>, R, Option<()>))
    where Run: FnOnce(P, &C) -> T, Release: FnOnce(C, T) -> R, Notify: FnOnce(),
    requires
        !old(state).parts().0, old(state).parts().1 as int == peers as int + 1,
        peers == 0 ==> notify.requires(()),
        work.binding() == (payload, callback), run.requires((payload, &callback)),
        forall|value: T| #[trigger] run.ensures((payload, &callback), value)
            ==> release.requires((callback, value)),
    ensures
        final(state).parts() == (true, peers), out.0.is_none(),
        out.2.is_some() == (peers == 0 && connections.parts() == (true, 0usize)),
        peers == 0 ==> notify.ensures((), ()),
        exists|value: T| #[trigger] run.ensures((payload, &callback), value)
            && release.ensures((callback, value), out.1),
{
    let queued = cancelled_mount_waiter_keeps_queued_admission(state, peers, work, waiter);
    let early = acknowledge_mount_drains(state, connections, ());
    assert(early.is_none());
    let result = queued.run_then_release(run, release);
    let released = state.release_and_notify(notify);
    assert(released.is_some());
    let after = acknowledge_mount_drains(state, connections, ());
    (early, result, after)
}

// Scheduler destruction cannot run the effect. It drops resources before releasing the counted permit.
fn discard_queued_mount_callback<P, C, W, Discard, Notify: FnOnce()>(
    state: &mut State, connections: &State, peers: usize, payload: P, callback: C,
    work: crate::worker::Queued<P, C>, waiter: W, discard: Discard, notify: Notify,
) -> (out: (Option<()>, Option<()>))
    where Discard: FnOnce(crate::worker::Queued<P, C>),
    requires
        !old(state).parts().0, old(state).parts().1 as int == peers as int + 1,
        work.binding() == (payload, callback), discard.requires((work,)),
        peers == 0 ==> notify.requires(()),
    ensures
        out.0.is_none(), final(state).parts() == (true, peers),
        out.1.is_some() == (peers == 0 && connections.parts() == (true, 0usize)),
        discard.ensures((work,), ()), peers == 0 ==> notify.ensures((), ()),
{
    let queued = cancelled_mount_waiter_keeps_queued_admission(state, peers, work, waiter);
    let early = acknowledge_mount_drains(state, connections, ());
    assert(early.is_none());
    discard(queued);
    let released = state.release_and_notify(notify);
    assert(released.is_some());
    (early, acknowledge_mount_drains(state, connections, ()))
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
pub(super) fn finish_admitted_mount_effect<G, P, E, R, F, Notify>(
    state: &mut State, peers: usize, guard: G, callback: P, effect: E, sink: F, notify: Notify,
) -> (result: R)
    where F: FnOnce(&(), &(G, P), E) -> R, Notify: FnOnce(),
    requires
        peers as int + 2 <= usize::MAX,
        !old(state).parts().0,
        old(state).parts().1 as int == peers as int + 1,
        sink.requires((&(), &(guard, callback), effect)),
        peers == 0 ==> notify.requires(()),
    ensures
        final(state).parts() == (true, peers),
        sink.ensures((&(), &(guard, callback), effect), result),
        peers == 0 ==> notify.ensures((), ()),
{
    let permit = state.admit_permit(|| -> (accepted: bool) ensures accepted { true }, || ());
    assert(permit.is_some());
    state.close();
    let drain = state.observe_drain();
    assert(drain.is_none());
    let result = crate::worker::Worker::new(guard, effect)
        .retain(callback)
        .run_matching(permit, |_, _| -> (matches: bool) ensures matches { true }, sink);
    let after_effect = state.release_and_notify(|| ());
    assert(after_effect == Some(()));
    let drain = state.observe_drain();
    assert(drain.is_none());
    let after_callback = state.release_and_notify(notify);
    assert(after_callback == Some(()));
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
    let completed = finish_admitted_mount_effect(state, peers, guard, callback, effect, sink, || ());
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

fn worker_acquires_fresh_admission_at_its_destination<G, E, P, R, Acquire, Match, Sink>(
    guard: G, effect: E, acquire: Acquire, matches: Match, sink: Sink,
) -> (result: (Ghost<Option<P>>, Option<R>))
    where Acquire: FnOnce(&E) -> Option<P>, Match: FnOnce(&P, &E) -> bool,
        Sink: FnOnce(&P, &G, E) -> R,
    requires acquire.requires((&effect,)),
        forall |permit: P| acquire.ensures((&effect,), Some(permit)) ==>
            matches.requires((&permit, &effect)) && sink.requires((&permit, &guard, effect)),
    ensures acquire.ensures((&effect,), result.0@),
        result.0@.is_none() ==> result.1.is_none(),
        match (result.0@, result.1) {
            (Some(permit), Some(value)) => matches.ensures((&permit, &effect), true)
                && sink.ensures((&permit, &guard, effect), value),
            _ => true,
        },
{
    crate::worker::Worker::new(guard, effect).acquire_and_run(acquire, matches, sink)
}

}
