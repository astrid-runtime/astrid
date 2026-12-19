//! Consume the actual directory binding with the diagnostic worker's operands.
use std::collections::HashSet;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_eq::obeys_concrete_eq,
    std_specs::hash::{builds_valid_hashers, hash_set_inv, obeys_key_model},
};

verus! {

// The last counted release is the only one that can reach the close gate.
fn projection_release_consumes_a_positive_reference(previous: u64, matches_cache: bool)
    -> (outcome: Option<(u64, bool)>)
    ensures
        previous == 0 ==> outcome.is_none(),
        previous > 0 ==> outcome == Some(((previous - 1) as u64, previous == 1 && matches_cache)),
{
    let next = crate::process_projection_release::decrement_refs(previous)?;
    Some((next, previous == 1 && matches_cache))
}


// Inserting a rollback entry after a failed provider observation grants no handle.
fn fenced_projection_cannot_be_reused<P, E>(entry: P, failure: E)
    -> (reusable: Option<P>)
    ensures reusable.is_none(),
{
    let (fenced, _) = crate::process_cleanup_progress::publication_state(Err(failure));
    crate::process_projection_release::reuse_projection(Some(entry), fenced)
}

// The cache guard supplies the selected row. A closing row or failed
// provider observation cannot complete the retain operation.
fn provider_failure_refuses_cached_retain<P, E, Retain>(
    selected: &P, closing: bool, closed: E, failure: E, retain: Retain,
) -> (result: Result<(), E>)
    where Retain: FnOnce(&P) -> Result<(), E>,
    ensures result == if closing { Err(closed) } else { Err(failure) },
{
    crate::process_projection_release::retain_live_projection(
        selected, closing,
        || -> (error: E) ensures error == closed { closed },
        |row: &P| -> (observed: Result<(), E>)
            requires row == selected,
            ensures observed == Err(failure),
        { Err(failure) },
        retain,
    )
}

// An unfenced cache hit retains the same row that the provider check saw.
fn healthy_cached_retain_uses_observed_projection<P, E, Retain>(
    entry: P, fenced: bool, closed: E, retain: Retain,
) -> (result: Option<Result<(), E>>)
    where Retain: FnOnce(&P) -> Result<(), E>,
    requires retain.requires((&entry,)),
    ensures if fenced { result.is_none() } else {
        result matches Some(retained) && retain.ensures((&entry,), retained)
    },
{
    let selected = crate::process_projection_release::reuse_projection(Some(entry), fenced)?;
    Some(crate::process_projection_release::retain_live_projection(
        &selected, false,
        || -> (error: E) ensures error == closed { closed },
        |row: &P| -> (observed: Result<(), E>)
            requires row == &entry,
            ensures observed == Ok(()),
        { Ok(()) },
        retain,
    ))
}

// The returned handle is constructed from the admitted cache allocation.
fn cached_handle_uses_exact_retained_projection<E>(
    entry: u64, observation: Result<(), E>, closed: E,
) -> (result: Result<u64, E>)
    ensures result == match observation {
        Ok(()) => Ok(entry),
        Err(error) => Err(error),
    },
{
    crate::process_projection_release::retain_then_publish(
        entry,
        |selected: &u64| -> (result: Result<(), E>)
            requires *selected == entry,
            ensures result == observation,
        {
            crate::process_projection_release::retain_live_projection(
                selected, false,
                || -> (error: E) ensures error == closed { closed },
                |subject: &u64| -> (result: Result<(), E>)
                    requires *subject == entry,
                    ensures result == observation,
                { observation },
                |_: &u64| -> (retained: Result<(), E>) ensures retained == Ok(()) { Ok(()) },
            )
        },
        |selected: u64| -> (published: u64) ensures published == selected { selected },
    )
}

// Releasing the last handle can close only its original row. The cache is
// observed again after cleanup, so an intervening replacement survives.
fn cached_handle_release_respects_both_registry_observations(
    selected: u64, previous_refs: u64, before: Option<u64>,
    after: Option<u64>, cleanup_ok: bool,
) -> (decision: (bool, bool))
    ensures decision.0 == (previous_refs == 1 && before == Some(selected)),
        decision.1 == (decision.0 && cleanup_ok && after == Some(selected)),
{
    use crate::process_projection_release::remove_closed_projection;
    let close = previous_refs == 1 && before == Some(selected);
    if !close { return (false, false); }
    (true, remove_closed_projection(cleanup_ok, after == Some(selected)))
}

// An exhausted reference count cannot reach handle construction.
fn projection_at_reference_capacity_cannot_publish<P, Publish: FnOnce(P) -> P>(
    selected: P, publish: Publish,
) -> (outcome: Result<P, u8>)
    ensures outcome == Err(1),
{
    crate::process_projection_release::retain_then_publish(
        selected,
        |row: &P| -> (retained: Result<(), u8>)
            requires row == &selected,
            ensures retained == Err(1),
        {
            if crate::process_projection_release::increment_refs(u64::MAX).is_none() {
                Err(1)
            } else {
                Ok(())
            }
        },
        publish,
    )
}

// The close gate marks exactly the original installed row after the last release.
fn last_projection_release_fences_its_original_row<Fence: FnOnce(&u64)>(
    selected: u64, previous_refs: u64, current: Option<u64>, fence: Fence,
) -> (admitted: bool)
    requires previous_refs == 1 && current == Some(selected) ==> fence.requires((&selected,)),
    ensures admitted == (previous_refs == 1 && current == Some(selected)),
        admitted ==> fence.ensures((&selected,), ()),
{
    crate::process_projection_release::fence_last_reference(
        &current, &selected, &selected, previous_refs,
        |cache: &Option<u64>, key: &u64, row: &u64| -> (same: bool)
            requires *cache == current, *key == selected, *row == selected,
            ensures same == (current == Some(selected)),
        { *cache == Some(*row) },
        fence,
    )
}

// Consume the exact count observation before consulting the captured cache row.
fn projection_count_and_fence_use_the_same_row<Fence: FnOnce(&u64)>(
    selected: u64, observed: Result<u64, u64>, current: Option<u64>, fence: Fence,
) -> (outcome: Result<bool, u64>)
    requires observed == Ok(1) && current == Some(selected) ==> fence.requires((&selected,)),
    ensures outcome == match observed {
        Err(count) => Err(count),
        Ok(previous) => Ok(previous == 1 && current == Some(selected)),
    },
    outcome == Ok(true) ==> fence.ensures((&selected,), ()),
{
    let closing = crate::process_projection_release::release_reference(
        &current, &selected, &selected,
        |row: &u64| -> (count: Result<u64, u64>)
            requires *row == selected,
            ensures count == observed,
        { observed },
        |cache: &Option<u64>, key: &u64, row: &u64| -> (same: bool)
            requires *cache == current, *key == selected, *row == selected,
            ensures same == (current == Some(selected)),
        { *cache == Some(*row) },
        fence,
    )?;
    match closing {
        Some(ticket) => {
            let row = ticket.selected();
            assert(*row == selected);
            Ok(true)
        },
        None => Ok(false),
    }
}

// Only an admitted close and successful cleanup release the exact row for eviction.
fn admitted_projection_teardown_preserves_outcome<Failed: FnOnce(&u64)>(
    selected: u64, previous: u64, current: Option<u64>, cleanup_ok: bool, failed: Failed,
) -> (outcome: Option<u64>)
    requires previous == 1 && current == Some(selected) && !cleanup_ok
        ==> failed.requires((&selected,)),
    ensures outcome == if previous == 1 && current == Some(selected) && cleanup_ok {
        Some(selected)
    } else { None },
    previous == 1 && current == Some(selected) && !cleanup_ok
        ==> failed.ensures((&selected,), ()),
{
    let closing = crate::process_projection_release::release_reference(
        &current, &selected, &selected,
        |row: &u64| -> (count: Result<u64, u64>)
            requires *row == selected,
            ensures count == Ok(previous),
        { Ok(previous) },
        |cache: &Option<u64>, key: &u64, row: &u64| -> (same: bool)
            requires *cache == current, *key == selected, *row == selected,
            ensures same == (current == Some(selected)),
        { *cache == Some(*row) },
        |_: &u64| {},
    ).ok()??;
    closing.finish(cleanup_ok, failed).copied()
}

// A failed teardown fences its original row and does not authorize eviction.
fn failed_projection_teardown_fences_original_row<P, Failed: FnOnce(&P)>(
    selected: &P, failed: Failed,
) -> (evict: bool)
    requires failed.requires((selected,)),
    ensures !evict, failed.ensures((selected,), ()),
{
    crate::process_projection_release::complete_teardown(selected, false, failed)
}

// The same observed result gates both the retry fence and final eviction.
fn projection_teardown_uses_one_outcome<Failed, Evict>(
    selected: u64, current: Option<u64>, cleanup_ok: bool, failed: Failed, evict: Evict,
) -> (evicted: bool)
    where Failed: FnOnce(&u64), Evict: FnOnce(Option<u64>, &u64, &u64),
    requires !cleanup_ok ==> failed.requires((&selected,)),
        cleanup_ok && current == Some(selected) ==> evict.requires((current, &selected, &selected)),
    ensures evicted == (cleanup_ok && current == Some(selected)),
        !cleanup_ok ==> failed.ensures((&selected,), ()),
        evicted ==> evict.ensures((current, &selected, &selected), ()),
{
    use crate::process_projection_release::{complete_teardown, evict_if_closed};
    if !complete_teardown(&selected, cleanup_ok, failed) {
        return false;
    }
    evict_if_closed(
        current, &selected, &selected, cleanup_ok,
        |cache: &Option<u64>, key: &u64, row: &u64| -> (same: bool)
            requires *cache == current, *key == selected, *row == selected,
            ensures same == (current == Some(selected))
        { *cache == Some(*row) },
        evict,
    )
}

// A completed teardown can evict only the row observed under the cache lock.
fn projection_eviction_uses_completed_row<Evict>(
    key: u64, selected: u64, current: Option<u64>, cleanup_ok: bool, evict: Evict,
) -> (evicted: bool)
    where Evict: FnOnce(Option<u64>, &u64, &u64),
    requires cleanup_ok && current == Some(selected) ==> evict.requires((current, &key, &selected)),
    ensures evicted == (cleanup_ok && current == Some(selected)),
        evicted ==> evict.ensures((current, &key, &selected), ()),
{
    crate::process_projection_release::evict_if_closed(
        current, &key, &selected, cleanup_ok,
        |cache: &Option<u64>, requested: &u64, row: &u64| -> (same: bool)
            requires *requested == key, *row == selected, *cache == current,
            ensures same == (current == Some(selected))
        { *cache == Some(*row) },
        evict,
    )
}

// The matching cache row is removed before its retry fence can be cleared.
fn projection_eviction_orders_retry_fence_clear<M, P, Remove, Clear>(
    cache: M, key: u64, selected: &P, remove: Remove, clear: Clear,
)
    where Remove: FnOnce(M, &u64, &P), Clear: FnOnce(&P),
    requires remove.requires((cache, &key, selected)),
        remove.ensures((cache, &key, selected), ()) ==> clear.requires((selected,)),
    ensures remove.ensures((cache, &key, selected), ()), clear.ensures((selected,), ()),
{
    crate::process_projection_release::remove_then_clear_fence(
        cache, &key, selected, true, remove, clear,
    );
}

// Cleanup removes only the selected entry, even if another entry is already healthy.
fn cleanup_does_not_remove_replacement_projection(cleanup_ok: bool) -> (remove: bool)
    ensures !remove,
{
    crate::process_projection_release::remove_closed_projection(cleanup_ok, false)
}

// A provider observation failure keeps the cache entry fenced for rollback.
fn failed_provider_observation_installs_projection_cleanup_fence<E>(error: E)
    -> (state: (bool, Result<(), E>))
    ensures state == (true, Err(error)),
{
    crate::process_cleanup_progress::publication_state(Err(error))
}

// The Windows unlink is reached only after inspecting this same path.
fn junction_unlink_keeps_inspected_mountpoint<E, Unlink>(
    path: u64, inspected: Result<bool, E>, unlink: Unlink,
) -> (result: Result<(), E>)
    where Unlink: FnOnce(&u64) -> Result<(), E>,
    requires inspected == Ok(true) ==> unlink.requires((&path,)),
    ensures match inspected {
        Ok(true) => unlink.ensures((&path,), result),
        Ok(false) => result == Ok(()),
        Err(error) => result == Err(error),
    },
{
    crate::process_cleanup_progress::unlink_if_active(
        &path,
        |selected: &u64| -> (observed: Result<bool, E>)
            requires *selected == path,
            ensures observed == inspected,
        { inspected },
        unlink,
    )
}

// After the unlink step, success still needs a fresh absence observation.
fn junction_detachment_needs_fresh_inspection<E>(
    path: u64, remains: bool, elapsed: bool,
) -> (completed: bool)
    ensures completed == !remains,
{
    use crate::process_cleanup_progress::{inspect_unmount, unlink_if_active, UnmountPoll};
    let unlinked = unlink_if_active(
        &path,
        |selected: &u64| -> (observed: Result<bool, E>)
            requires *selected == path,
            ensures observed == Ok(true),
        { Ok(true) },
        |selected: &u64| -> (result: Result<(), E>)
            requires *selected == path,
            ensures result == Ok(()),
        { Ok(()) },
    );
    if unlinked.is_err() { return false; }
    let observed = inspect_unmount(
        &path,
        |selected: &u64| -> (observed: Result<bool, E>)
            requires *selected == path,
            ensures observed == Ok(remains),
        { Ok(remains) },
        || -> (expired: bool) ensures expired == elapsed { elapsed },
    );
    observed matches Ok(UnmountPoll::Complete)
}

// The optional shared mount cannot erase an earlier workspace or home failure.
fn all_projection_mounts_must_detach(
    providers: crate::process_cleanup_progress::StoppedProviders<()>,
    workspace: Result<(), u64>, home: Result<(), u64>, shared: Option<Result<(), u64>>,
) -> (admitted: bool)
    ensures admitted == (workspace.is_ok() && home.is_ok()
        && providers.has_shared() == shared.is_some()
        && (shared matches Some(observation) ==> observation.is_ok())),
{
    crate::process_cleanup_progress::unmounted(providers, &workspace, &home, shared.as_ref()).is_some()
}

// Native detachment derives its mountpoint inputs from the stop receipt.
fn stopped_projection_preserves_detachment_inputs<P>(
    workspace: P, owner: P, shared: Option<P>,
) -> (receipt: crate::process_cleanup_progress::StoppedProviders<(P, P, Option<P>)>)
    ensures receipt.root() == (workspace, owner, shared),
        receipt.has_shared() == shared.is_some(),
{
    use crate::process_cleanup_progress::stopped;
    let shared_stop = if shared.is_some() { Some(true) } else { None };
    let receipt = stopped((workspace, owner, shared), true, true, shared_stop).unwrap();
    let subject = receipt.subject();
    assert(*subject == (workspace, owner, shared));
    receipt
}

// Missing Fleet evidence cannot be mistaken for a projection without Fleet.
fn issued_fleet_mount_needs_an_observation(root: u64) -> (admitted: bool)
    ensures !admitted,
{
    use crate::process_cleanup_progress::{stopped, unmounted};
    let providers = stopped(root, true, true, Some(true)).unwrap();
    unmounted(providers, &Ok::<(), ()>(()), &Ok(()), None).is_some()
}

// Stop, detachment and revocation carry the original root into native removal.
fn stopped_projection_keeps_its_root_through_removal<R, E, Remove: FnOnce(R) -> Result<(), E>>(
    root: R, remove: Remove,
) -> (result: Result<(), E>)
    requires remove.requires((root,)),
    ensures remove.ensures((root,), result),
{
    use crate::process_cleanup_progress::{remove_and_record, revoked, stopped, unmounted};
    let providers = stopped(root, true, true, None).unwrap();
    let detached = unmounted(providers, &Ok::<(), ()>(()), &Ok(()), None).unwrap();
    let retired = revoked(detached, Ok::<(), ()>(())).unwrap();
    let mut cleaned = false;
    let outcome = remove_and_record(retired, &mut cleaned, remove);
    assert(cleaned == outcome.is_ok());
    outcome
}

// Retirement observes the lease roles bound to the original stopped projection.
fn detached_projection_keeps_exact_lease_roles(
    root: u64, workspace: u64, owner: Option<u64>, shared: Option<u64>,
) -> (ids: [Option<u64>; 3])
    ensures ids@[0] == Some(workspace), ids@[1] == owner, ids@[2] == shared,
{
    use crate::process_cleanup_progress::{stopped, unmounted};
    let shared_stop = if shared.is_some() { Some(true) } else { None };
    let shared_detach = if shared.is_some() { Some(Ok(())) } else { None };
    let stopped = stopped((root, workspace, owner, shared), true, true, shared_stop).unwrap();
    let detached = unmounted(stopped, &Ok::<(), ()>(()), &Ok(()), shared_detach.as_ref()).unwrap();
    detached.retirement_request(
        |subject: &(u64, u64, Option<u64>, Option<u64>)| -> (roles: [Option<u64>; 3])
            requires *subject == (root, workspace, owner, shared),
            ensures roles@[0] == Some(workspace), roles@[1] == owner, roles@[2] == shared,
        {
            crate::mount_shutdown::projection_ids(subject.1, subject.2, subject.3)
        },
    )
}

fn authorized_catalog_read<P, R, F: FnOnce(([u8; 32], P)) -> R>(
    alias: &[u8],
    owner: &[u8; 32],
    forward: Option<&[u8; 32]>,
    reverse: Option<&[u8]>,
    policy: P,
    read: F,
) -> (result: Result<R, ([u8; 32], P)>)
    requires read.requires(((*owner, policy),)),
    ensures
        if (forward matches Some(uid) && uid@ == owner@)
            && (reverse matches Some(current) && current@ == alias@) {
            result matches Ok(report) && read.ensures(((*owner, policy),), report)
        } else {
            result == Err((*owner, policy))
        },
{
    crate::principal_binding::with_pair(alias, owner, forward, reverse, (*owner, policy), read)
}

/// Compose the checked fence lookup and alias binding with the actual enqueue
/// gate. The native adapter owns and holds both lock guards.
fn guarded_reply<E, G>(
    retiring: &HashSet<Vec<u8>>,
    alias: &Vec<u8>,
    uid: &[u8; 32],
    forward: Option<&[u8; 32]>,
    reverse: Option<&[u8]>,
    event: E,
    guard: G,
) -> (out: Option<(E, G)>)
    requires hash_set_inv(retiring), builds_valid_hashers::<std::hash::RandomState>(),
        obeys_key_model::<Vec<u8>>(), obeys_concrete_eq::<Vec<u8>>(),
    ensures out == if !retiring@.contains(*alias)
        && (forward matches Some(current) && current@ == uid@)
        && (reverse matches Some(current) && current@ == alias@) {
            Some((event, guard))
        } else { None },
{
    let unfenced = !crate::principal_fences::fenced(retiring, alias);
    let matches = crate::principal_binding::matches_pair(alias.as_slice(), uid, forward, reverse);
    let admission = if unfenced && matches { Some(guard) } else { None };
    crate::bus_publication::admit(event, admission)
}

// Success carries the observation for the recorded directory and exact inventory.
fn recovery_uses_exact_inventory<I, N: ?Sized, Observe: FnOnce(&I, &N) -> Option<bool>>(
    root: &I, names: &N, observe: Observe,
) -> (result: (bool, Option<bool>))
    requires observe.requires((root, names)),
    ensures observe.ensures((root, names), result.1),
        result.0 == (result.1 == Some(true)),
{
    crate::process_restart_identity::observe_inventory(root, names, observe)
}

fn recovery_observes_exact_empty_child<I, N: ?Sized, Observe: FnOnce(&I, &N, &I) -> Option<bool>>(
    root: &I, name: &N, child: &I, observe: Observe,
) -> (result: (bool, Option<bool>))
    requires observe.requires((root, name, child)),
    ensures observe.ensures((root, name, child), result.1),
        result.0 == (result.1 == Some(true)),
{
    crate::process_restart_identity::observe_empty_mountpoint(root, name, child, observe)
}

fn reclaim_persists_the_checked_record<T, R, Check: FnOnce(&T) -> bool, Persist: FnOnce(T) -> R>(
    target: T, gone: bool, empty: bool, inventory: bool, check: Check, persist: Persist,
) -> (result: Option<R>)
    requires
        gone && empty && inventory ==> check.requires((&target,)),
        check.ensures((&target,), true) && gone && empty && inventory
            ==> persist.requires((target,)),
    ensures
        result.is_some() ==> (gone && empty && inventory && check.ensures((&target,), true)),
        result matches Some(receipt) ==> persist.ensures((target,), receipt),
{
    crate::process_restart_identity::prepare_reclaim_intent(
        target, gone, empty, inventory, check, persist,
    )
}

fn reclaim_refuses_a_mounted_path<T, R, Persist: FnOnce(T) -> R>(
    record: T, gone: bool, empty: bool, inventory: bool,
    intent_clear: bool, original_clear: bool, moved_clear: bool, persist: Persist,
) -> (result: Option<R>)
    requires persist.requires((record,)),
    ensures
        result.is_some() == (gone && empty && inventory && intent_clear && original_clear && moved_clear),
        result matches Some(value) ==> persist.ensures((record,), value),
{
    use crate::process_restart_identity::{prepare_reclaim_intent, reclaim_paths_clear};
    prepare_reclaim_intent(record, gone, empty, inventory,
        |_: &T| -> (clear: bool) ensures clear == (intent_clear && original_clear && moved_clear)
        { reclaim_paths_clear(intent_clear, original_clear, moved_clear) },
        persist,
    )
}

fn reclaim_mutation_requires_every_mount_boundary(
    parent_clear: bool, intent_clear: bool, original_clear: bool, moved_clear: bool,
    checkpoint_clear: bool,
) -> (clear: bool)
    ensures clear == (parent_clear && intent_clear && original_clear && moved_clear
        && checkpoint_clear),
{
    use crate::process_restart_identity::{reclaim_mutation_boundary_clear, reclaim_paths_clear};
    reclaim_mutation_boundary_clear(
        parent_clear,
        reclaim_paths_clear(intent_clear, original_clear, moved_clear),
        checkpoint_clear,
    )
}

fn mounted_or_already_claimed_reclaim_is_not_replayed<T: Copy, R, Replay: FnOnce(T) -> R>(
    projection: T, intent_clear: bool, original_clear: bool, moved_clear: bool,
    new_claim: bool, replay: Replay,
) -> (result: Option<R>)
    requires replay.requires((projection,)),
    ensures
        result.is_some() == (intent_clear && original_clear && moved_clear && new_claim),
        result matches Some(value) ==> replay.ensures((projection,), value),
{
    use crate::process_restart_identity::{reclaim_paths_clear, replay_clear_reclaim};
    replay_clear_reclaim(
        projection,
        |selected: T| -> (clear: bool)
            requires selected == projection
            ensures clear == (intent_clear && original_clear && moved_clear)
        { reclaim_paths_clear(intent_clear, original_clear, moved_clear) },
        |selected: T| -> (claimed: bool)
            requires selected == projection
            ensures claimed == new_claim
        { new_claim },
        replay,
    )
}

fn reclaim_replays_after_intent_persistence<T: Copy, E: Copy, R, Persist, Replay>(
    projection: T, gone: bool, empty: bool, inventory: bool,
    intent_clear: bool, original_clear: bool, moved_clear: bool,
    persistence: Result<(), E>, persist: Persist, replay: Replay,
) -> (result: Option<Result<R, E>>)
    where Persist: FnOnce(T) -> Result<(), E>, Replay: FnOnce(T) -> R,
    requires
        persist.requires((projection,)),
        forall |receipt: Result<(), E>| persist.ensures((projection,), receipt) ==> receipt == persistence,
        persistence.is_ok() ==> replay.requires((projection,)),
    ensures
        result.is_some() == (gone && empty && inventory && intent_clear && original_clear && moved_clear),
        result.is_some() ==> persist.ensures((projection,), persistence),
        result matches Some(Ok(value)) ==> persistence.is_ok() && replay.ensures((projection,), value),
        result matches Some(Err(error)) ==> persistence == Err(error),
{
    let persisted = reclaim_refuses_a_mounted_path(
        projection, gone, empty, inventory, intent_clear, original_clear, moved_clear,
        persist,
    )?;
    Some(crate::process_restart_identity::replay_persisted_reclaim(projection, persisted, replay))
}

fn reclaim_move_requires_recorded_intent<T, E, Persist, Move>(
    target: T, persist: Persist, move_root: Move,
) -> (result: Result<(), E>)
    where Persist: FnOnce(&T) -> Result<(), E>, Move: FnOnce(T) -> Result<(), E>,
    requires
        persist.requires((&target,)),
        persist.ensures((&target,), Ok(())) ==> move_root.requires((target,)),
    ensures
        result.is_ok() ==> persist.ensures((&target,), Ok(())),
        (persist.ensures((&target,), Ok(())) && move_root.ensures((target,), result))
            || (result.is_err() && persist.ensures((&target,), result)),
{
    crate::process_restart_identity::persist_before_reclaim_move(target, persist, move_root)
}

fn reopen_drained_restart_receipts_preserves_the_outcome<T: Copy, R: Copy, E: Copy>(
    target: T, drained: Result<(), E>, reopened: Result<Option<R>, E>, missing: E,
) -> (result: Result<R, E>)
    ensures result == match drained {
        Err(error) => Err(error),
        Ok(()) => match reopened {
            Err(error) => Err(error),
            Ok(None) => Err(missing),
            Ok(Some(value)) => Ok(value),
        },
    },
{
    crate::process_restart_identity::drain_before_reopening_receipts(
        target,
        |selected: T| -> (outcome: Result<(), E>)
            requires selected == target
            ensures outcome == drained
        { drained },
        |selected: T| -> (outcome: Result<Option<R>, E>)
            requires selected == target
            ensures outcome == reopened
        { reopened },
        || -> (error: E) ensures error == missing { missing },
    )
}

fn restart_record_retirement_requires_positive_absence<E: Copy>(
    fence: Result<(), E>, absence: Result<bool, E>, retirement: Result<(), E>, occupied: E,
) -> (result: Result<(), E>)
    ensures result == match fence {
        Err(error) => Err(error),
        Ok(()) => match absence {
            Err(error) => Err(error),
            Ok(false) => Err(occupied),
            Ok(true) => retirement,
        },
    },
{
    crate::process_restart_identity::retire_after_root_absence(
        &35u64,
        |target: &u64| -> (result: Result<(), E>) requires *target == 35 ensures result == fence { fence },
        |target: &u64| -> (result: Result<bool, E>) requires *target == 35 ensures result == absence { absence },
        |target: &u64| -> (result: Result<(), E>) requires *target == 35 ensures result == retirement { retirement },
        occupied,
    )
}

// Compose the two helpers used by both native recovery paths.
fn restart_records_retire_after_fenced_absence<E: Copy>(
    root_fence: Result<(), E>, absence: Result<bool, E>, occupied: E,
    intent_removal: Result<(), E>, intent_fence: Result<(), E>,
    checkpoint_removal: Result<(), E>, checkpoint_fence: Result<(), E>,
) -> (result: Result<(), E>)
    ensures result == match root_fence {
        Err(error) => Err(error),
        Ok(()) => match absence {
            Err(error) => Err(error),
            Ok(false) => Err(occupied),
            Ok(true) => match intent_removal {
                Err(error) => Err(error),
                Ok(()) => match intent_fence {
                    Err(error) => Err(error),
                    Ok(()) => match checkpoint_removal {
                        Err(error) => Err(error),
                        Ok(()) => checkpoint_fence,
                    },
                },
            },
        },
    },
{
    let retire_records = |target: &u64| -> (outcome: Result<(), E>)
        requires *target == 35,
        ensures outcome == match intent_removal {
            Err(error) => Err(error),
            Ok(()) => match intent_fence {
                Err(error) => Err(error),
                Ok(()) => match checkpoint_removal {
                    Err(error) => Err(error),
                    Ok(()) => checkpoint_fence,
                },
            },
        },
        {
            crate::process_restart_identity::retire_reclaim_records(
                target,
                &true,
                &false,
                |parent: &u64, intent: &bool| -> (outcome: Result<(), E>)
                    requires *parent == 35
                    ensures outcome == if *intent { intent_removal } else { checkpoint_removal }
                    {
                        if *intent { intent_removal } else { checkpoint_removal }
                    },
                |parent: &u64| -> (outcome: Result<(), E>) requires *parent == 35 ensures outcome == intent_fence { intent_fence },
                |parent: &u64| -> (outcome: Result<(), E>) requires *parent == 35 ensures outcome == checkpoint_fence { checkpoint_fence },
            )
        };
    crate::process_restart_identity::retire_after_root_absence(
        &35u64,
        |target: &u64| -> (outcome: Result<(), E>) requires *target == 35 ensures outcome == root_fence { root_fence },
        |target: &u64| -> (outcome: Result<bool, E>) requires *target == 35 ensures outcome == absence { absence },
        retire_records,
        occupied,
    )
}

fn checkpoint_conflict_never_selects_the_writer<T, E, Write>(
    target: T, expected: &[u8], existing: Option<&[u8]>,
    write: Write, conflict: E,
) -> (result: Result<(), E>)
    where E: Copy, Write: FnOnce(T, &[u8]) -> Result<(), E>,
    requires existing.is_none() ==> write.requires((target, expected)),
    ensures match existing {
        None => write.ensures((target, expected), result),
        Some(bytes) => if bytes@ == expected@ { result == Ok(()) } else { result == Err(conflict) },
    },
{
    crate::process_restart_identity::persist_observed_reclaim_record(
        target, expected, existing,
        || -> (result: Result<(), E>) ensures result == Ok(()) { Ok(()) },
        write,
        || -> (result: E) ensures result == conflict { conflict },
    )
}

fn restart_receipt_removal_binds_parent_name_and_bytes<P, E, Check, Remove>(
    parent: P, name: &[u8], bytes: &[u8], check: Check, remove: Remove,
) -> (result: Result<(), E>)
    where Check: FnOnce() -> Result<(), E>,
        Remove: FnOnce((P, &[u8], &[u8])) -> Result<(), E>,
    requires check.requires(()), remove.requires(((parent, name, bytes),)),
    ensures result.is_ok() ==> check.ensures((), Ok(()))
        && remove.ensures(((parent, name, bytes),), result),
{
    crate::process_restart_identity::mutate_after_mount_check(
        (parent, name, bytes), check, remove,
    )
}

fn restart_checkpoint_persists_only_the_checked_payload<T, E, Check, Persist>(
    target: T, check: Check, persist: Persist,
) -> (result: Result<(), E>)
    where Check: FnOnce() -> Result<(), E>, Persist: FnOnce(T) -> Result<(), E>,
    requires check.requires(()), persist.requires((target,)),
    ensures result.is_ok() ==> check.ensures((), Ok(()))
        && persist.ensures((target,), result),
{
    crate::process_restart_identity::mutate_after_mount_check(target, check, persist)
}

fn restart_removal_preserves_the_first_error<T: Copy, E: Copy, Remove>(
    target: T, boundary: Result<(), E>, removal: Result<(), E>, remove: Remove,
) -> (result: Result<(), E>)
    where Remove: FnOnce(T) -> Result<(), E>,
    requires
        remove.requires((target,)),
        forall |receipt: Result<(), E>| remove.ensures((target,), receipt) ==> receipt == removal,
    ensures
        result == match boundary { Ok(()) => removal, Err(error) => Err(error) },
        boundary.is_ok() ==> remove.ensures((target,), result),
{
    crate::process_restart_identity::mutate_after_mount_check(
        target,
        || -> (observed: Result<(), E>) ensures observed == boundary { boundary },
        remove,
    )
}

fn restart_move_preserves_target_and_first_error<T, E: Copy, Move: FnOnce(T) -> Result<(), E>>(
    target: T, before: Result<(), E>, moved: Result<(), E>, after: Result<(), E>, relocate: Move,
) -> (result: Result<(), E>)
    requires relocate.requires((target,)),
        forall |receipt: Result<(), E>| relocate.ensures((target,), receipt) ==> receipt == moved,
    ensures result == match before {
        Err(error) => Err(error),
        Ok(()) => match moved { Err(error) => Err(error), Ok(()) => after },
    },
    before.is_ok() ==> relocate.ensures((target,), moved),
{
    crate::process_restart_identity::move_under_rechecked_boundary(
        target,
        || -> (result: Result<(), E>) ensures result == before { before },
        relocate,
        || -> (result: Result<(), E>) ensures result == after { after },
    )
}

fn only_a_fenced_observed_move_can_resume<T, E, Before, Fence, After, Changed>(
    target: &T, before: Before, fence: Fence, after: After, changed: Changed,
) -> (result: Result<bool, E>)
    where Before: FnOnce(&T) -> Result<bool, E>, Fence: FnOnce(&T) -> Result<(), E>,
        After: FnOnce(&T) -> Result<bool, E>, Changed: FnOnce() -> E,
    requires before.requires((target,)), fence.requires((target,)),
        after.requires((target,)), changed.requires(()),
    ensures
        result == Ok(false) ==> before.ensures((target,), Ok(false)),
        result == Ok(true) ==> fence.ensures((target,), Ok(()))
            && before.ensures((target,), Ok(true)) && after.ensures((target,), Ok(true)),
{
    crate::process_restart_identity::resume_reclaim_move(target, before, fence, after, changed)
}

fn resumed_reclaim_move_preserves_the_first_error<E: Copy>(
    first: Result<bool, E>, synced: Result<(), E>, second: Result<bool, E>, changed: E,
) -> (result: Result<bool, E>)
    ensures result == match first {
        Err(error) => Err(error),
        Ok(false) => Ok(false),
        Ok(true) => match synced {
            Err(error) => Err(error),
            Ok(()) => match second {
                Ok(false) => Err(changed),
                outcome => outcome,
            },
        },
    },
{
    crate::process_restart_identity::resume_reclaim_move(
        &(),
        |_| -> (outcome: Result<bool, E>) ensures outcome == first { first },
        |_| -> (outcome: Result<(), E>) ensures outcome == synced { synced },
        |_| -> (outcome: Result<bool, E>) ensures outcome == second { second },
        || -> (error: E) ensures error == changed { changed },
    )
}

fn replay_validates_only_the_selected_reclaim_root<P, R, Read: FnOnce(P) -> R>(
    source: P, moved: P, source_exists: bool, moved_exists: bool, read: Read,
) -> (result: Option<(R, bool)>)
    requires
        source_exists && !moved_exists ==> read.requires((source,)),
        !source_exists && moved_exists ==> read.requires((moved,)),
    ensures match result {
        Some((value, relocated)) => if relocated {
            !source_exists && moved_exists && read.ensures((moved,), value)
        } else {
            source_exists && !moved_exists && read.ensures((source,), value)
        },
        None => source_exists == moved_exists,
    },
{
    crate::process_restart_identity::validate_selected_reclaim_root(
        source, moved, source_exists, moved_exists, read,
    )
}

fn checkpoint_names_require_original_absence<P, E: Copy, Retired>(
    parent: &P, original_absence: Result<bool, E>, retired: Retired, occupied: E,
) -> (result: Result<bool, E>)
    where Retired: FnOnce(&P) -> Result<bool, E>,
    requires original_absence == Ok(true) ==> retired.requires((parent,)),
    ensures match original_absence {
        Ok(true) => retired.ensures((parent,), result),
        Ok(false) => result == Err(occupied),
        Err(error) => result == Err(error),
    },
{
    crate::process_restart_identity::inspect_reclaim_names(
        parent,
        |_| -> (outcome: Result<bool, E>) ensures outcome == original_absence { original_absence },
        retired,
        || -> (error: E) ensures error == occupied { occupied },
    )
}

fn checkpoint_intent_requires_the_observed_parent<B, E: Copy>(
    intent: Option<(bool, B)>, changed: E,
) -> (result: Result<Option<B>, E>)
    ensures result == match intent {
        None => Ok(None),
        Some((true, bytes)) => Ok(Some(bytes)),
        Some((false, _)) => Err(changed),
    },
{
    crate::process_restart_identity::select_checkpoint_intent(
        intent, || -> (error: E) ensures error == changed { changed },
    )
}

fn checkpoint_capture_keeps_each_role_in_its_slot<B, E, Read>(
    fleet: bool, read: Read,
) -> (result: Result<(B, B, Option<B>), E>)
    where Read: Fn(u8) -> Result<B, E>,
    requires read.requires((0u8,)), read.requires((1u8,)), fleet ==> read.requires((2u8,)),
    ensures result matches Ok((workspace, owner, shared)) ==>
        read.ensures((0u8,), Ok(workspace)) && read.ensures((1u8,), Ok(owner))
        && shared.is_some() == fleet
        && (shared matches Some(bytes) ==> read.ensures((2u8,), Ok(bytes))),
{
    crate::process_restart_identity::capture_reclaim_provider_receipts(
        0u8, 1u8, if fleet { Some(2u8) } else { None }, read,
    )
}

fn checkpoint_capture_requires_matching_intent_and_daemon_exit<'a, B, Observe>(
    pid: u32, start: &'a str, bytes: B, canonical: &[u8], intent: &[u8], observe: Observe,
) -> (result: Option<B>)
    where Observe: FnOnce(u32, &'a str) -> bool,
    requires canonical@ == intent@ ==> observe.requires((pid, start)),
    ensures result matches Some(saved) ==>
        saved == bytes && canonical@ == intent@ && observe.ensures((pid, start), true),
{
    crate::process_restart_identity::retain_exited_launch(
        pid, start, bytes, canonical, intent, observe,
    )
}

fn checkpoint_capture_requires_exit_of_the_recorded_provider<'a, B, Observe>(
    pid: u32, start: &'a str, bytes: B, observe: Observe,
) -> (result: Option<B>)
    where Observe: FnOnce(u32, &'a str) -> bool,
    requires observe.requires((pid, start)),
    ensures
        result matches Some(saved) ==> saved == bytes && observe.ensures((pid, start), true),
        result.is_none() ==> observe.ensures((pid, start), false),
{
    crate::process_restart_identity::retain_exited_receipt(pid, start, bytes, observe)
}

fn checkpoint_receipt_passes_the_original_role_and_bytes<Role, R, E: Copy, Decode>(
    role: Role, bytes: &[u8], limit: u64, decode: Decode, oversized: E,
) -> (result: Result<R, E>)
    where Decode: FnOnce(Role, &[u8]) -> Result<R, E>,
    requires bytes.len() <= limit ==> decode.requires((role, bytes)),
    ensures
        bytes.len() <= limit ==> decode.ensures((role, bytes), result),
        bytes.len() > limit ==> result == Err(oversized),
{
    crate::process_restart_identity::validate_bounded_checkpoint_receipt(
        role, bytes, limit, decode,
        || -> (error: E) ensures error == oversized { oversized },
    )
}

fn drained_checkpoint_requires_the_selected_launch_and_shared_receipt(
    version: u8, recorded: u128, selected: u128, pid: u32, valid_start: bool,
    within_limit: bool, shared: bool, expects_shared: bool, intent_matches: bool,
) -> (accepted: bool)
    ensures accepted == (
        version == crate::process_restart_identity::RECORD_VERSION
        && recorded == selected && pid > 1 && valid_start && within_limit
        && shared == expects_shared && intent_matches
    ),
{
    use crate::process_restart_identity::{SharedReceiptPresence, matches, matches_drained_checkpoint};
    let launch_valid = matches(version, recorded, selected, pid, valid_start, true);
    matches_drained_checkpoint(launch_valid, within_limit,
        SharedReceiptPresence { recorded: shared, expected: expects_shared }, intent_matches)
}

fn reopened_reclaim_root_requires_the_exact_intent_bytes<E: Copy>(
    observed: &[u8], intended: &[u8], relocated: bool, conflict: E,
) -> (result: Result<bool, E>)
    ensures result == if observed@ == intended@ { Ok(relocated) } else { Err(conflict) },
{
    crate::process_restart_identity::classify_reopened_reclaim_root(
        observed, intended, relocated,
        || -> (error: E) ensures error == conflict { conflict },
    )
}

fn retained_mount_capture_binds_path_and_descriptor<P: ?Sized, D, E, Open, Read>(
    path: &P, selected: core::num::NonZeroU64, open: Open, read: Read,
) -> (result: Result<Option<D>, E>)
    where Open: FnOnce(&P) -> Result<D, E>,
        Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires open.requires((path,)),
        forall|descriptor: D| open.ensures((path,), Ok(descriptor)) ==> read.requires((&descriptor,)),
    ensures result matches Ok(Some(descriptor)) ==> open.ensures((path,), Ok(descriptor))
        && (exists|observed: core::num::NonZeroU64|
            read.ensures((&descriptor,), Ok(observed)) && observed.get() == selected.get()),
{
    crate::process_restart_identity::capture_linux_mount(path, selected, open, read)
}

fn retained_mount_confirmation_requires_the_selected_descriptor<D, E, Read>(
    selected: core::num::NonZeroU64, snapshot: Option<core::num::NonZeroU64>,
    nonshared: bool, descriptor: &D, read: Read,
) -> (confirmed: bool)
    where Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires (snapshot matches Some(id) && id.get() == selected.get()) && nonshared ==> read.requires((descriptor,)),
    ensures confirmed ==> (snapshot matches Some(id) && id.get() == selected.get()) && nonshared
        && (exists|result: Result<core::num::NonZeroU64, E>|
            read.ensures((descriptor,), result) && (result matches Ok(id) && id.get() == selected.get())),
{
    crate::process_restart_identity::confirms_retained_mount(selected, snapshot, nonshared, descriptor, read)
}

// Follow the retained descriptor from the path open through both ID reads.
fn retained_mount_recheck_uses_the_captured_descriptor<P: ?Sized, D, E, Open, Read, Recheck>(
    path: &P, selected: core::num::NonZeroU64, snapshot: Option<core::num::NonZeroU64>,
    nonshared: bool, open: Open, read: Read, recheck: Recheck,
) -> (result: Result<Option<(D, bool)>, E>)
    where Open: FnOnce(&P) -> Result<D, E>,
        Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
        Recheck: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires open.requires((path,)),
        forall|descriptor: D| open.ensures((path,), Ok(descriptor))
            ==> read.requires((&descriptor,)) && recheck.requires((&descriptor,)),
    ensures result matches Ok(Some((descriptor, confirmed))) ==>
        open.ensures((path,), Ok(descriptor))
        && (exists|initial: core::num::NonZeroU64|
            read.ensures((&descriptor,), Ok(initial)) && initial.get() == selected.get())
        && (confirmed ==> nonshared
            && (snapshot matches Some(id) && id.get() == selected.get())
            && (exists|observed: core::num::NonZeroU64|
                recheck.ensures((&descriptor,), Ok(observed)) && observed.get() == selected.get())),
{
    let Some(descriptor) = retained_mount_capture_binds_path_and_descriptor(
        path, selected, open, read,
    )? else {
        return Ok(None);
    };
    let confirmed = retained_mount_confirmation_requires_the_selected_descriptor(
        selected, snapshot, nonshared, &descriptor, recheck,
    );
    Ok(Some((descriptor, confirmed)))
}

}
