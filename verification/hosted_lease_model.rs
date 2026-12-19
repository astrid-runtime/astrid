//! Trace of a single kernel-issued native mount identity. A fresh issue starts a new trace.
use vstd::prelude::*;

#[path = "hosted_lease_replay.rs"]
pub(super) mod replay;

use crate::mount_reservation::{RequesterKey, RequesterRetirement, Reservation};
use crate::storage_callback::{self, Admission, ClockObservation, Destinations, Effect, Issued, OperationClass};
use crate::storage_filesystem::StorageFilesystemOperationV1;

verus! {

// Compose the two production transitions over an arbitrary patch and cursor.
fn mount_patch_span_preserves_input_bytes(
    original: u64, replacement: u64, offset: u64, data: &[u8], at: u64, capacity: usize,
) -> (result: Option<&[u8]>)
    requires offset as int + data@.len() <= u64::MAX as int,
    ensures result matches Some(bytes) ==>
        offset <= at && 0 < bytes@.len() <= capacity
        && at as int + bytes@.len() <= replacement
        && bytes@ == data@.subrange(at as int - offset as int,
            at as int - offset as int + bytes@.len()),
{
    match storage_callback::replacement_span(original, replacement, offset, data.len(), at, capacity) {
        storage_callback::ReplacementSpan::Patch(start, count) => {
            let bytes = storage_callback::patch_bytes(data, start, count);
            assert(bytes@.len() == count);
            Some(bytes)
        },
        _ => None,
    }
}

// Each production span advances the stream by a positive amount within the
// final extent, or reports exhaustion. This is the per-read progress step.
fn replacement_stream_span_advances(
    old: u64, extent: u64, offset: u64, patch_length: usize, at: u64, capacity: usize,
) -> (next: Option<u64>)
    requires offset as int + patch_length as int <= u64::MAX as int,
    ensures next.is_some() == (at < extent && capacity > 0),
        next matches Some(end) ==> at < end <= extent && end as int <= at as int + capacity,
{
    let count = match storage_callback::replacement_span(old, extent, offset, patch_length, at, capacity) {
        storage_callback::ReplacementSpan::Done => return None,
        storage_callback::ReplacementSpan::Patch(_, count)
        | storage_callback::ReplacementSpan::Original(count)
        | storage_callback::ReplacementSpan::Zero(count) => count,
    };
    storage_callback::advance_replacement_cursor(at, count, extent)
}

// Publication must acknowledge the exact selected replacement or propagate failure.
fn mount_replacement_reports_publication<P>(
    path:&P,held:crate::ObjectId,span:(u64,u64,u64),data:&[u8],budget:u64,
    result:Result<crate::RootState,u8>,
) -> (out:Result<(crate::RootState,u64),u8>)
    ensures out == if (if span.2 <= span.1 {span.2} else {span.1}) as int
        <= span.0 as int + budget as int {
            match result { Ok(root) => Ok((root,span.1)), Err(error) => Err(error) }
        } else {Err(1)},
{
    let receipt = storage_callback::publish_replacement(&(path,held),span,data,budget,
        || -> (error:u8) ensures error == 1 { 1 },
        |target:&(&P,crate::ObjectId),old:u64,new:u64,offset:u64,patch:&[u8]|
            -> (out:Result<crate::RootState,u8>)
            requires *target == (path,held), (old,new,offset) == span, patch == data,
            ensures out == result,
        { result });
    storage_callback::acknowledge_write(receipt,span.1,
        |root:crate::RootState,n:u64| -> (reply:(crate::RootState,u64))
            ensures reply == (root,n),
        { (root,n) },
    )
}

fn mount_append_acknowledges_only_publication(
    result:Result<Option<crate::RootState>,u8>,length:u64,
) -> (out:Result<Option<(crate::RootState,u64)>,u8>)
    ensures out == match result {
        Ok(Some(root)) => Ok(Some((root,length))),
        Ok(None) => Ok(None),
        Err(error) => Err(error),
    },
{
    storage_callback::acknowledge_append(result,length,
        |root:crate::RootState,n:u64| -> (reply:(crate::RootState,u64))
            ensures reply == (root,n),
        { (root,n) },
    )
}

// The final attempt may publish only over the held object's identity.
// Earlier observations cannot authorize publication after the catalog changes.
fn mount_publication_rechecks_held_file(
    held: crate::ObjectId, before_staging: Option<crate::ObjectId>,
    at_publication: Option<crate::ObjectId>,
) -> (decision: (bool, bool))
    ensures decision.0 == (before_staging == Some(held)),
        decision.1 == (at_publication == Some(held)),
{
    let initially_matched = crate::RootState::matches_entry(Some(held), before_staging);
    let may_publish = crate::RootState::matches_entry(Some(held), at_publication);
    (initially_matched, may_publish)
}

// A candidate based on an admitted catalog may advance only while the root
// carrying that catalog still matches the root sampled by the commit.
fn mount_catalog_expectation_survives_commit_selection(
    held: crate::ObjectId, observed: Option<crate::ObjectId>,
    catalog_root: crate::RootState, sampled_root: crate::RootState,
) -> (admitted: bool)
    ensures admitted == (observed == Some(held) && sampled_root == catalog_root
        && sampled_root.generation.value() < u64::MAX),
{
    let Ok(Some(expected_root)) = crate::commit_candidate::catalog_write_root(
        Some(catalog_root), Some(held), observed,
    ) else { return false; };
    let expected = crate::root_transition::version(expected_root);
    let actual = crate::root_transition::version(sampled_root);
    let decision = crate::root_transition::advance(Some(actual), Some(expected));
    proof {
        if crate::root_transition::matches_root(Some(actual), Some(expected)) {
            sampled_root.generation.same_value(catalog_root.generation);
            assert(sampled_root.commit.digest() =~= catalog_root.commit.digest());
            crate::ObjectId::same_digest(sampled_root.commit, catalog_root.commit);
        }
    }
    match decision {
        crate::root_transition::Advance::Next(_) => true,
        _ => false,
    }
}

fn refused_mount_payload_never_reaches_dispatch<E>(
    request: u64, supplied_token: u64, operation: StorageFilesystemOperationV1, error: E,
) -> (result: Option<(u64, u64, StorageFilesystemOperationV1)>)
    where E: Copy,
    ensures result.is_none(),
{
    let decoded = v2_decode_propagates_payload_error(request, supplied_token, operation, error);
    let read = match decoded {
        Ok(value) => Ok(Some(value)),
        Err(error) => Err(error),
    };
    storage_callback::decoded_request(read)
}

// Connect the decoded envelope to the live lease admission. The comparison
// adapter may authenticate only the supplied credential.
fn decoded_mount_request_admits_original_operands<L, Compare>(
    request: u64, token: u64, operation: StorageFilesystemOperationV1,
    lease: L, live: bool, writable: bool, compare: Compare,
) -> (result: Option<(u64, Admission<L, StorageFilesystemOperationV1>)>)
    where Compare: FnOnce(u64) -> bool,
    requires live ==> compare.requires((token,)),
        !(compare.ensures((token,), true) && compare.ensures((token,), false)),
    ensures result matches Some((received, admission)) && received == request
        && (admission is Stale) == !live
        && (admission is Accepted) == (live && compare.ensures((token,), true)
            && (storage_callback::access_class(operation) != OperationClass::Write || writable))
        && (admission matches Admission::Accepted(actual) ==> actual.binding()
            == (lease, operation, storage_callback::access_class(operation))),
{
    let decoded = v2_decode_preserves_callback_authority::<(), _>(request, token, operation);
    let read = match decoded {
        Ok(value) => Ok(Some(value)),
        Err(error) => Err(error),
    };
    let (received, credential, effect) = storage_callback::decoded_request(read)?;
    assert(received == request && credential == token && effect == operation);
    let authenticated = storage_callback::authenticates_live_lease(live,
        || -> (accepted: bool)
            requires live
            ensures compare.ensures((token,), accepted)
        { compare(credential) },
    );
    assert(authenticated == (live && compare.ensures((token,), true)));
    let decision = storage_callback::admit_request(received, lease, live, authenticated, writable, effect);
    assert((decision.1 is Stale) == !live);
    assert((decision.1 is Accepted) == (live && authenticated
        && (storage_callback::access_class(operation) != OperationClass::Write || writable)));
    Some(decision)
}

fn decoded_mount_effect_uses_issued_destination<L, T, B, Compare>(
    request: u64, token: u64, operation: StorageFilesystemOperationV1,
    lease: Destinations<L, T, B>, live: bool, writable: bool, compare: Compare,
) -> (result: (u64, Option<Effect<L, T, B>>))
    where Compare: FnOnce(u64) -> bool,
    requires live ==> compare.requires((token,)),
        !(compare.ensures((token,), true) && compare.ensures((token,), false)),
    ensures result.0 == request,
        result.1.is_some() == (live && compare.ensures((token,), true)
            && (storage_callback::access_class(operation) != OperationClass::Write || writable)),
        (result.1 matches Some(Effect::Volume(..))) == (result.1.is_some() && operation is VolumeInfo),
        result.1 matches Some(Effect::Volume(owner, scope, backing)) ==>
            operation is VolumeInfo && (owner, scope, backing) == lease.parts(),
        result.1 matches Some(Effect::Filesystem(owner, scope, backing, effect, class)) ==>
            !(operation is VolumeInfo) && (owner, scope, backing) == lease.parts()
                && effect == operation && class == storage_callback::access_class(operation),
{
    let decision = decoded_mount_request_admits_original_operands(
        request, token, operation, lease, live, writable, compare,
    );
    let (received, admission) = decision.unwrap();
    let effect = match admission {
        Admission::Accepted(ticket) => Some(ticket.into_effect()),
        _ => None,
    };
    (received, effect)
}

// The admission-selected effect reaches the worker only if its fresh permit
// belongs to the original lease. The original callback permit stays retained.
fn decoded_mount_path_runs_with_its_own_permit(
    request: u64, token: u64, expected: u64,
    lease: Destinations<u64, u64, u64>, operation: StorageFilesystemOperationV1,
    live: bool, writable: bool, guard: Option<u64>, live_after_wait: bool,
    retained: Option<u64>, fresh: Option<u64>,
) -> (result: Option<(u64, u64, u64, u64, StorageFilesystemOperationV1, OperationClass)>)
    ensures
        result.is_some() ==> (!(operation is VolumeInfo) && live && token == expected
            && (storage_callback::access_class(operation) != OperationClass::Write || writable)
            && retained == Some(lease.parts().0) && fresh == Some(lease.parts().0)
            && (if storage_callback::access_class(operation) == OperationClass::Read {
                guard.is_none()
            } else { guard == Some(lease.parts().2) && live_after_wait })),
        result matches Some((permit, old_permit, target, backing, effect, class)) ==>
            permit == lease.parts().0 && retained == Some(old_permit) && target == lease.parts().1
                && backing == lease.parts().2 && effect == operation
                && class == storage_callback::access_class(operation),
{
    let (_, effect) = decoded_mount_effect_uses_issued_destination(
        request, token, operation, lease, live, writable,
        |supplied: u64| -> (matches: bool) ensures matches == (supplied == expected)
        { supplied == expected },
    );
    let Some(Effect::Filesystem(owner, target, backing, effect, _)) = effect else { return None; };
    let Some(retained) = retained else { return None; };
    let Some(worker) = storage_callback::prepare_worker(guard, live_after_wait, (owner, target, backing), effect,
        |held: &u64, selected: &(u64, u64, u64)| -> (matches: bool)
            ensures matches == (*held == selected.2)
        { *held == selected.2 })
        else { return None; };
    let worker = worker.retain_matching(retained,
        |permit: &u64, selected: &((u64, u64, u64), StorageFilesystemOperationV1, OperationClass)|
            -> (matches: bool) ensures matches == (*permit == selected.0.0)
        { *permit == selected.0.0 })?;
    worker.run_matching(
        fresh,
        |permit: &u64, selected: &((u64, u64, u64), StorageFilesystemOperationV1, OperationClass)|
            -> (matches: bool) ensures matches == (*permit == selected.0.0)
        { *permit == selected.0.0 },
        |permit: &u64, held: &(Option<u64>, u64), selected: ((u64, u64, u64), StorageFilesystemOperationV1, OperationClass)|
            -> (out: (u64, u64, u64, u64, StorageFilesystemOperationV1, OperationClass))
            ensures out == (*permit, held.1, selected.0.1, selected.0.2, selected.1, selected.2)
        { (*permit, held.1, selected.0.1, selected.0.2, selected.1, selected.2) },
    )
}

fn mount_operation_completion_updates_dirty_state(operation: StorageFilesystemOperationV1,
    succeeded: bool) -> (update: Option<bool>)
    ensures
        update == if succeeded { match storage_callback::access_class(operation) {
            OperationClass::Read => None, OperationClass::Write => Some(true),
            OperationClass::Sync => Some(false),
        } } else { None },
{
    storage_callback::operation_class(&operation).dirty_update(succeeded)
}

fn mount_completion_preserves_backend_result<S, E, Account>(
    operation: StorageFilesystemOperationV1, result: Result<S, E>, account: Account,
) -> (outcome: Result<S, E>)
    where Account: FnOnce(Option<bool>),
    requires account.requires((storage_callback::access_class(operation).dirty_after(result.is_ok()),)),
    ensures
        outcome == result,
        account.ensures((storage_callback::access_class(operation).dirty_after(result.is_ok()),), ()),
        result.is_err() ==> account.ensures((None,), ()),
{
    let class = storage_callback::operation_class(&operation);
    storage_callback::complete_filesystem((&(),&()),(),operation,class,
        |_:&(),_:&(),_:(),_:StorageFilesystemOperationV1| -> (out:Result<S,E>)
            ensures out == result,
        { result }, account)
}

fn mount_completion_renders_the_original_backend_result<S, E, Account>(
    operation: StorageFilesystemOperationV1, result: Result<S, E>, account: Account,
) -> (reply: Result<S, E>)
    where Account: FnOnce(Option<bool>),
    requires account.requires((storage_callback::access_class(operation).dirty_after(result.is_ok()),)),
    ensures reply == result,
        account.ensures((storage_callback::access_class(operation).dirty_after(result.is_ok()),), ()),
{
    let completed = mount_completion_preserves_backend_result(operation, result, account);
    storage_callback::render_result(completed,
        |success: S| -> (reply: Result<S, E>) ensures reply == Ok(success) { Ok(success) },
        |error: E| -> (reply: Result<S, E>) ensures reply == Err(error) { Err(error) },
    )
}

fn decoded_volume_query_uses_its_own_backing(
    request: u64, token: u64, expected: u64,
    lease: Destinations<u64, u64, u64>, live: bool,
    callback: Option<u64>, fresh: Option<u64>,
) -> (result: Option<(u64, u64, u64)>)
    ensures
        result.is_some() ==> live && token == expected && callback == Some(lease.parts().0)
            && fresh == Some(lease.parts().0),
        result matches Some((admitted, retained, backing)) ==>
            admitted == lease.parts().0 && callback == Some(retained) && backing == lease.parts().2,
{
    let (_, effect) = decoded_mount_effect_uses_issued_destination(
        request, token, StorageFilesystemOperationV1::VolumeInfo, lease, live, false,
        |supplied: u64| -> (matches: bool) ensures matches == (supplied == expected)
        { supplied == expected },
    );
    let Some(Effect::Volume(gate, _, backing)) = effect else { return None; };
    let callback = callback?;
    let worker = crate::worker::Worker::new((), (gate, backing)).retain_matching(callback,
        |permit: &u64, selected: &(u64, u64)| -> (matches: bool) ensures matches == (*permit == selected.0)
        { *permit == selected.0 })?;
    worker.run_matching(
        fresh,
        |permit: &u64, selected: &(u64, u64)| -> (matches: bool) ensures matches == (*permit == selected.0)
        { *permit == selected.0 },
        |permit: &u64, held: &((), u64), selected: (u64, u64)| -> (receipt: (u64, u64, u64))
            ensures receipt == (*permit, held.1, selected.1)
        { (*permit, held.1, selected.1) },
    )
}

fn v2_decode_preserves_callback_authority<E, Id>(
    request: Id, supplied_token: u64, operation: StorageFilesystemOperationV1,
) -> (result: Result<(Id, u64, StorageFilesystemOperationV1), E>)
    ensures result == Ok((request, supplied_token, operation)),
{
    crate::storage_callback::decode_envelope(
        request, supplied_token, operation,
        |wire: StorageFilesystemOperationV1| -> (decoded: Result<StorageFilesystemOperationV1, E>)
            ensures decoded == Ok(wire),
        { Ok(wire) },
    )
}

fn v2_decode_propagates_payload_error<E: Copy>(
    request: u64, supplied_token: u64, operation: StorageFilesystemOperationV1, error: E,
) -> (result: Result<(u64, u64, StorageFilesystemOperationV1), E>)
    ensures result == Err(error),
{
    crate::storage_callback::decode_envelope(
        request, supplied_token, operation,
        |_: StorageFilesystemOperationV1| -> (decoded: Result<StorageFilesystemOperationV1, E>)
            ensures decoded == Err(error),
        { Err(error) },
    )
}

// A stale ID missing after restart cannot select a retirement target.
pub(super) fn absent_mount_cannot_select_retirement<K, L, E, Authorize>(
    id: &K, missing: E, authorize: Authorize,
) -> (result: Result<L, E>)
    where Authorize: FnOnce(L) -> Result<L, E>,
    ensures result == Err(missing),
{
    let selected = missing_mount_registry_entry_refuses_lookup(id, authorize);
    crate::mount_retirement::retirement_target(
        selected, || -> (error: E) ensures error == missing { missing },
    )
}

fn sealed_mount_cannot_render_status<L, S, Render>(lease: &L, render: Render)
    -> (status: Option<S>)
    where Render: FnOnce(&(), &L) -> S,
    ensures status.is_none(),
{
    crate::storage_lease_requester::render_status(lease, None, |_: &(), _: &L| true, render)
}

// An old ID is unavailable when the fresh registry has no entry for it.
// Even cross-owner authority is consulted only for an observed live lease.
fn missing_mount_registry_entry_refuses_lookup<K, L, E, Authorize>(
    old_id: &K, authorize: Authorize,
) -> (result: Result<Option<L>, E>)
    where Authorize: FnOnce(L) -> Result<L, E>,
    ensures result == Ok(None),
{
    crate::storage_lease_requester::resolve_live_entry(
        old_id, |_: &K| -> (entry: Option<L>) ensures entry.is_none() { None }, authorize,
    )
}

// Compose the boot gate with its first management lookup, before publishes.
// The native lookup adapter must agree with the emptiness observation.
pub(super) fn fresh_boot_mount_lookup<P, Table, K, L, E, PendingEmpty, LiveEmpty, Lookup, Authorize>(
    pending: P, live: Table, old_id: &K,
    pending_empty: PendingEmpty, live_empty: LiveEmpty, lookup: Lookup, authorize: Authorize,
) -> (result: Option<Result<Option<L>, E>>)
    where PendingEmpty: FnOnce(&P) -> bool, LiveEmpty: FnOnce(&Table) -> bool,
        Lookup: FnOnce(&Table, &K) -> Option<L>, Authorize: FnOnce(L) -> Result<L, E>,
    requires
        pending_empty.requires((&pending,)), live_empty.requires((&live,)),
        live_empty.ensures((&live,), true) ==> lookup.requires((&live, old_id)),
        live_empty.ensures((&live,), true) ==> forall|entry: L|
            !lookup.ensures((&live, old_id), Some(entry)),
    ensures result.is_some() ==> result == Some(Ok(None))
        && pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), true)
        && lookup.ensures((&live, old_id), None),
        result.is_none() ==> pending_empty.ensures((&pending,), false)
            || (pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), false)),
{
    let Some((_, table)) = crate::storage_lease_requester::initialize_fresh_tables(
        || -> (constructed: P) ensures constructed == pending { pending },
        || -> (constructed: Table) ensures constructed == live { live },
        pending_empty, live_empty,
    ) else { return None; };
    let selected = crate::storage_lease_requester::resolve_from_live_table(
        &table, old_id, lookup, authorize,
    );
    Some(selected)
}

fn refuse_unbound_mount_management<L>(lease: L, issued: Option<[u8; 32]>)
    -> (selected: Option<L>)
    ensures selected.is_none(),
{
    crate::storage_lease_requester::select_management_lease(
        lease, issued, false,
        || -> (uid: Option<[u8; 32]>) ensures uid.is_none() { None },
    )
}

// A registry miss survives the production status and sync admission path.
fn absent_mount_cannot_admit_management<K, L, E, Authorize, Live>(
    id: &K, missing: E, stale: E, authorize: Authorize, live: Live,
) -> (result: Result<L, E>)
    where Authorize: FnOnce(L) -> Result<L, E>, Live: FnOnce(&L) -> bool,
    ensures result == Err(missing),
{
    let selected = missing_mount_registry_entry_refuses_lookup(id, authorize);
    crate::storage_lease_requester::require_live_entry(
        selected, || -> (error: E) ensures error == missing { missing }, stale, live,
    )
}

fn route_principal_mount_without_system_projection<P, F, W, B>(
    principal: P, backing: B, operation: StorageFilesystemOperationV1,
) -> (result: (B, crate::mount_destination::Backend<P,F,W>))
    ensures
        result.0 == backing,
        !(result.1 is SystemProjection),
        result.1 matches crate::mount_destination::Backend::Filesystem(target, request) ==>
            target == crate::mount_destination::Target::OwnerRoot(crate::storage_subtree::Owner::Principal(principal))
                && request == operation,
{
    crate::mount_destination::Target::OwnerRoot(crate::storage_subtree::Owner::Principal(principal))
        .backend_on(backing, operation)
}

fn read_grant_cannot_manage_another_mount<L>(
    lease: L, issued: [u8; 32], caller: [u8; 32],
) -> (selected: Option<L>)
    requires issued@ != caller@,
    ensures selected.is_none(),
{
    let grants = crate::mount_management_authority::MountGrants {
        full: false, read: true, write: false,
    };
    crate::storage_lease_requester::select_management_lease(
        lease, Some(issued), grants.allows_cross_owner(true),
        || -> (uid: Option<[u8; 32]>) ensures uid == Some(caller) { Some(caller) },
    )
}

fn preserve_replacement_mount_on_disable<L, Seal: FnOnce(&L)>(
    alias: &str, original: [u8; 32], replacement: [u8; 32], lease: L, seal: Seal,
) -> (result: (bool, Option<L>))
    requires original@ != replacement@, seal.requires((&lease,)),
    ensures !result.0, result.1.is_none(),
{
    let captured = Some(original);
    let observed = Some(replacement);
    let scope = RequesterRetirement::for_disable(captured, observed);
    let retired = RequesterKey::Registered(replacement).seal_matching(
        alias, captured, scope, lease, seal,
    );
    (scope.stable_through_drain(observed, observed), retired)
}

enum Phase { Preparing, Published, Closed }
enum Event { Publish, Retire { affected: bool }, Revoke, Restart, Callback }

spec fn step(phase: Phase, event: Event) -> Phase {
    match event {
        Event::Publish if phase == Phase::Preparing => Phase::Published,
        Event::Retire { affected: true } | Event::Revoke | Event::Restart => Phase::Closed,
        _ => phase,
    }
}

spec fn after(events: Seq<Event>, count: int) -> Phase
    recommends 0 <= count <= events.len(),
    decreases count,
{
    if count <= 0 { Phase::Preparing }
    else { step(after(events, count - 1), events[count - 1]) }
}

/// Closing an identity is irreversible even if late publications and callbacks follow.
proof fn closure_persists(events: Seq<Event>, closed_at: int, count: int)
    requires
        0 <= closed_at < count <= events.len(),
        step(after(events, closed_at), events[closed_at]) == Phase::Closed,
    ensures after(events, count) == Phase::Closed,
    decreases count - closed_at,
{
    if count > closed_at + 1 { closure_persists(events, closed_at, count - 1); }
}

/// Revoke, matching requester retirement and restart all close this identity.
proof fn no_admission_after_close(events: Seq<Event>, i: int, count: int)
    requires 0 <= i < count <= events.len(),
        events[i] == Event::Revoke || events[i] == Event::Restart ||
            events[i] == (Event::Retire { affected: true }),
    ensures after(events, count) == Phase::Closed,
{
    closure_persists(events, i, count);
}

proof fn publication_opens_a_fresh_identity()
    ensures step(Phase::Preparing, Event::Publish) == Phase::Published,
{}

/// A rebound alias provides neither a profile write nor retirement of its
/// replacement leases. The original UID still selects its own leases.
fn disable_after_registered_alias_rebind(
    alias: &str,
    original: [u8; 32],
    replacement: [u8; 32],
) -> (effects: (Result<Option<()>, ()>, bool, bool, bool))
    requires original@ != replacement@,
    ensures effects == (Ok(None), true, false, false),
{
    let captured = Some(original);
    let observed = Some(replacement);
    let scope = RequesterRetirement::for_disable(captured, observed);
    (
        crate::profile_state_binding::apply(
            &alias, &false, Some(original.as_slice()), Some(replacement.as_slice()),
            || -> (result: Result<(), ()>) ensures result == Ok(()), { Ok(()) },
            |_, _| (),
        ),
        RequesterKey::Registered(original).retires(alias, captured, scope),
        RequesterKey::Registered(replacement).retires(alias, captured, scope),
        RequesterKey::Management(alias).retires(alias, captured, scope),
    )
}

// Startup consumes the same pair presented for publication, or the caller
// gets that exact pair back and can roll back the prepared listener.
fn publish_prepared_mount<R,L,H,Insert,Start>(
    reservation: &mut Reservation<R>, matches_scope: bool, candidate: (L,H),
    insert: Insert, start: Start,
) -> (result: Result<(),(L,H)>)
    where Insert: FnOnce(&(L,H)), Start: FnOnce((L,H)),
    requires matches_scope && *old(reservation) is Preparing ==> (
        insert.requires((&candidate,)) && start.requires((candidate,))),
    ensures
        (result is Ok) == (matches_scope && *old(reservation) is Preparing),
        result is Ok ==> insert.ensures((&candidate,), ()) && start.ensures((candidate,), ()),
        result is Err ==> result == Err(candidate),
{
    let install = |selected: (L,H)|
        requires selected == candidate, insert.requires((&selected,)), start.requires((selected,)),
        ensures insert.ensures((&selected,), ()) && start.ensures((selected,), ()),
    {
        crate::mount_reservation::install_before_start(selected, insert, start);
    };
    reservation.install_or_return(matches_scope, candidate, install)
}

fn wrong_mount_registry_cannot_publish_through_a_matching_reservation<H>(
    listener: H, requester: u64,
) -> (refusal: Result<(), H>)
    ensures refusal == Err(listener),
{
    use crate::mount_reservation::publication_matches_scope;
    let mut reservation = Reservation::Preparing(requester);
    let matches_scope = publication_matches_scope(true, false, true);
    reservation.install_or_return(matches_scope, listener, |_| ())
}

// Interpret the issue map entry, listener publication and per-lease revoked bit.
// Their synchronization and the transport's process lifetime are adapter obligations.
struct RuntimeLease<T,B> {
    issued: Issued<T,B>,
    issue: Reservation<()>,
    published: bool,
    revoked: bool,
}

impl<T,B> RuntimeLease<T,B> {
    spec fn phase(self) -> Phase {
        if self.revoked { Phase::Closed }
        else if self.published { Phase::Published }
        else if self.issue is Preparing { Phase::Preparing }
        else { Phase::Closed }
    }

    fn publish(&mut self) -> (ok: bool)
        requires old(self).issue is Preparing ==> !old(self).published && !old(self).revoked,
        ensures
            ok == (old(self).phase() == Phase::Preparing),
            final(self).phase() == step(old(self).phase(), Event::Publish),
    {
        let ok = self.issue.install_or_return(true, (), |()| {}).is_ok();
        if ok { self.published = true; }
        ok
    }

    fn refuse_mismatched_publication(&mut self)
        ensures *final(self) == *old(self),
    {
        let published = self.issue.install_or_return(false, (), |()| {});
        assert(published == Err(()));
    }

    fn retire(&mut self, affected: bool)
        ensures final(self).phase() == step(old(self).phase(), Event::Retire { affected }),
    {
        self.issue.retire(affected);
        if affected { self.revoked = true; }
    }

    fn callback<L>(&self, lease: L, clock: &ClockObservation, authenticated: bool,
        writable: bool, operation: StorageFilesystemOperationV1)
        -> (result: Admission<L, StorageFilesystemOperationV1>)
        ensures
            (result is Accepted) == (self.phase() == Phase::Published && clock.valid() &&
                authenticated && (storage_callback::access_class(operation) != OperationClass::Write || writable)),
            result matches Admission::Accepted(value) ==>
                value.binding() == (lease, operation, storage_callback::access_class(operation)),
    {
        let active = self.published && !self.revoked && clock.permits();
        storage_callback::admit(lease, active, authenticated, writable, operation)
    }

    /// Compose lease phase, credential and access checks with final dispatch.
    fn effect<'a,L>(&'a self, lease_id: L, clock: &ClockObservation,
        authenticated: bool, writable: bool, operation: StorageFilesystemOperationV1)
        -> (result: Option<Effect<L,&'a T,&'a B>>)
        ensures
            result.is_some() == (self.phase() == Phase::Published && clock.valid() &&
                authenticated && (storage_callback::access_class(operation) != OperationClass::Write || writable)),
            result matches Some(Effect::Volume(lease, scope, backing)) ==>
                operation is VolumeInfo && lease == lease_id && *scope == self.issued.scope && *backing == self.issued.backing,
            result matches Some(Effect::Filesystem(lease, target, backing, op, class)) ==>
                !(operation is VolumeInfo) && lease == lease_id && *target == self.issued.scope &&
                *backing == self.issued.backing && op == operation && class == storage_callback::access_class(operation),
    {
        match self.callback(self.issued.bind(lease_id), clock, authenticated, writable, operation) {
            Admission::Accepted(ticket) => Some(ticket.into_effect()),
            _ => None,
        }
    }

    /// A serialized filesystem sink is called with the fence and scope that
    /// survived both initial admission and the post-wait liveness observation.
    fn serialized_effect<G,R,F>(&self, guard: Option<G>, clock: &ClockObservation,
        authenticated: bool, writable: bool, live_after_wait: bool,
        operation: StorageFilesystemOperationV1, sink: F) -> (result: Option<R>)
        where F: FnOnce(&Option<G>, (&T, StorageFilesystemOperationV1, OperationClass)) -> R,
        requires
            storage_callback::access_class(operation) != OperationClass::Read,
            sink.requires((&guard, (&self.issued.scope, operation, storage_callback::access_class(operation)))),
        ensures
            result.is_some() == (self.phase() == Phase::Published && clock.valid() &&
                authenticated && (storage_callback::access_class(operation) != OperationClass::Write || writable) &&
                guard.is_some() && live_after_wait),
            result matches Some(receipt) ==> sink.ensures((&guard,
                (&self.issued.scope, operation, storage_callback::access_class(operation))), receipt),
    {
        if let Some(Effect::Filesystem(_, scope, _, op, _)) =
                self.effect((), clock, authenticated, writable, operation) {
            if let Some(worker) = storage_callback::prepare_worker(guard, live_after_wait, scope, op,
                |_, _| -> (matches: bool) ensures matches { true }) {
                return Some(worker.run(sink));
            }
        }
        None
    }

    /// Once the runtime phase refines this trace prefix, even an authenticated
    /// caller with write permission can obtain no effect after closure.
    fn effect_after_closure<'a,L>(&'a self, lease: L, clock: &ClockObservation,
        operation: StorageFilesystemOperationV1, Ghost(events): Ghost<Seq<Event>>,
        Ghost(closed): Ghost<int>, Ghost(count): Ghost<int>)
        -> (result: Option<Effect<L,&'a T,&'a B>>)
        requires 0 <= closed < count <= events.len(),
            events[closed] == Event::Revoke || events[closed] == Event::Restart ||
                events[closed] == (Event::Retire { affected: true }),
            self.phase() == after(events, count),
        ensures result.is_none(),
    {
        proof { no_admission_after_close(events, closed, count); }
        self.effect(lease, clock, true, true, operation)
    }
}

// Compose issuance with the production credential comparison. The digest
// attached to the issued credential is the digest used for admission.
fn accept_issued_mount_credential<I, L, T, Hash, Rehash, Compare>(
    request_id: I, lease: L, token: T, digest: [u8; 32],
    operation: StorageFilesystemOperationV1, hash: Hash, rehash: Rehash, compare: Compare,
) -> (result: (I, Admission<L, StorageFilesystemOperationV1>))
    where Hash: FnOnce(&T) -> [u8; 32], Rehash: FnOnce(&T) -> [u8; 32],
        Compare: FnOnce(&[u8; 32], &[u8; 32]) -> bool,
    requires
        hash.requires((&token,)), rehash.requires((&token,)),
        forall|value: [u8; 32]| hash.ensures((&token,), value) ==> value == digest,
        forall|value: [u8; 32]| rehash.ensures((&token,), value) ==> value == digest,
        compare.requires((&digest, &digest)),
        !compare.ensures((&digest, &digest), false),
    ensures result.0 == request_id, result.1 is Accepted,
{
    let (issued, issued_digest) = storage_callback::bind_issued_credential(token, hash);
    let authenticated = storage_callback::authenticates_live_lease(true, || -> (accepted: bool)
        ensures accepted,
    {
        storage_callback::compare_credential(&issued_digest, &issued, rehash, compare)
    });
    storage_callback::admit_request(request_id, lease, true, authenticated, true, operation)
}

// Preparing a manifest calls the writer with the selected state and its
// token, and keeps the exact bound listener beside the returned receipt.
fn prepare_mount_manifest<L, State, Token, Receipt, E, Write, Rollback>(
    listener: L, state: State, token: Token, write: Write, rollback: Rollback,
) -> (result: Result<(L, Receipt), E>)
    where Write: FnOnce((State, Token)) -> Result<Receipt, E>, Rollback: FnOnce(L),
    requires write.requires(((state, token),)), rollback.requires((listener,)),
    ensures match result {
        Ok((selected, receipt)) => selected == listener
            && write.ensures(((state, token),), Ok(receipt)),
        Err(error) => write.ensures(((state, token),), Err(error))
            && rollback.ensures((listener,), ()),
    },
{
    crate::mount_reservation::prepare_publication(Ok(listener), (state, token), write, rollback)
}

fn failed_manifest_closes_listener_before_cleaning_its_selected_paths(
    listener: u64, root: u64, endpoint: u64, error: u64,
) -> (candidate: Result<(u64, ()), u64>)
    ensures candidate == Err(error),
{
    crate::mount_reservation::prepare_publication(
        Ok(listener), (root, endpoint),
        |paths: (u64, u64)| -> (written: Result<(), u64>)
            requires paths == (root, endpoint)
            ensures written == Err(error)
        { Err(error) },
        |bound: u64| requires bound == listener {
            crate::mount_retirement::close_before_release(
                bound, (root, endpoint),
                |native: u64| -> (closed: u64)
                    requires native == listener
                    ensures closed == listener
                { native },
                |paths: (u64, u64), closed: u64|
                    requires paths == (root, endpoint), closed == listener
                {},
            );
        },
    )
}

// The directory receipt must bind the exact resource selected for this
// mount. A rejected reservation reaches neither the listener nor its cleanup.
fn bind_after_exclusive_mount_reservation<Listener, Error, Bind>(
    resource: u64,
    reservation: Result<u64, Error>,
    mismatched: Error,
    bind: Bind,
) -> (listener: Result<Listener, Error>)
    where Bind: FnOnce(u64) -> Result<Listener, Error>,
    requires reservation == Ok(resource) ==> bind.requires((resource,)),
    ensures match reservation {
        Err(error) => listener == Err(error),
        Ok(claimed) => if claimed == resource {
            bind.ensures((resource,), listener)
        } else {
            listener == Err(mismatched)
        },
    },
{
    let claimed = reservation?;
    if claimed != resource { return Err(mismatched); }
    bind(claimed)
}

// The native reservation checks and the listener bind must use the
// same selected resource. Neither callback errors nor an occupied
// resource can produce a bound listener.
fn reserve_native_mount_then_bind<E, Listener, Ensure, Create, Bind>(
    parent: u64, resource: u64, ensure_parent: Ensure, create: Create, bind: Bind,
) -> (listener: Result<Listener, E>)
    where Ensure: FnOnce(&u64) -> Result<(), E>,
        Create: FnOnce(&u64) -> Result<(), E>,
        Bind: FnOnce(u64) -> Result<Listener, E>,
    requires
        ensure_parent.requires((&parent,)),
        ensure_parent.ensures((&parent,), Ok(())) ==> create.requires((&resource,)),
        ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(())) ==> bind.requires((resource,)),
    ensures
        listener.is_ok() ==> ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(()))
            && bind.ensures((resource,), listener),
        listener matches Err(error) ==>
            ensure_parent.ensures((&parent,), Err(error))
            || (ensure_parent.ensures((&parent,), Ok(()))
                && (create.ensures((&resource,), Err(error))
                    || (create.ensures((&resource,), Ok(()))
                        && bind.ensures((resource,), Err(error))))),
{
    crate::mount_reservation::reserve_resource(&parent, &resource, ensure_parent, create)?;
    bind(resource)
}

// A manifest can accompany only the listener bound after the
// reservation for this resource, using the issued state and token.
fn reserve_native_mount_and_prepare<E, L, S, T, P, Ensure, Create, Bind, Write, Rollback>(
    parent: u64, resource: u64, state: S, token: T,
    ensure_parent: Ensure, create: Create, bind: Bind, write: Write, rollback: Rollback,
) -> (prepared: Result<(L, P), E>)
    where Ensure: FnOnce(&u64) -> Result<(), E>,
        Create: FnOnce(&u64) -> Result<(), E>,
        Bind: FnOnce(u64) -> Result<L, E>,
        Write: FnOnce((S, T)) -> Result<P, E>,
        Rollback: FnOnce(L),
    requires
        ensure_parent.requires((&parent,)),
        ensure_parent.ensures((&parent,), Ok(())) ==> create.requires((&resource,)),
        ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(())) ==> bind.requires((resource,)),
        forall|listener: L| bind.ensures((resource,), Ok(listener))
            ==> write.requires(((state, token),)) && rollback.requires((listener,)),
    ensures
        prepared matches Ok((listener, manifest)) ==>
            ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(()))
            && bind.ensures((resource,), Ok(listener))
            && write.ensures(((state, token),), Ok(manifest)),
{
    let bound = reserve_native_mount_then_bind(parent, resource, ensure_parent, create, bind)?;
    prepare_mount_manifest(bound, state, token, write, rollback)
}

// Only the listener from a successfully prepared manifest can be
// installed. A retirement that refuses installation returns that handle
// to rollback rather than exposing the manifest as a completed lease.
fn publish_native_mount_after_preparation<E, L, P, Install, Rollback>(
    prepared: Result<(L, P), E>, install: Install, rejected: E, rollback: Rollback,
) -> (published: Result<P, E>)
    where Install: FnOnce(L) -> Result<(), L>, Rollback: FnOnce(L),
    requires
        prepared matches Ok((listener, _)) ==> install.requires((listener,)),
        forall|listener: L, manifest: P, refused: L|
            prepared == Ok((listener, manifest)) && install.ensures((listener,), Err(refused))
            ==> refused == listener && rollback.requires((listener,)),
    ensures
        published matches Ok(manifest) ==> exists|listener: L|
            #[trigger] install.ensures((listener,), Ok(())) && prepared == Ok((listener, manifest)),
        prepared matches Err(error) ==> published == Err(error),
        prepared matches Ok((listener, _)) ==> published.is_err()
            ==> published == Err(rejected) && rollback.ensures((listener,), ()),
{
    crate::mount_reservation::publish_prepared(prepared, install, rejected, rollback)
}

// Tie every successful publication to one resource, issued state, token,
// and listener across preparation and installation.
fn publish_reserved_native_mount<E, L, S, T, P, Ensure, Create, Bind, Write, Install, PrepareRollback, InstallRollback>(
    parent: u64, resource: u64, state: S, token: T,
    ensure_parent: Ensure, create: Create, bind: Bind, write: Write,
    prepare_rollback: PrepareRollback, install: Install, rejected: E, install_rollback: InstallRollback,
) -> (published: Result<P, E>)
    where Ensure: FnOnce(&u64) -> Result<(), E>,
        Create: FnOnce(&u64) -> Result<(), E>,
        Bind: FnOnce(u64) -> Result<L, E>,
        Write: FnOnce((S, T)) -> Result<P, E>,
        PrepareRollback: FnOnce(L),
        Install: FnOnce(L) -> Result<(), L>,
        InstallRollback: FnOnce(L),
    requires
        ensure_parent.requires((&parent,)),
        ensure_parent.ensures((&parent,), Ok(())) ==> create.requires((&resource,)),
        ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(())) ==> bind.requires((resource,)),
        forall|listener: L| #[trigger] bind.ensures((resource,), Ok(listener))
            ==> write.requires(((state, token),)) && prepare_rollback.requires((listener,))
                && install.requires((listener,)) && install_rollback.requires((listener,)),
        forall|listener: L, refused: L| #[trigger] install.ensures((listener,), Err(refused))
            ==> refused == listener,
    ensures
        published matches Ok(manifest) ==>
            ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(()))
            && write.ensures(((state, token),), Ok(manifest))
            && (exists|listener: L| #[trigger] install.ensures((listener,), Ok(()))
                && bind.ensures((resource,), Ok(listener))),
{
    let prepared = reserve_native_mount_and_prepare(
        parent, resource, state, token, ensure_parent, create, bind, write, prepare_rollback,
    );
    publish_native_mount_after_preparation(prepared, install, rejected, install_rollback)
}

// Follow the production install adapter: carry the issued allocation
// beside its prepared listener when claiming the locked requester row.
fn install_prepared_mount_for_requester<R, L, S, Requester, Insert, Start>(
    pending: Option<&mut crate::mount_reservation::Reservation<R>>,
    same_mount: bool, same_registry: bool, state: S, listener: L,
    same_requester: Requester, insert: Insert, start: Start,
) -> (installed: Result<(), L>)
    where Requester: FnOnce(&R) -> bool, Insert: FnOnce(&(S, L)), Start: FnOnce((S, L)),
    requires
        match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.requires((&requester,)),
                crate::mount_reservation::Reservation::Closed => true,
            },
            None => true,
        },
        insert.requires((&(state, listener),)),
        insert.ensures((&(state, listener),), ()) ==> start.requires(((state, listener),)),
    ensures
        installed.is_ok() ==> same_mount && same_registry && match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.ensures((&requester,), true),
                crate::mount_reservation::Reservation::Closed => false,
            },
            None => false,
        },
        installed.is_ok() ==> insert.ensures((&(state, listener),), ())
            && start.ensures(((state, listener),), ()),
        installed.is_err() ==> installed == Err(listener),
{
    match crate::mount_reservation::publish_scoped(
        pending, same_mount, same_registry, (state, listener), same_requester, insert, start,
    ) {
        Ok(()) => Ok(()),
        Err((_, rejected_listener)) => Err(rejected_listener),
    }
}

// A publication receipt requires the locked scope check and startup
// of the exact prepared listener. Refusal sends that listener to rollback.
fn publish_prepared_mount_for_requester<R, L, S, P, E, Requester, Insert, Start, Rollback>(
    pending: Option<&mut crate::mount_reservation::Reservation<R>>,
    same_mount: bool, same_registry: bool, state: S, listener: L, manifest: P,
    same_requester: Requester, insert: Insert, start: Start, rejected: E, rollback: Rollback,
) -> (published: Result<P, E>)
    where Requester: FnOnce(&R) -> bool, Insert: FnOnce(&(S, L)),
        Start: FnOnce((S, L)), Rollback: FnOnce(L),
    requires
        match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.requires((&requester,)),
                crate::mount_reservation::Reservation::Closed => true,
            },
            None => true,
        },
        insert.requires((&(state, listener),)),
        insert.ensures((&(state, listener),), ()) ==> start.requires(((state, listener),)),
        rollback.requires((listener,)),
    ensures
        published.is_ok() ==> published == Ok(manifest) && same_mount && same_registry
            && insert.ensures((&(state, listener),), ()) && start.ensures(((state, listener),), ())
            && match pending {
                Some(entry) => match *entry {
                    crate::mount_reservation::Reservation::Preparing(requester) =>
                        same_requester.ensures((&requester,), true),
                    crate::mount_reservation::Reservation::Closed => false,
                },
                None => false,
            },
        published.is_err() ==> published == Err(rejected) && rollback.ensures((listener,), ()),
{
    let install = |selected: L| -> (out: Result<(), L>)
        requires selected == listener,
        ensures
            out.is_ok() ==> same_mount && same_registry
                && insert.ensures((&(state, listener),), ())
                && start.ensures(((state, listener),), ())
                && match pending {
                    Some(entry) => match *entry {
                        crate::mount_reservation::Reservation::Preparing(requester) =>
                            same_requester.ensures((&requester,), true),
                        crate::mount_reservation::Reservation::Closed => false,
                    },
                    None => false,
                },
            out.is_err() ==> out == Err(listener),
    {
        install_prepared_mount_for_requester(
            pending, same_mount, same_registry, state, selected, same_requester, insert, start,
        )
    };
    publish_native_mount_after_preparation(Ok((listener, manifest)), install, rejected, rollback)
}

// A reservation refusal returns the exact listener even when retirement
// races with publication. The checked publisher can therefore use that
// same listener as its rollback subject.
fn absent_mount_reservation_rolls_back_prepared_listener<L, P, E, Rollback>(
    listener: L, receipt: P, rejected: E, rollback: Rollback,
) -> (result: Result<P, E>)
    where Rollback: FnOnce(L),
    requires rollback.requires((listener,)),
    ensures result.is_err() ==> result == Err(rejected) && rollback.ensures((listener,), ()),
{
    let refuse = |candidate: L| -> (result: Result<(), L>)
        ensures result == Err(candidate),
    {
        crate::mount_reservation::publish_reserved(None::<()>, candidate, |_, handle| Err(handle))
    };
    crate::mount_reservation::publish_prepared(Ok((listener, receipt)), refuse, rejected, rollback)
}

fn mount_publication_returns_receipt_only_after_installation(
    listener: u64, manifest: u64, install_allowed: bool, refusal: u64,
) -> (published: Result<u64, u64>)
    ensures published == if install_allowed { Ok(manifest) } else { Err(refusal) },
{
    crate::mount_reservation::publish_prepared(
        Ok((listener, manifest)),
        |handle: u64| -> (result: Result<(), u64>)
            requires handle == listener
            ensures result == if install_allowed { Ok(()) } else { Err(handle) }
        {
            if install_allowed { Ok(()) } else { Err(handle) }
        },
        refusal,
        |handle: u64| requires handle == listener {},
    )
}

fn refused_publication_rolls_back_selected_listener<L, P, E, Rollback>(
    listener: L, receipt: P, rejected: E, rollback: Rollback,
) -> (result: Result<P, E>)
    where Rollback: FnOnce(L),
    requires rollback.requires((listener,)),
    ensures result.is_err() ==> result == Err(rejected) && rollback.ensures((listener,), ()),
{
    let refuse = |candidate: L| -> (result: Result<(), L>)
        ensures result == Err(candidate),
    { Err(candidate) };
    crate::mount_reservation::publish_prepared(Ok((listener, receipt)), refuse, rejected, rollback)
}

// The production check must compare the previous credential's digest
// against the exact digest installed in the replacement listener.
pub(super) fn previous_credential_cannot_enter_fresh_listener<I, L, S: ?Sized, Hash, Compare>(
    request_id: I,
    lease: L,
    operation: StorageFilesystemOperationV1,
    live: bool,
    writable: bool,
    issued: &[u8; 32],
    previous: &S,
    previous_digest: [u8; 32],
    hash: Hash,
    compare: Compare,
) -> (result: (I, Admission<L, StorageFilesystemOperationV1>))
    where Hash: FnOnce(&S) -> [u8; 32], Compare: FnOnce(&[u8; 32], &[u8; 32]) -> bool,
    requires
        live ==> hash.requires((previous,)),
        live ==> forall|digest: [u8; 32]| hash.ensures((previous,), digest) ==> digest == previous_digest,
        live ==> issued@ != previous_digest@,
        live ==> compare.requires((issued, &previous_digest)),
        live ==> forall|digest: [u8; 32]| compare.ensures((issued, &digest), true)
            ==> issued@ == digest@,
    ensures result.0 == request_id, (result.1 is Unauthorized) == live,
        (result.1 is Stale) == !live, !(result.1 is Accepted),
{
    let authenticate = || -> (accepted: bool)
        requires live,
        ensures !accepted,
    {
        storage_callback::compare_credential(issued, previous, hash, compare)
    };
    let authenticated = storage_callback::authenticates_live_lease(live, authenticate);
    storage_callback::admit_request(request_id, lease, live, authenticated, writable, operation)
}

// Follow the prior credential through the V2 envelope used by the restarted
// listener. A live replacement returns unauthorized before choosing a sink.
fn decoded_previous_mount_credential_is_refused<L>(
    request: String, lease: L, operation: StorageFilesystemOperationV1, live: bool,
    issued: [u8; 32], previous: u64, previous_digest: [u8; 32],
) -> (result: Option<(String, Admission<L, StorageFilesystemOperationV1>)>)
    requires live ==> issued@ != previous_digest@,
    ensures result matches Some((received, admission)) && received == request
        && (admission is Unauthorized) == live && (admission is Stale) == !live,
{
    let decoded = v2_decode_preserves_callback_authority::<(), _>(request, previous, operation);
    let read = match decoded { Ok(value) => Ok(Some(value)), Err(error) => Err(error) };
    let (received, credential, action) = storage_callback::decoded_request(read)?;
    assert(credential == previous);
    Some(previous_credential_cannot_enter_fresh_listener(
        received, lease, action, live, true, &issued, &credential, previous_digest,
        |supplied: &u64| -> (digest: [u8; 32]) requires *supplied == previous
            ensures digest == previous_digest
        { previous_digest },
        |expected: &[u8; 32], actual: &[u8; 32]| -> (equal: bool)
            ensures equal == (expected@ == actual@)
        {
            if expected.as_slice() != actual.as_slice() { return false; }
            assert(expected@ =~= actual@);
            true
        },
    ))
}

// Bind the replacement token at issuance before considering the decoded old
// credential. The boundary assumes the two native digests are distinct.
fn issued_replacement_rejects_previous_mount_credential<L>(
    request: String, lease: L, operation: StorageFilesystemOperationV1,
    replacement: u64, replacement_digest: [u8; 32], previous: u64, previous_digest: [u8; 32],
) -> (result: Option<(String, Admission<L, StorageFilesystemOperationV1>)>)
    requires replacement_digest@ != previous_digest@,
    ensures result matches Some((received, admission)) && received == request
        && admission is Unauthorized,
{
    let (_, installed_digest) = storage_callback::bind_issued_credential(replacement,
        |supplied: &u64| -> (digest: [u8; 32]) requires *supplied == replacement
            ensures digest == replacement_digest
        { replacement_digest });
    decoded_previous_mount_credential_is_refused(
        request, lease, operation, true, installed_digest, previous, previous_digest,
    )
}

// Compose re-issuance, admission refusal, and production envelope selection.
pub(super) fn replacement_mount_replies_to_old_credential_with_exact_refusal<L>(
    request: String, lease: L, operation: StorageFilesystemOperationV1,
    replacement: u64, replacement_digest: [u8; 32], previous: u64, previous_digest: [u8; 32],
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
) -> (reply: (L, crate::mount_wire_reply::StorageFilesystemReply))
    requires replacement_digest@ != previous_digest@,
    ensures reply.0 == lease, exact_credential_refusal(reply.1, version, request),
{
    use crate::mount_wire_reply::*;
    let (received, admission) = issued_replacement_rejects_previous_mount_credential(
        request, &lease, operation, replacement, replacement_digest, previous, previous_digest,
    ).unwrap();
    assert(admission is Unauthorized);
    let outcome = StorageFilesystemOutcomeV1::unauthorized_credential();
    let reply = StorageFilesystemReply::for_request(version, received, outcome, |_| String::new());
    storage_callback::BoundReply::new(lease, reply).into_parts()
}

pub(super) open spec fn exact_credential_refusal(
    reply: crate::mount_wire_reply::StorageFilesystemReply,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion, request: String,
) -> bool {
    use crate::mount_wire_reply::*;
    match version {
        StorageFilesystemReplyVersion::V1 => reply matches StorageFilesystemReply::V1(frame)
            && frame.protocol_version == STORAGE_FILESYSTEM_PROTOCOL_V1
            && frame.request_id == request
            && (frame.outcome matches StorageFilesystemOutcomeV1::Failure(error)
                && error.code@ == "unauthorized"@ && error.message@ == "storage mount lease token is invalid"@),
        StorageFilesystemReplyVersion::V2 => reply matches StorageFilesystemReply::V2(frame)
            && frame.protocol_version == STORAGE_FILESYSTEM_PROTOCOL_V2
            && frame.request_id == request
            && (frame.outcome matches StorageFilesystemOutcomeV2::Failure(error)
                && error.code@ == "unauthorized"@ && error.message@ == "storage mount lease token is invalid"@),
    }
}

}
