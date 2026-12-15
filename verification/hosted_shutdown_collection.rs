//! Error ordering for the completed mount retirements.
use vstd::prelude::*;

verus! {

// Preserve the entire receipt only when it names the requested mount.
fn accept_explicit_revocation_receipt<E>(
    requested: u64, receipt: (u64, u64), mismatch: E,
) -> (result: Result<(u64, u64), E>)
    ensures result == if receipt.0 == requested { Ok(receipt) } else { Err(mismatch) },
{
    crate::mount_shutdown::check_retirement(
        &requested, Ok(receipt),
        |value: &(u64, u64)| -> (subject: u64) ensures subject == value.0 { value.0 },
        || -> (error: E) ensures error == mismatch { mismatch },
    )
}
// An identity mismatch is a retirement failure even if the callback
// returned a success receipt. A later exact receipt leaves it reportable.
fn report_mismatched_mount_receipt<E, Report: FnOnce(Vec<E>) -> String>(
    selected: u64, received: u64, other: u64, mismatch: E, unexpected: E, report: Report,
) -> (outcome: Result<(),String>)
    requires selected != received,
        forall|errors: Vec<E>| errors@ == seq![mismatch] ==> report.requires((errors,)),
    ensures outcome matches Err(message) && exists|errors: Vec<E>|
        errors@ == seq![mismatch] && report.ensures((errors,), message),
{
    let mut failures = Vec::<E>::new();
    crate::mount_shutdown::record_checked_retirement(
        &mut failures,
        &selected, Ok(received),
        |id: &u64| -> (subject: u64) ensures subject == *id { *id },
        || -> (error: E) ensures error == mismatch { mismatch },
    );
    assert(failures@ == seq![mismatch]);
    crate::mount_shutdown::record_checked_retirement(
        &mut failures,
        &other, Ok(other),
        |id: &u64| -> (subject: u64) ensures subject == *id { *id },
        || -> (error: E) ensures error == unexpected { unexpected },
    );
    crate::mount_shutdown::finish_retirement(failures, report)
}

// A failed mount retirement remains in the final report even after a peer
// retires, whether storage finalization succeeds or fails independently.
fn retained_shutdown_preserves_mount_and_storage_errors<
    MountReport: FnOnce(Vec<u64>) -> String,
    CombinedReport: FnOnce(String, String) -> String,
    EarlierReport: FnOnce(String) -> String,
>(
    blocked: u64, peer: u64, mount_error: u64, mismatch: u64,
    storage: Result<(), String>, mount_report: MountReport,
    combined: CombinedReport, earlier: EarlierReport,
) -> (outcome: Result<(), String>)
    requires
        forall|errors: Vec<u64>| errors@ == seq![mount_error] ==> mount_report.requires((errors,)),
        forall|errors: Vec<u64>, prior: String|
            errors@ == seq![mount_error] && mount_report.ensures((errors,), prior)
            ==> (match storage {
                Ok(()) => earlier.requires((prior,)),
                Err(error) => combined.requires((error, prior)),
            }),
    ensures outcome matches Err(message) && exists|errors: Vec<u64>, prior: String|
        errors@ == seq![mount_error] && mount_report.ensures((errors,), prior)
        && (match storage {
            Ok(()) => earlier.ensures((prior,), message),
            Err(error) => combined.ensures((error, prior), message),
        }),
{
    use crate::mount_shutdown::{finish_retirement, record_checked_retirement};
    let mut failures = Vec::new();
    let subject = |receipt: &u64| -> (id: u64) ensures id == *receipt { *receipt };
    let mismatch_error = || -> (error: u64) ensures error == mismatch { mismatch };
    record_checked_retirement(&mut failures, &blocked, Err(mount_error), subject, mismatch_error);
    record_checked_retirement(&mut failures, &peer, Ok(peer), subject, mismatch_error);
    let ghost recorded = failures;
    let mounts = finish_retirement(failures, mount_report);
    assert(recorded@ == seq![mount_error]);
    crate::retained_shutdown_outcome::finish(storage, mounts.err(), combined, earlier)
}

// The renderer receives the confirmed receipt or the exact mismatch error.
fn render_explicit_revocation<E: Copy>(
    requested: u64, receipt: (u64, u64), mismatch: E,
) -> (reply: Result<(u64, u64), E>)
    ensures reply == if receipt.0 == requested { Ok(receipt) } else { Err(mismatch) },
{
    let outcome = accept_explicit_revocation_receipt(requested, receipt, mismatch);
    crate::mount_retirement::render_revocation(
        outcome,
        |confirmed: (u64, u64)| -> (output: Result<(u64, u64), E>)
            ensures output == Ok(confirmed),
        { Ok(confirmed) },
        |error: E| -> (output: Result<(u64, u64), E>)
            ensures output == Err(error),
        { Err(error) },
    )
}

// Carry the native drain and registry observations through the production
// receipt, request identity check, and administrative response selection.
fn render_native_revocation<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: u64, listener: u64, exit: &Result<V, ()>,
    callback_matches: bool, connection_matches: bool, removed: bool,
    current: Option<u64>, drain_error: String, replaced: String,
    cleanup: Result<(), String>, removal_error: String, endpoint: Result<(), String>, endpoint_lease: u64,
) -> (reply: Result<u64, String>)
    ensures reply == if endpoint.is_err() { Err(endpoint.unwrap_err()) }
        else if callbacks.parts() != (true, 0usize)
        || connections.parts() != (true, 0usize) || !callback_matches
        || !connection_matches || endpoint_lease != lease || exit.is_ok() || listener != lease {
        Err(drain_error)
    } else {
        match current {
            None => Ok(requested),
            Some(other) if other != lease => Err(replaced),
            Some(_) => match cleanup {
                Err(error) => Err(error),
                Ok(()) => if removed { Ok(requested) } else { Err(removal_error) },
            },
        }
    },
{
    let observed = match endpoint {
        Ok(()) => Ok(endpoint_lease),
        Err(error) => Err(error),
    };
    let receipt = crate::hosted_mount_admission::windows_mount_revocation_receipt(
        observed, callbacks, connections, callback_matches, connection_matches,
        requested, lease, listener, exit, current,
        drain_error, replaced, cleanup, removed, removal_error,
    );
    let checked = crate::mount_shutdown::check_retirement(
        &requested, receipt,
        |id: &u64| -> (subject: u64) ensures subject == *id { *id },
        String::new,
    );
    crate::mount_retirement::render_revocation(
        checked,
        |id: u64| -> (reply: Result<u64, String>) ensures reply == Ok(id) { Ok(id) },
        |error: String| -> (reply: Result<u64, String>) ensures reply == Err(error) { Err(error) },
    )
}

// Follow the request from its first registry observation to the administrative
// response. The later registry observation is independently sampled.
fn render_authorized_native_revocation<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, initial: Option<u64>, current: Option<u64>,
    issued: Option<[u8; 32]>, caller: Option<[u8; 32]>,
    grants: &crate::mount_management_authority::MountGrants,
    listener: u64, exit: &Result<V, ()>,
    callback_matches: bool, connection_matches: bool, removed: bool,
    missing: String, denied: String, drain_error: String, replaced: String,
    cleanup: Result<(), String>, removal_error: String, endpoint: Result<(), String>, endpoint_lease: u64,
) -> (reply: Result<u64, String>)
    ensures reply == match initial {
        None => Err(missing),
        Some(lease) => {
            if !(grants.full || grants.write
                || (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@))
            {
                Err(denied)
            } else if endpoint.is_err() {
                Err(endpoint.unwrap_err())
            } else if callbacks.parts() != (true, 0usize) || connections.parts() != (true, 0usize)
                || !callback_matches || !connection_matches || endpoint_lease != lease || exit.is_ok() || listener != lease
            {
                Err(drain_error)
            } else {
                match current {
                    None => Ok(requested),
                    Some(other) if other != lease => Err(replaced),
                    Some(_) => match cleanup {
                        Err(error) => Err(error),
                        Ok(()) => if removed { Ok(requested) } else { Err(removal_error) },
                    },
                }
            }
        },
    },
{
    let cross_owner = grants.allows_cross_owner(true);
    let lease = crate::hosted_mount_retirement_receipts::resolve_explicit_revocation_target(
        requested, initial, issued, caller, cross_owner, missing, denied,
    )?;
    render_native_revocation(
        callbacks, connections, requested, lease, listener, exit,
        callback_matches, connection_matches, removed, current,
        drain_error, replaced, cleanup, removal_error, endpoint, endpoint_lease,
    )
}

// Losing the request waiter leaves admitted work counted at both gates.
// A later endpoint failure leaves both gates sealed and withholds the receipt.
fn listener_retires_after_waiter_cancellation<V>(
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    requested: u64, lease: u64, exit: &Result<V, ()>, endpoint: Result<(), String>,
) -> (result: Result<u64, String>)
    requires exit.is_err(),
    ensures result == match endpoint { Ok(()) => Ok(requested), Err(error) => Err(error) },
        final(callbacks).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
{
    use crate::hosted_runtime_work::drain_sealed_mount;
    let admitted_callbacks = callbacks.active_count();
    let admitted_connections = connections.active_count();
    callbacks.close();
    connections.close();

    let callback_drain = callbacks.observe_drain();
    let connection_drain = connections.observe_drain();
    assert(callback_drain.is_some() == (admitted_callbacks == 0));
    assert(connection_drain.is_some() == (admitted_connections == 0));

    let selected = drain_sealed_mount(callbacks, admitted_callbacks, lease, || ());
    let selected = drain_sealed_mount(connections, admitted_connections, selected, || ());
    let retired = crate::mount_retirement::close_before_release(
        selected, (selected, exit),
        |endpoint_lease: u64| -> (closed: u64) ensures closed == endpoint_lease { endpoint_lease },
        |sender_and_lease: (u64, &Result<V, ()>), closed: u64| -> (retired: (u64, &Result<V, ()>))
            requires closed == sender_and_lease.0
            ensures retired == sender_and_lease
        { sender_and_lease },
    );
    render_native_revocation(
        callbacks, connections, requested, retired.0, lease, retired.1, true, true, true,
        Some(lease), String::new(), String::new(), Ok(()), String::new(), endpoint, lease,
    )
}

// Compose an observed Windows probe trace with the administrative reply.
// Even valid drain and registry evidence cannot turn a probe failure into success.
fn render_windows_revocation_from_probe_trace<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, selected: &(u64, u64), probe_lease: &(u64, u64),
    samples: &[Result<Result<bool, u8>, u8>], join_error: u8, timeout_error: u8,
    listener: u64, exit: &Result<V, ()>, callback_matches: bool,
    connection_matches: bool, current: Option<u64>, cleanup: Result<(), String>,
    removed: bool,
) -> (reply: Result<u64, String>)
    ensures
        (forall|i: int| 0 <= i < samples.len() ==> #[trigger] samples@[i] == Ok(Ok(true)))
            ==> reply.is_err(),
        reply.is_ok() ==> reply == Ok(requested) && *selected == *probe_lease
            && callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
            && callback_matches && connection_matches && exit.is_err() && listener == selected.0
            && (current.is_none() || (current == Some(selected.0) && cleanup.is_ok() && removed))
            && exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
{
    let observed = crate::hosted_mount_admission::windows_endpoint_witness_from_prefix(
        samples, probe_lease, join_error, timeout_error,
    );
    let (endpoint, identity) = match observed {
        Ok(witness) if witness.1 == selected.1 => (Ok(()), witness.0),
        Ok(_) => (Err(String::new()), 0),
        Err(_) => (Err(String::new()), 0),
    };
    render_native_revocation(
        callbacks, connections, requested, selected.0, listener, exit,
        callback_matches, connection_matches, removed, current,
        String::new(), String::new(), cleanup, String::new(), endpoint, identity,
    )
}

// Join the initial registry and caller-authorization decision to the exact
// endpoint probe trace. A later drain or absence cannot authorize a missing
// or denied request.
fn render_authorized_windows_revocation_from_probe_trace<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, initial: Option<(u64, u64)>, probe_lease: &(u64, u64),
    issued: Option<[u8; 32]>, caller: Option<[u8; 32]>,
    grants: &crate::mount_management_authority::MountGrants,
    samples: &[Result<Result<bool, u8>, u8>], join_error: u8, timeout_error: u8,
    listener: u64, exit: &Result<V, ()>, callback_matches: bool,
    connection_matches: bool, current: Option<u64>, cleanup: Result<(), String>,
    removed: bool, missing: String, denied: String,
) -> (reply: Result<u64, String>)
    ensures
        initial.is_none() ==> reply == Err(missing),
        initial.is_some()
            && !(grants.full || grants.write
                || (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@))
            ==> reply == Err(denied),
        reply.is_ok() ==> reply == Ok(requested)
            && (initial matches Some(lease) && lease == *probe_lease)
            && callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
            && callback_matches && connection_matches && exit.is_err() && listener == probe_lease.0
            && (current.is_none() || (current == Some(probe_lease.0) && cleanup.is_ok() && removed))
            && (grants.full || grants.write
                || (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@))
            && exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
{
    let cross_owner = grants.allows_cross_owner(true);
    let selected = crate::hosted_mount_retirement_receipts::resolve_explicit_revocation_target(
        requested, initial, issued, caller, cross_owner, missing, denied,
    )?;
    render_windows_revocation_from_probe_trace(
        callbacks, connections, requested, &selected, probe_lease,
        samples, join_error, timeout_error, listener, exit, callback_matches,
        connection_matches, current, cleanup, removed,
    )
}

// If the initial registry lookup cannot select a lease, the response carries
// its refusal. An absent lookup never invokes the authorization adapter.
fn render_revocation_lookup_refusal<L, Authorize>(
    requested: u64, absent: bool, missing: u64, denied: u64, authorize: Authorize,
) -> (reply: Result<L, u64>)
    where Authorize: FnOnce(L) -> Result<L, u64>,
    ensures reply == if absent { Err(missing) } else { Err(denied) },
{
    let target = if absent {
        crate::lease_model::absent_mount_cannot_select_retirement(
            &requested, missing, authorize,
        )
    } else {
        crate::mount_retirement::retirement_target(
            Err(denied), || -> (error: u64) ensures error == missing { missing },
        )
    };
    crate::mount_retirement::render_revocation(
        target,
        |lease: L| -> (reply: Result<L, u64>) ensures reply == Ok(lease) { Ok(lease) },
        |error: u64| -> (reply: Result<L, u64>) ensures reply == Err(error) { Err(error) },
    )
}

// The confirmed administrative ID remains unavailable when the fresh boot
// tables contain no mount issued by the previous process.
fn acknowledged_revocation_refuses_old_id_after_restart<V, L, Authorize>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: u64, exit: &Result<V, ()>,
    pending: Option<u64>, live: Option<L>, missing: u64, authorize: Authorize,
) -> (result: Option<Result<L, u64>>)
    where Authorize: FnOnce(L) -> Result<L, u64>,
    requires callbacks.parts() == (true, 0usize),
        connections.parts() == (true, 0usize), exit.is_err(),
    ensures result == if pending.is_none() && live.is_none() {
        Some(Err(missing))
    } else { None },
{
    let grants = crate::mount_management_authority::MountGrants {
        full: false, read: false, write: false,
    };
    let requester = [0u8; 32];
    let confirmed = render_authorized_native_revocation(
        callbacks, connections, requested, Some(lease), Some(lease),
        Some(requester), Some(requester), &grants, lease, exit, true, true, true,
        String::new(), String::new(), String::new(), String::new(), Ok(()), String::new(), Ok(()), lease,
    ).unwrap();
    assert(confirmed == requested);
    confirmed_mount_id_is_missing_on_fresh_boot(confirmed, pending, live, missing, authorize)
}

// The startup lookup uses the ID carried by the completed retirement.
fn confirmed_mount_id_is_missing_on_fresh_boot<L, Authorize>(
    confirmed: u64, pending: Option<u64>, live: Option<L>, missing: u64, authorize: Authorize,
) -> (result: Option<Result<L, u64>>)
    where Authorize: FnOnce(L) -> Result<L, u64>,
    ensures result == if pending.is_none() && live.is_none() {
        Some(Err(missing))
    } else { None },
{
    let (_, table) = crate::storage_lease_requester::confirm_fresh_tables(
        pending, live,
        |entry: &Option<u64>| -> (empty: bool) ensures empty == entry.is_none() { entry.is_none() },
        |entry: &Option<L>| -> (empty: bool) ensures empty == entry.is_none() { entry.is_none() },
    )?;
    assert(table.is_none());
    Some(render_revocation_lookup_refusal(confirmed, true, missing, missing, authorize))
}

// Windows restart consumes the acknowledged mount ID. A refused endpoint
// wait cannot enter fresh-boot lookup, even with otherwise valid drain evidence.
fn windows_probe_trace_refuses_old_id_after_restart<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: &(u64, u64), samples: &[Result<Result<bool, u8>, u8>],
    join_error: u8, timeout_error: u8, exit: &Result<V, ()>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
) -> (result: Result<Option<Result<u64, u64>>, String>)
    requires callbacks.parts() == (true, 0usize),
        connections.parts() == (true, 0usize), exit.is_err(),
    ensures
        (forall|i: int| 0 <= i < samples.len() ==> #[trigger] samples@[i] == Ok(Ok(true)))
            ==> result.is_err(),
        result.is_ok() ==> result == Ok(if pending.is_none() && live.is_none() {
            Some(Err(missing))
        } else { None })
            && exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
{
    let owner = [0u8; 32];
    let grants = crate::mount_management_authority::MountGrants {
        full: false, read: false, write: false,
    };
    let receipt = render_authorized_windows_revocation_from_probe_trace(
        callbacks, connections, requested, Some(*lease), lease, Some(owner), Some(owner),
        &grants, samples, join_error, timeout_error, lease.0, exit, true, true,
        Some(lease.0), Ok(()), true, String::new(), String::new(),
    );
    let confirmed = receipt?;
    Ok(confirmed_mount_id_is_missing_on_fresh_boot(
        confirmed, pending, live, missing,
        |entry: u64| -> (result: Result<u64, u64>) ensures result == Ok(entry) { Ok(entry) },
    ))
}

// The traced Windows revocation supplies the fresh-boot lookup. Only a
// confirmed missing old mount can reach the replacement's credential check.
fn windows_probe_trace_refuses_old_credential_after_restart<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: &(u64, u64), samples: &[Result<Result<bool, u8>, u8>],
    join_error: u8, timeout_error: u8, exit: &Result<V, ()>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
    request: String, replacement: u64, replacement_digest: [u8; 32],
    previous: u64, previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
) -> (result: Result<Option<(u64, crate::mount_wire_reply::StorageFilesystemReply)>, String>)
    requires callbacks.parts() == (true, 0usize),
        connections.parts() == (true, 0usize), exit.is_err(),
        replacement_digest@ != previous_digest@,
    ensures
        (forall|i: int| 0 <= i < samples.len() ==> #[trigger] samples@[i] == Ok(Ok(true)))
            ==> result.is_err(),
        result matches Ok(outcome) ==> outcome.is_some() == (pending.is_none() && live.is_none()),
        result matches Ok(Some((listener, reply))) ==> listener == replacement
            && crate::lease_model::exact_credential_refusal(reply, version, request)
            && exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
{
    let old_lookup = windows_probe_trace_refuses_old_id_after_restart(
        callbacks, connections, requested, lease, samples, join_error, timeout_error, exit,
        pending, live, missing,
    )?;
    let Some(refused) = old_lookup else { return Ok(None); };
    assert(refused == Err(missing));
    Ok(Some(crate::lease_model::replacement_mount_replies_to_old_credential_with_exact_refusal(
        request, replacement, operation, replacement, replacement_digest,
        previous, previous_digest, version,
    )))
}

// Decode the response version before a replacement listener can emit the
// old-credential refusal following a traced Windows retirement.
fn windows_decoded_protocol_selects_restart_refusal<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: &(u64, u64), samples: &[Result<Result<bool, u8>, u8>],
    join_error: u8, timeout_error: u8, exit: &Result<V, ()>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
    request: String, replacement: u64, replacement_digest: [u8; 32],
    previous: u64, previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    protocol: u16,
) -> (result: Result<Option<(u64, crate::mount_wire_reply::StorageFilesystemReply)>, String>)
    requires callbacks.parts() == (true, 0usize),
        connections.parts() == (true, 0usize), exit.is_err(),
        replacement_digest@ != previous_digest@,
    ensures
        protocol != crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1
            && protocol != crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V2
            ==> result == Ok(None),
        result matches Ok(Some((listener, reply))) ==> listener == replacement
            && crate::lease_model::exact_credential_refusal(reply,
                if protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1 {
                    crate::mount_wire_reply::StorageFilesystemReplyVersion::V1
                } else {
                    crate::mount_wire_reply::StorageFilesystemReplyVersion::V2
                }, request)
            && exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
{
    let Some(version) = crate::mount_wire_reply::StorageFilesystemReplyVersion::from_request_protocol(protocol)
    else { return Ok(None); };
    windows_probe_trace_refuses_old_credential_after_restart(
        callbacks, connections, requested, lease, samples, join_error, timeout_error, exit,
        pending, live, missing, request, replacement, replacement_digest, previous, previous_digest,
        operation, version,
    )
}

// Cancellation transfers retirement to the listener. Only its actual
// receipt can supply the old ID to the fresh-boot lookup.
fn cancelled_mount_revocation_refuses_old_id_after_restart<V>(
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    requested: u64, lease: u64, exit: &Result<V, ()>, endpoint: Result<(), String>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
) -> (out: Result<Option<Result<u64, u64>>, String>)
    requires exit.is_err(),
    ensures final(callbacks).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
        out == match endpoint {
            Err(error) => Err(error),
            Ok(()) => Ok(if pending.is_none() && live.is_none() {
                Some(Err(missing))
            } else { None }),
        },
{
    let confirmed = listener_retires_after_waiter_cancellation(
        callbacks, connections, requested, lease, exit, endpoint,
    )?;
    assert(confirmed == requested);
    Ok(confirmed_mount_id_is_missing_on_fresh_boot(
        confirmed, pending, live, missing,
        |entry: u64| -> (result: Result<u64, u64>) ensures result == Ok(entry) { Ok(entry) },
    ))
}

// Use the ID lookup after listener-owned retirement before dispatching
// an old credential to a replacement lease under the decoded protocol.
fn cancelled_mount_revocation_refuses_old_credential_after_restart<V>(
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    requested: u64, lease: u64, exit: &Result<V, ()>, endpoint: Result<(), String>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
    request: String, replacement: u64, replacement_digest: [u8; 32],
    previous: u64, previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    protocol: u16,
) -> (out: Result<Option<(u64, crate::mount_wire_reply::StorageFilesystemReply)>, String>)
    requires exit.is_err(), replacement_digest@ != previous_digest@,
    ensures final(callbacks).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
        match endpoint {
            Err(error) => out == Err(error),
            Ok(()) => out matches Ok(refusal)
                && refusal.is_some() == (pending.is_none() && live.is_none()
                    && (protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1
                        || protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V2))
                && (refusal matches Some((listener, reply)) ==>
                    listener == replacement && crate::lease_model::exact_credential_refusal(reply,
                        if protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1 {
                            crate::mount_wire_reply::StorageFilesystemReplyVersion::V1
                        } else { crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 },
                        request)),
        },
{
    use crate::mount_wire_reply::StorageFilesystemReplyVersion;
    let old_lookup = cancelled_mount_revocation_refuses_old_id_after_restart(
        callbacks, connections, requested, lease, exit, endpoint, pending, live, missing,
    )?;
    let Some(refused) = old_lookup else { return Ok(None); };
    assert(refused == Err(missing));
    let Some(version) = StorageFilesystemReplyVersion::from_request_protocol(protocol) else {
        return Ok(None);
    };
    Ok(Some(crate::lease_model::replacement_mount_replies_to_old_credential_with_exact_refusal(
        request, replacement, operation, replacement, replacement_digest,
        previous, previous_digest, version,
    )))
}

// After a confirmed revocation and fresh boot, the old ID is missing and
// the old callback credential cannot use the newly issued listener.
fn acknowledged_revocation_refuses_old_authority_after_restart<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: u64, exit: &Result<V, ()>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
    request: String, replacement: u64, replacement_digest: [u8; 32],
    previous: u64, previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
) -> (result: Option<(u64, crate::mount_wire_reply::StorageFilesystemReply)>)
    requires callbacks.parts() == (true, 0usize),
        connections.parts() == (true, 0usize), exit.is_err(),
        replacement_digest@ != previous_digest@,
    ensures result.is_some() == (pending.is_none() && live.is_none()),
        result matches Some((listener, reply)) ==>
            listener == replacement && crate::lease_model::exact_credential_refusal(reply, version, request),
{
    let old_lookup = acknowledged_revocation_refuses_old_id_after_restart(
        callbacks, connections, requested, lease, exit, pending, live, missing,
        |entry: u64| -> (result: Result<u64, u64>) ensures result == Ok(entry) { Ok(entry) },
    )?;
    assert(old_lookup == Err(missing));
    Some(crate::lease_model::replacement_mount_replies_to_old_credential_with_exact_refusal(
        request, replacement, operation, replacement, replacement_digest,
        previous, previous_digest, version,
    ))
}

// Connect the decoded protocol number to the same envelope constructor as
// native dispatch. Unsupported versions cannot enter the reply path.
fn decoded_protocol_selects_restart_refusal<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: u64, exit: &Result<V, ()>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
    request: String, replacement: u64, replacement_digest: [u8; 32],
    previous: u64, previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    protocol: u16,
) -> (result: Option<(u64, crate::mount_wire_reply::StorageFilesystemReply)>)
    requires callbacks.parts() == (true, 0usize),
        connections.parts() == (true, 0usize), exit.is_err(),
        replacement_digest@ != previous_digest@,
    ensures result.is_some() == (pending.is_none() && live.is_none() && (
            protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1
            || protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V2)),
        result matches Some((listener, reply)) ==> listener == replacement
            && crate::lease_model::exact_credential_refusal(reply,
                if protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1 {
                    crate::mount_wire_reply::StorageFilesystemReplyVersion::V1
                } else {
                    crate::mount_wire_reply::StorageFilesystemReplyVersion::V2
                }, request),
{
    let version = crate::mount_wire_reply::StorageFilesystemReplyVersion::from_request_protocol(protocol)?;
    acknowledged_revocation_refuses_old_authority_after_restart(
        callbacks, connections, requested, lease, exit, pending, live, missing,
        request, replacement, replacement_digest, previous, previous_digest, operation, version,
    )
}

// Connect the exact refusal to the deadline transition invoked by the native
// writer. The native callback mutex makes the open observation span that call.
fn poll_restart_credential_refusal(
    replacement_gate: &crate::runtime_work_state::State,
    deadline: &mut crate::storage_callback::IdleDeadline<u64>,
    within_idle: bool, now: Option<u64>,
    reply: crate::mount_wire_reply::StorageFilesystemReply,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
    request: String, stale_message: &str,
) -> (result: Option<crate::mount_wire_reply::StorageFilesystemReply>)
    requires crate::lease_model::exact_credential_refusal(reply, version, request),
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        replacement_gate.parts().0 ==> result.is_none()
            && final(deadline).monotonic == old(deadline).monotonic,
        !replacement_gate.parts().0 ==> {
            let live = old(deadline).monotonic.is_some() && (crate::storage_callback::ClockObservation {
                within_idle, now, expires: old(deadline).epoch_secs,
            }).valid();
            &&& final(deadline).monotonic == if live { old(deadline).monotonic } else { None }
            &&& result == if live { Some(reply) } else { None }
        },
{
    use crate::mount_wire_reply::StorageFilesystemReply;
    let requires_live = reply.requires_live_lease(stale_message);
    assert(requires_live);
    if replacement_gate.while_open(|| ()).is_none() {
        return None;
    }
    deadline.observe_then_poll(within_idle, now,
        || -> (value: StorageFilesystemReply) ensures value == reply { reply },
    )
}

// A completed Windows revocation and decoded refusal can reach the wire
// only while the replacement listener still admits replies.
fn poll_windows_probe_restart_refusal<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: &(u64, u64), samples: &[Result<Result<bool, u8>, u8>],
    join_error: u8, timeout_error: u8, exit: &Result<V, ()>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
    request: String, replacement: u64, replacement_digest: [u8; 32],
    previous: u64, previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    protocol: u16, replacement_gate: &crate::runtime_work_state::State,
    deadline: &mut crate::storage_callback::IdleDeadline<u64>,
    within_idle: bool, now: Option<u64>, stale_message: &str,
) -> (out: Result<Option<(u64, crate::mount_wire_reply::StorageFilesystemReply)>, String>)
    requires callbacks.parts() == (true, 0usize),
        connections.parts() == (true, 0usize), exit.is_err(),
        replacement_digest@ != previous_digest@,
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        replacement_gate.parts().0 ==> final(deadline).monotonic == old(deadline).monotonic,
        out matches Ok(Some((listener, reply))) ==>
            !replacement_gate.parts().0 && listener == replacement
            && old(deadline).monotonic.is_some()
            && (crate::storage_callback::ClockObservation {
                within_idle, now, expires: old(deadline).epoch_secs,
            }).valid()
            && crate::lease_model::exact_credential_refusal(reply,
                if protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1 {
                    crate::mount_wire_reply::StorageFilesystemReplyVersion::V1
                } else { crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 }, request)
            && exists|i: int| 0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
                && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
{
    let Some((listener, reply)) = windows_decoded_protocol_selects_restart_refusal(
        callbacks, connections, requested, lease, samples, join_error, timeout_error, exit,
        pending, live, missing, request.clone(), replacement, replacement_digest,
        previous, previous_digest, operation, protocol,
    )? else { return Ok(None); };
    let Some(version) = crate::mount_wire_reply::StorageFilesystemReplyVersion::from_request_protocol(protocol)
    else { return Ok(None); };
    use crate::mount_wire_reply::StorageFilesystemReply;
    Ok(crate::hosted_mount_listener::bound_credential_refusal_samples_deadline(
        replacement_gate, deadline, within_idle, now,
        listener, reply, version, request, stale_message,
        |selected: u64, payload: StorageFilesystemReply| -> (out: Option<(u64, StorageFilesystemReply)>)
            ensures out == Some((selected, payload)),
        { Some((selected, payload)) },
        || -> (out: Option<(u64, StorageFilesystemReply)>) ensures out.is_none() { None },
    ))
}

// Report a refusal from the replacement listener only if the cancelled
// retirement completed, the new tables were fresh and the send gate is live.
fn poll_cancelled_restart_refusal<V>(
    callbacks: &mut crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    requested: u64, lease: u64, exit: &Result<V, ()>, endpoint: Result<(), String>,
    pending: Option<u64>, live: Option<u64>, missing: u64,
    request: String, replacement: u64, replacement_digest: [u8; 32],
    previous: u64, previous_digest: [u8; 32],
    operation: crate::storage_filesystem::StorageFilesystemOperationV1,
    protocol: u16, replacement_gate: &crate::runtime_work_state::State,
    deadline: &mut crate::storage_callback::IdleDeadline<u64>,
    within_idle: bool, now: Option<u64>, stale_message: &str,
) -> (out: Result<Option<(u64, crate::mount_wire_reply::StorageFilesystemReply)>, String>)
    requires exit.is_err(), replacement_digest@ != previous_digest@,
    ensures final(callbacks).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        match endpoint {
            Err(error) => out == Err(error)
                && final(deadline).monotonic == old(deadline).monotonic,
            Ok(()) => {
                let decoded = protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1
                    || protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V2;
                let admitted = decoded && pending.is_none() && live.is_none() && !replacement_gate.parts().0;
                let live_deadline = old(deadline).monotonic.is_some() && (crate::storage_callback::ClockObservation {
                    within_idle, now, expires: old(deadline).epoch_secs,
                }).valid();
                &&& final(deadline).monotonic == if admitted && !live_deadline { None } else { old(deadline).monotonic }
                &&& out matches Ok(sent) && sent.is_some() == (admitted && live_deadline)
                    && (sent matches Some((listener, reply)) ==>
                        listener == replacement && crate::lease_model::exact_credential_refusal(reply,
                            if protocol == crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1 {
                                crate::mount_wire_reply::StorageFilesystemReplyVersion::V1
                            } else { crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 },
                            request))
            },
        },
{
    use crate::mount_wire_reply::StorageFilesystemReplyVersion;
    let Some((listener, reply)) = cancelled_mount_revocation_refuses_old_credential_after_restart(
        callbacks,connections,requested,lease,exit,endpoint,pending,live,missing,
        request.clone(),replacement,replacement_digest,previous,previous_digest,operation,protocol,
    )? else { return Ok(None); };
    let Some(version) = StorageFilesystemReplyVersion::from_request_protocol(protocol) else {
        return Ok(None);
    };
    let Some(allowed) = poll_restart_credential_refusal(
        replacement_gate,deadline,within_idle,now,reply,version,request,stale_message,
    ) else { return Ok(None); };
    Ok(Some((listener, allowed)))
}

// Snapshot all issued roles before retiring any one of them. An absent
// registry entry contributes no allocation. Every retained row is sealed.
fn seal_all_observed_projection_leases<Seal>(
    branch_id: u64, owner_id: Option<u64>, shared_id: Option<u64>,
    branch: Option<u64>, owner: Option<u64>, shared: Option<u64>, seal: Seal,
) -> (sealed: Vec<u64>)
    where Seal: Fn(&u64),
    requires owner_id.is_none() ==> owner.is_none(),
        shared_id.is_none() ==> shared.is_none(),
        forall|row: u64| (branch == Some(row) || owner == Some(row) || shared == Some(row))
            ==> seal.requires((&row,)),
    ensures sealed@ == crate::mount_shutdown::option_entries(branch)
            + crate::mount_shutdown::option_entries(owner) + crate::mount_shutdown::option_entries(shared),
        forall|i: int| 0 <= i < sealed@.len() ==> seal.ensures((&sealed[i],), ()),
{
    use crate::mount_shutdown::*;
    let ids = projection_ids(branch_id, owner_id, shared_id);
    let selected_branch = projection_slot(ids[0],
        |id: u64| -> (record: Result<Option<u64>, ()>)
            requires id == branch_id,
            ensures record == Ok(branch)
        { Ok(branch) }).unwrap();
    let selected_owner = projection_slot(ids[1],
        |id: u64| -> (record: Result<Option<u64>, ()>)
            requires owner_id == Some(id),
            ensures record == Ok(owner)
        { Ok(owner) }).unwrap();
    let selected_shared = projection_slot(ids[2],
        |id: u64| -> (record: Result<Option<u64>, ()>)
            requires shared_id == Some(id),
            ensures record == Ok(shared)
        { Ok(shared) }).unwrap();
    let leases = projection_snapshot(selected_branch, selected_owner, selected_shared);
    assert forall|i: int| 0 <= i < leases@.len() implies seal.requires((&leases[i],)) by {
        assert(leases@[i] == leases[i]);
        assert(branch == Some(leases[i]) || owner == Some(leases[i]) || shared == Some(leases[i]));
    };
    prepare_retirement(leases, seal).into_leases()
}

// A registry entry with the wrong embedded ID cannot join the snapshot.
fn projection_slot_keeps_requested_identity(
    requested: Option<u64>, observed: Option<(u64, u64)>, mismatch: u64,
) -> (result: Result<Option<(u64, u64)>, u64>)
    ensures result == match (requested, observed) {
        (Some(id), Some(row)) => if row.0 == id { Ok(Some(row)) } else { Err(mismatch) },
        _ => Ok(None),
    },
{
    use crate::mount_shutdown::{check_projection_row, projection_slot};
    projection_slot(requested,
        |id: u64| -> (selected: Result<Option<(u64, u64)>, u64>)
            requires requested == Some(id),
            ensures selected == match observed {
                Some(row) => if row.0 == id { Ok(Some(row)) } else { Err(mismatch) },
                None => Ok(None),
            },
        {
            check_projection_row(&id, observed,
                |row: &(u64, u64)| -> (subject: u64) ensures subject == row.0 { row.0 },
                || -> (error: u64) ensures error == mismatch { mismatch },
            )
        },
    )
}

// A foreign row in a later slot prevents the complete retirement snapshot.
fn projection_snapshot_refuses_foreign_shared_row(
    branch: u64, shared: u64, foreign: u64, error: u64,
) -> (result: Result<Vec<(u64, u64)>, u64>)
    requires branch != shared, shared != foreign,
    ensures result == Err(error),
{
    use crate::mount_shutdown::{check_projection_row, select_projection_snapshot};
    select_projection_snapshot(branch, None, Some(shared),
        |requested: u64| -> (result: Result<Option<(u64, u64)>, u64>)
            requires requested == branch || requested == shared,
            ensures result == if requested == branch {
                Ok(Some((branch, 0u64)))
            } else { Err(error) },
        {
            let row = if requested == branch { (branch, 0u64) } else { (foreign, 1u64) };
            check_projection_row(&requested, Some(row),
                |row: &(u64, u64)| -> (subject: u64) ensures subject == row.0 { row.0 },
                || -> (failure: u64) ensures failure == error { error },
            )
        },
    )
}

// A mismatched retirement receipt is still a refusal at root cleanup.
fn mismatched_projection_retirement_cannot_remove_root(
    detached: crate::process_cleanup_progress::UnmountedProjection<u64>,
    expected: u64, received: u64, mismatch: String,
) -> (outcome: Result<(), String>)
    requires expected != received,
    ensures outcome == Err(mismatch),
{
    use crate::process_cleanup_progress::{revoked, remove_root};
    let mut failures = Vec::new();
    let receipt = crate::mount_shutdown::check_retirement(
        &expected, Ok(received),
        |id: &u64| -> (subject: u64) ensures subject == *id { *id },
        || -> (error: String) ensures error == mismatch { mismatch },
    );
    crate::mount_shutdown::record_retirement(&mut failures, receipt);
    let retirement = crate::mount_shutdown::finish_retirement(failures,
        |mut errors: Vec<String>| -> (error: String)
            requires errors@ == seq![mismatch]
            ensures error == mismatch
        { errors.pop().unwrap() },
    );
    let receipt = revoked(detached, retirement)?;
    remove_root(receipt, |_| Ok(()))
}

// Enumerate the exact sealed allocations in native retirement order.
fn retirement_visits_every_sealed_lease(leases: crate::mount_shutdown::SealedSnapshot<u64>)
    -> (visited: Vec<u64>)
    ensures visited@ == leases.entries(),
{
    let mut visited = Vec::new();
    let mut index = 0usize;
    let count = leases.len();
    while index < count
        invariant count == leases.entries().len(), index <= count,
            visited@ == leases.entries().take(index as int),
        decreases leases.entries().len() - index,
    {
        let lease = leases.next_lease(&mut index).unwrap();
        visited.push(*lease);
        assert(visited@ =~= leases.entries().take(index as int));
    }
    assert(visited@ =~= leases.entries());
    visited
}

// Compose the checked traversal with receipt identity and error recording.
fn sealed_mount_retirement_preserves_receipt_errors(
    leases: crate::mount_shutdown::SealedSnapshot<u64>,
    receipts: &[Result<u64, u64>],
    mismatch: u64,
) -> (failures: Vec<u64>)
    requires receipts@.len() == leases.entries().len(),
    ensures failures@ == Seq::new(receipts@.len(), |i: int|
        retirement_error(leases.entries()[i], receipts@[i], mismatch))
        .filter(|error: Option<u64>| error.is_some())
        .map_values(|error: Option<u64>| error.unwrap()),
{
    let ghost expected = Seq::new(receipts@.len(), |i: int|
        retirement_error(leases.entries()[i], receipts@[i], mismatch));
    let mut failures = Vec::new();
    let count = leases.len();
    let mut index = 0usize;
    while index < count
        invariant count == receipts@.len(), count == leases.entries().len(),
            expected.len() == count,
            forall|i: int| 0 <= i < count ==> #[trigger] expected[i]
                == retirement_error(leases.entries()[i], receipts@[i], mismatch),
            index <= count,
            failures@ == expected.take(index as int).filter(|error: Option<u64>| error.is_some())
                .map_values(|error: Option<u64>| error.unwrap()),
        decreases count - index,
    {
        let current_index = index;
        let lease = leases.next_lease(&mut index).unwrap();
        let receipt = receipts[current_index];
        let ghost prefix = expected.take(current_index as int);
        let ghost prior = failures@;
        crate::mount_shutdown::record_checked_retirement(
            &mut failures, lease, receipt,
            |returned: &u64| -> (id: u64) ensures id == *returned { *returned },
            || -> (error: u64) ensures error == mismatch { mismatch },
        );
        proof {
            let current = expected[current_index as int];
            assert(current == retirement_error(*lease, receipt, mismatch));
            assert(failures@ == if current.is_some() { prior.push(current.unwrap()) } else { prior });
            assert(expected.take(index as int) =~= prefix.push(current)) by {
                assert forall|j: int| 0 <= j < index as int implies
                    expected.take(index as int)[j] == prefix.push(current)[j] by {
                    if j < current_index as int {
                        assert(prefix[j] == expected[j]);
                    }
                };
            }
            prefix.lemma_filter_push(current, |error: Option<u64>| error.is_some());
            assert(failures@ =~= expected.take(index as int).filter(|error: Option<u64>| error.is_some())
                .map_values(|error: Option<u64>| error.unwrap()));
        }
    }
    assert(expected.take(index as int) =~= expected);
    failures
}

// Connect the exact ordered failure list from an arbitrary sealed snapshot
// to retained finalization. An empty list leaves the storage outcome intact.
fn sealed_mount_failures_reach_retained_finalization<
    Report: FnOnce(Vec<u64>) -> String,
    Combined: FnOnce(String, String) -> String,
    Earlier: FnOnce(String) -> String,
>(
    leases: crate::mount_shutdown::SealedSnapshot<u64>,
    receipts: &[Result<u64, u64>], mismatch: u64, storage: Result<(), String>,
    report: Report, combined: Combined, earlier: Earlier,
) -> (outcome: Result<(), String>)
    requires
        receipts@.len() == leases.entries().len(),
        forall|failures: Vec<u64>| failures@ == snapshot_errors(leases.entries(), receipts@, mismatch)
            && failures@.len() > 0 ==> report.requires((failures,)),
        forall|failures: Vec<u64>, prior: String|
            failures@ == snapshot_errors(leases.entries(), receipts@, mismatch)
            && failures@.len() > 0 && report.ensures((failures,), prior)
            ==> (match storage {
                Ok(()) => earlier.requires((prior,)),
                Err(error) => combined.requires((error, prior)),
            }),
    ensures
        if snapshot_errors(leases.entries(), receipts@, mismatch).len() == 0 {
            outcome == storage
        } else {
            outcome matches Err(message) && exists|failures: Vec<u64>, prior: String|
                failures@ == snapshot_errors(leases.entries(), receipts@, mismatch)
                && report.ensures((failures,), prior)
                && match storage {
                    Ok(()) => earlier.ensures((prior,), message),
                    Err(error) => combined.ensures((error, prior), message),
                }
        },
{
    let ghost expected = snapshot_errors(leases.entries(), receipts@, mismatch);
    let failures = sealed_mount_retirement_preserves_receipt_errors(leases, receipts, mismatch);
    assert(failures@ == expected);
    let mounts = crate::mount_shutdown::finish_retirement(failures, report);
    crate::retained_shutdown_outcome::finish(storage, mounts.err(), combined, earlier)
}

spec fn snapshot_errors(leases: Seq<u64>, receipts: Seq<Result<u64, u64>>, mismatch: u64) -> Seq<u64> {
    Seq::new(receipts.len(), |i: int| retirement_error(leases[i], receipts[i], mismatch))
        .filter(|error: Option<u64>| error.is_some())
        .map_values(|error: Option<u64>| error.unwrap())
}

spec fn retirement_error(lease: u64, receipt: Result<u64, u64>, mismatch: u64) -> Option<u64> {
    match receipt {
        Ok(id) => if id == lease { None } else { Some(mismatch) },
        Err(error) => Some(error),
    }
}

// Model an arbitrary sequence of completed retirements. Later successes
// cannot erase failures, which reach the shutdown reporter in input order.
fn mount_retirement_failure_order<E: Copy, Report: FnOnce(Vec<E>) -> String>(
    results: &[Option<E>], report: Report,
) -> (outcome: Result<(),String>)
    requires forall|errors: Vec<E>| errors@.len() > 0
        && errors@ == results@.filter(|r: Option<E>| r.is_some()).map_values(|r: Option<E>| r.unwrap())
        ==> report.requires((errors,)),
    ensures if results@.filter(|r: Option<E>| r.is_some()).len() == 0 {
        outcome == Ok(())
    } else {
        outcome matches Err(message) && exists|errors: Vec<E>|
            errors@ == results@.filter(|r: Option<E>| r.is_some()).map_values(|r: Option<E>| r.unwrap())
            && report.ensures((errors,), message)
    },
{
    let mut failures = Vec::<E>::new();
    let mut i = 0;
    while i < results.len()
        invariant 0 <= i <= results@.len(),
            failures@ == results@.take(i as int).filter(|r: Option<E>| r.is_some())
                .map_values(|r: Option<E>| r.unwrap()),
        decreases results@.len() - i,
    {
        let ghost prefix = results@.take(i as int);
        let observed = results[i];
        let result = match observed {
            Some(error) => Err(error),
            None => Ok(()),
        };
        crate::mount_shutdown::record_retirement(&mut failures, result);
        proof {
            assert(results@.take(i as int + 1) =~= prefix.push(observed));
            prefix.lemma_filter_push(observed, |r: Option<E>| r.is_some());
            assert(failures@ =~= results@.take(i as int + 1).filter(|r: Option<E>| r.is_some())
                .map_values(|r: Option<E>| r.unwrap()));
        }
        i += 1;
    }
    assert(results@.take(i as int) =~= results@);
    crate::mount_shutdown::finish_retirement(failures, report)
}

}
