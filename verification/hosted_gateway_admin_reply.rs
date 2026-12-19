//! Gateway response correlation uses the production selector.
use crate::gateway_admin_reply::ExpectedReply;
use vstd::prelude::*;

verus! {

fn admin_body_with_exact_response_context<Body: Copy>(
    configured: u64, publisher: Option<u64>,
    source: u128, topic: &str, request_id: &str, actual_source: u128, actual_topic: &str,
    payload: (Option<&str>, Body),
) -> (out: Option<Body>)
    ensures out == if publisher == Some(configured) && source == actual_source && topic@ == actual_topic@
        && (payload.0 matches Some(id) && id@ == request_id@) {
        Some(payload.1)
    } else {
        None
    },
{
    let native = crate::kernel_reply_stamp::select(
        Some(&configured), publisher.as_ref(),
        |expected: &u64, actual: &u64| -> (equal: bool)
            ensures equal == (*expected == *actual),
        { *expected == *actual },
    ).is_some();
    let expected = ExpectedReply { source, topic, request_id };
    expected.select(
        native, actual_source, actual_topic, &payload,
        |value: &(Option<&str>, Body)| -> (id: Option<&str>)
            ensures id == value.0,
        { value.0 },
        |value: &(Option<&str>, Body)| -> (body: Option<Body>)
            ensures body == Some(value.1),
        { Some(value.1) },
    )
}

/// A successful mount sync remains the selected receipt through gateway
/// correlation. Serialization and live transport delivery are separate steps.
fn gateway_mount_sync_reply(
    lease: u64, target: u64, backing: u64, lock: u64, guard: u64,
    live: bool, callback: u64, permit: Option<u64>,
    authority: Result<(), u8>, checkpoint: Result<(), u8>,
    configured: u64, publisher: Option<u64>, source: u128, topic: &str,
    request_id: &str, actual_source: u128, actual_topic: &str, actual_id: Option<&str>,
) -> (response: Option<u64>)
    ensures response == if live && guard == lock && callback == lease && permit == Some(lease)
        && authority.is_ok() && checkpoint.is_ok() && publisher == Some(configured)
        && source == actual_source && topic@ == actual_topic@
        && (actual_id matches Some(id) && id@ == request_id@) {
        Some(lease)
    } else { None },
{
    match crate::hosted_mount_admission::administrative_sync_receipt(
        lease, target, backing, lock, guard, live, callback, permit,
        authority, checkpoint, |_| (),
    ) {
        Some(Ok(receipt)) => admin_body_with_exact_response_context(
            configured, publisher, source, topic, request_id, actual_source, actual_topic,
            (actual_id, receipt),
        ),
        _ => None,
    }
}

/// Both success and refusal remain bound to the exact kernel-published request.
fn gateway_mount_revocation_reply<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, lease: u64, listener: u64, exit: &Result<V, ()>,
    callback_matches: bool, connection_matches: bool, removed: bool, absent: bool,
    current: Option<u64>, drain_error: String, replaced: String, cleanup: Result<(), String>,
    removal_error: String, endpoint: Result<(), String>, endpoint_lease: u64,
    configured: u64, publisher: Option<u64>, source: u128, topic: &str, request_id: &str,
    actual_source: u128, actual_topic: &str, actual_id: Option<&str>,
) -> (reply: Option<Result<u64, String>>)
    ensures
        reply.is_some() == (publisher == Some(configured) && source == actual_source
            && topic@ == actual_topic@ && (actual_id matches Some(id) && id@ == request_id@)),
        reply matches Some(Ok(id)) ==> id == requested
            && endpoint.is_ok() && endpoint_lease == lease && listener == lease && exit.is_err()
            && callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
            && callback_matches && connection_matches
            && (current.is_none() || current == Some(lease) && cleanup.is_ok() && removed && absent),
{
    let body = crate::hosted_shutdown_collection::render_native_revocation(
        callbacks, connections, requested, lease, listener, exit, callback_matches,
        connection_matches, removed, absent, current, drain_error, replaced, cleanup,
        removal_error, endpoint, endpoint_lease,
    );
    let admitted = admin_body_with_exact_response_context(
        configured, publisher, source, topic, request_id, actual_source, actual_topic,
        (actual_id, ()),
    );
    if admitted.is_some() { Some(body) } else { None }
}

}
