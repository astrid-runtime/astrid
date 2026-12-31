//! Check composition of transport attribution over successive capsule hops.
use crate::bus_publication::admit;
use crate::device_session_phase::poll_live;
use crate::ipc_transport_uid::carried_uid;
use crate::principal_binding::matches_pair;
use vstd::prelude::*;

verus! {

fn fanout<T>(incoming: Option<T>, named: bool, attested: bool) -> (out: Result<Option<T>, ()>)
    ensures out == if incoming.is_none() || (named && attested) {
        Ok(incoming)
    } else { Err(()) },
{
    let forwarded = carried_uid(incoming, named, attested)?;
    carried_uid(forwarded, named, attested)
}

/// Compose the production directory predicate at signed session binding with the
/// production directory predicate and reserved bus admission at enqueue.
fn signed_enqueue<E>(
    alias: &[u8],
    captured: [u8; 32],
    at_signature: Option<&[u8; 32]>,
    reverse_at_signature: Option<&[u8]>,
    at_enqueue: Option<&[u8; 32]>,
    reverse_at_enqueue: Option<&[u8]>,
    retired_at_enqueue: bool,
    event: E,
) -> (out: Option<(E, [u8; 32])>)
    ensures
        out.is_some() == (!retired_at_enqueue
            && (at_signature matches Some(uid) && uid@ == captured@)
            && (reverse_at_signature matches Some(a) && a@ == alias@)
            && (at_enqueue matches Some(uid) && uid@ == captured@)
            && (reverse_at_enqueue matches Some(a) && a@ == alias@)),
        out matches Some((committed, uid)) ==> committed == event && uid@ == captured@,
{
    if !matches_pair(alias, &captured, at_signature, reverse_at_signature) {
        return None;
    }
    let guard = if matches_pair(alias, &captured, at_enqueue, reverse_at_enqueue) {
        poll_live(retired_at_enqueue, || -> (held: [u8; 32]) ensures held@ == captured@ { captured })
    } else {
        None
    };
    admit(event, guard)
}

/// Only a matching directory pair and live session release the original
/// socket operand to its single read or write poll.
fn signed_socket_poll<S, R, F: FnOnce(S) -> R>(
    alias: &[u8],
    captured: &[u8; 32],
    forward: Option<&[u8; 32]>,
    reverse: Option<&[u8]>,
    retired: bool,
    socket: S,
    operation: F,
) -> (out: Option<R>)
    requires operation.requires((socket,)),
    ensures
        if !retired
            && (forward matches Some(uid) && uid@ == captured@)
            && (reverse matches Some(a) && a@ == alias@) {
            out matches Some(result) && operation.ensures((socket,), result)
        } else { out.is_none() },
{
    if !matches_pair(alias, captured, forward, reverse) {
        return None;
    }
    poll_live(retired, || -> (result: R)
        ensures operation.ensures((socket,), result)
    { operation(socket) })
}

}
