//! Check composition of transport attribution over successive capsule hops.
use crate::bus_publication::admit;
use crate::ipc_transport_uid::carried_uid;
use crate::principal_binding::{matches_pair, select};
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

/// Compose the production UID comparison at signature validation with the
/// production directory predicate and reserved bus admission at enqueue.
fn signed_enqueue<E>(
    alias: &[u8],
    captured: [u8; 32],
    at_signature: [u8; 32],
    at_enqueue: Option<&[u8; 32]>,
    reverse_at_enqueue: Option<&[u8]>,
    event: E,
) -> (out: Option<(E, [u8; 32])>)
    ensures
        out.is_some() == (captured@ == at_signature@
            && (at_enqueue matches Some(uid) && uid@ == captured@)
            && (reverse_at_enqueue matches Some(a) && a@ == alias@)),
        out matches Some((committed, uid)) ==> committed == event && uid@ == captured@,
{
    let Some(uid) = select(Some(captured), at_signature) else { return None; };
    let guard = if matches_pair(alias, &uid, at_enqueue, reverse_at_enqueue) {
        Some(uid)
    } else {
        None
    };
    admit(event, guard)
}

}
