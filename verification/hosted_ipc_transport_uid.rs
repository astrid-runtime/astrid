//! Check composition of transport attribution over successive capsule hops.
use crate::ipc_transport_uid::carried_uid;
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

}
