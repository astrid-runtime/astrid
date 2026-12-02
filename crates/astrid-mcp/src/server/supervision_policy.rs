//! Close native MCP admission before collecting its cleanup work.
use vstd::prelude::*;

verus! {

pub(super) fn seal(closed: &mut bool)
    ensures *final(closed),
{
    *closed = true;
}

pub(super) fn admit<R, F: FnOnce() -> R>(accepting: bool, insert: F) -> (result: Option<R>)
    requires accepting ==> insert.requires(()),
    ensures
        result.is_some() == accepting,
        result matches Some(value) ==> insert.ensures((), value),
{
    if accepting { Some(insert()) } else { None }
}

pub(super) fn remember<T>(receipts: &mut Vec<T>, observed: T)
    ensures final(receipts)@ == old(receipts)@.push(observed),
{
    receipts.push(observed);
}

}
