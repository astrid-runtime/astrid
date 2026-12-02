//! Close native MCP admission before collecting its cleanup work.
use std::collections::HashMap;
use vstd::prelude::*;

verus! {

pub(super) fn seal_and_detach<'a, S, T>(
    closed: &mut bool,
    running: &mut HashMap<String, S>,
    receipts: &'a [T],
) -> (snapshot: (HashMap<String, S>, &'a [T]))
    ensures
        *final(closed),
        final(running)@ == Map::<String, S>::empty(),
        snapshot.0@ == old(running)@,
        snapshot.1@ == receipts@,
{
    *closed = true;
    let mut rows = HashMap::new();
    std::mem::swap(running, &mut rows);
    (rows, receipts)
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
