//! Close native MCP admission before collecting its cleanup work.
use std::collections::HashMap;
use vstd::prelude::*;

verus! {

pub(super) fn seal_and_detach<'a, S, T, C>(
    shutdown: &mut Option<C>,
    completion: C,
    running: &mut HashMap<String, S>,
    receipts: &'a [T],
) -> (snapshot: (HashMap<String, S>, &'a [T]))
    requires old(shutdown).is_none(),
    ensures
        *final(shutdown) == Some(completion),
        final(running)@ == Map::<String, S>::empty(),
        snapshot.0@ == old(running)@,
        snapshot.1@ == receipts@,
{
    *shutdown = Some(completion);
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

pub(super) fn request_detached<S, T, R, M, F>(
    row: Option<&S>, receipt: &T, matches: M, stop: F,
) -> (result: Option<R>)
    where M: Fn(&S, &T) -> bool, F: FnOnce(&T) -> R,
    requires
        row matches Some(slot) ==> matches.requires((slot, receipt)),
        stop.requires((receipt,)),
    ensures
        row.is_none() ==> result.is_some(),
        row matches Some(slot) ==> matches.ensures((slot, receipt), result.is_none()),
        result matches Some(out) ==> stop.ensures((receipt,), out),
{
    match row {
        Some(slot) if matches(slot, receipt) => None,
        _ => Some(stop(receipt)),
    }
}

pub(super) fn remember<T>(receipts: &mut Vec<T>, observed: T)
    ensures final(receipts)@ == old(receipts)@.push(observed),
{
    receipts.push(observed);
}

}
