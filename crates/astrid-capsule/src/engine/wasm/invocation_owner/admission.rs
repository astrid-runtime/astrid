//! Owner check shared by hosted load, run-loop initialization and interception.
use vstd::prelude::*;

verus! {

/// A callerless hook inherits its reserved owner when one was assigned.
pub(super) fn select_principal<'a, P>(
    caller: Option<&'a P>, owner: Option<&'a P>,
) -> (selected: Option<&'a P>)
    ensures selected == if caller.is_some() { caller } else { owner },
{
    match caller {
        Some(caller) => Some(caller),
        None => owner,
    }
}

/// Admit the exact invoking principal through the supplied runtime tracker.
pub(super) fn begin_tracked<T, P, G, Begin: FnOnce(&T, &P) -> Option<G>>(
    tracker: Option<&T>, principal: &P, begin: Begin,
) -> (out: Option<Option<G>>)
    requires tracker matches Some(tracker) ==> begin.requires((tracker, principal)),
    ensures match tracker {
        None => out == Some(None),
        Some(tracker) => match out {
            Some(Some(guard)) => begin.ensures((tracker, principal), Some(guard)),
            Some(None) => false,
            None => begin.ensures((tracker, principal), None),
        },
    },
{
    match tracker {
        Some(tracker) => Some(Some(begin(tracker, principal)?)),
        None => Some(None),
    }
}

pub(super) fn accepts(expected: Option<[u8; 32]>, observed: Option<[u8; 32]>) -> (admitted: bool)
    ensures admitted == match expected {
        None => true,
        Some(owner) => observed matches Some(uid) && uid@ == owner@,
    },
{
    match (expected, observed) {
        (None, _) => true,
        (Some(owner), Some(uid)) => {
            if uid.as_slice() != owner.as_slice() { return false; }
            assert(uid@ =~= owner@);
            true
        },
        (Some(_), None) => false,
    }
}

}
