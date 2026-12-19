//! Report retained shutdown failures after storage finalization.
use vstd::prelude::*;

verus! {

/// Preserve both failures if packing and closing the volume each fail.
pub(super) fn pack_and_close<E, Both: FnOnce(E,E) -> E>(
    packed: Result<(),E>, closed: Result<(),E>, both: Both,
) -> (result: Result<(),E>)
    requires match (packed, closed) {
        (Err(pack), Err(close)) => both.requires((pack,close)),
        _ => true,
    },
    ensures match (packed, closed) {
        (Err(pack), Err(close)) => result matches Err(reported)
            && both.ensures((pack,close), reported),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => result == Err(error),
        (Ok(()), Ok(())) => result == Ok(()),
    },
{
    match (packed, closed) {
        (Err(pack), Err(close)) => Err(both(pack,close)),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// Report a failed handoff without losing the shutdown failure it carried.
pub(super) fn failed_handoff<E, Both: FnOnce(E,E) -> E>(
    handoff: E, shutdown: Option<E>, both: Both,
) -> (result: E)
    requires shutdown matches Some(prior) ==> both.requires((handoff,prior)),
    ensures match shutdown {
        Some(prior) => both.ensures((handoff,prior), result),
        None => result == handoff,
    },
{
    match shutdown {
        Some(prior) => both(handoff, prior),
        None => handoff,
    }
}

/// Record a failure without replacing any error already carried by custody.
pub(super) fn record<E, Merge: FnOnce(E,E) -> E>(
    pending: &mut Option<E>, error: E, merge: Merge,
)
    requires match *old(pending) {
        Some(previous) => merge.requires((previous,error)),
        None => true,
    },
    ensures match *old(pending) {
        Some(previous) => *final(pending) matches Some(combined)
            && merge.ensures((previous,error), combined),
        None => *final(pending) == Some(error),
    },
{
    *pending = Some(match pending.take() {
        Some(previous) => merge(previous, error),
        None => error,
    });
}

pub(super) fn finish<E, Both: FnOnce(E,E) -> E, Earlier: FnOnce(E) -> E>(
    finalized: Result<(),E>, shutdown: Option<E>, both: Both, earlier: Earlier,
) -> (result: Result<(),E>)
    requires match (finalized, shutdown) {
        (Err(error), Some(prior)) => both.requires((error,prior)),
        (Ok(()), Some(prior)) => earlier.requires((prior,)),
        (_, None) => true,
    },
    ensures match (finalized, shutdown) {
        (Err(error), Some(prior)) => result matches Err(reported)
            && both.ensures((error,prior), reported),
        (Ok(()), Some(prior)) => result matches Err(reported) && earlier.ensures((prior,), reported),
        (original, None) => result == original,
    },
{
    match (finalized, shutdown) {
        (Err(error), Some(prior)) => Err(both(error, prior)),
        (Ok(()), Some(prior)) => Err(earlier(prior)),
        (original, None) => original,
    }
}

}
