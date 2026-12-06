//! Report retained shutdown failures after storage finalization.
use vstd::prelude::*;

verus! {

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
