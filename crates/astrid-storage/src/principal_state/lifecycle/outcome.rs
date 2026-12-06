//! Report retained shutdown failures after storage finalization.
use vstd::prelude::*;

verus! {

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
