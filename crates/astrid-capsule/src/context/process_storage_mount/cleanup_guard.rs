//! Move the original teardown guard into the callback that owns cleanup.
use vstd::prelude::*;

verus! {

pub(super) fn retain<C, G, F, Wrap, Finish>(
    slot: &mut Option<C>, guard: G, finish: F, wrap: Wrap, complete: Finish,
)
    where Wrap: FnOnce(C, G, F) -> C, Finish: FnOnce(G, F),
    requires
        *old(slot) matches Some(callback) ==> wrap.requires((callback, guard, finish)),
        old(slot).is_none() ==> complete.requires((guard, finish)),
    ensures match *old(slot) {
        Some(callback) => *final(slot) matches Some(wrapped)
            && wrap.ensures((callback, guard, finish), wrapped),
        None => final(slot).is_none() && complete.ensures((guard, finish), ()),
    },
{
    match slot.take() {
        Some(callback) => *slot = Some(wrap(callback, guard, finish)),
        None => complete(guard, finish),
    }
}

/// A disconnected worker gives the exact guarded callback back to inline cleanup.
pub(super) fn deliver<C, Send: FnOnce(C) -> Result<(), C>>(
    callback: C, send: Send,
) -> (returned: Option<C>)
    requires send.requires((callback,)),
        forall|failed: C| send.ensures((callback,), Err(failed)) ==> failed == callback,
    ensures returned matches Some(failed) ==> failed == callback && send.ensures((callback,), Err(failed)),
        returned.is_none() ==> exists|result: Result<(), C>| result.is_ok() && send.ensures((callback,), result),
{
    let delivery = send(callback);
    match delivery {
        Ok(()) => {
            assert(delivery.is_ok() && send.ensures((callback,), delivery));
            None
        },
        Err(failed) => Some(failed),
    }
}

/// A close succeeds only after the worker explicitly reports completion.
pub(super) fn completion<P>(report: Option<Result<(), P>>) -> (outcome: Result<(), Option<P>>)
    ensures outcome == match report {
        Some(Ok(())) => Ok(()),
        Some(Err(payload)) => Err(Some(payload)),
        None => Err(None),
    },
{
    match report {
        Some(Ok(())) => Ok(()),
        Some(Err(payload)) => Err(Some(payload)),
        None => Err(None),
    }
}

}
