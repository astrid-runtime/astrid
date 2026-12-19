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

/// Release custody as complete only after an affirmative teardown outcome.
pub(super) fn finish_if_completed<G, R, Finish: FnOnce(G) -> R, Abort: FnOnce(G) -> R>(
    completed: bool, guard: G, finish: Finish, abort: Abort,
) -> (outcome: R)
    requires completed ==> finish.requires((guard,)),
        !completed ==> abort.requires((guard,)),
    ensures completed ==> finish.ensures((guard,), outcome),
        !completed ==> abort.ensures((guard,), outcome),
{
    if completed { finish(guard) } else { abort(guard) }
}

/// An unready or disconnected worker leaves the exact guarded callback with the caller.
pub(super) fn deliver<C, Send: FnOnce(C) -> Result<(), C>>(
    callback: C, ready: bool, send: Send,
) -> (returned: Option<C>)
    requires ready ==> send.requires((callback,)),
        forall|failed: C| send.ensures((callback,), Err(failed)) ==> failed == callback,
    ensures !ready ==> returned == Some(callback),
        ready ==> (returned matches Some(failed) ==> failed == callback && send.ensures((callback,), Err(failed))),
        returned.is_none() ==> exists|result: Result<(), C>| result.is_ok() && send.ensures((callback,), result),
{
    if !ready {
        return Some(callback);
    }
    let delivery = send(callback);
    match delivery {
        Ok(()) => {
            assert(delivery.is_ok() && send.ensures((callback,), delivery));
            None
        },
        Err(failed) => Some(failed),
    }
}

/// Remove the original callback from the drop fallback before handing it off.
pub(super) fn handoff<C, Send: FnOnce(C) -> Result<(), C>>(
    slot: &mut Option<C>, ready: bool, send: Send,
) -> (returned: Option<C>)
    requires
        forall|callback: C| *old(slot) == Some(callback) && ready
            ==> send.requires((callback,)),
        forall|callback: C, failed: C| *old(slot) == Some(callback)
            && send.ensures((callback,), Err(failed)) ==> failed == callback,
    ensures final(slot).is_none(),
        match *old(slot) {
            None => returned.is_none(),
            Some(callback) => if !ready {
                returned == Some(callback)
            } else {
                returned == Some(callback) && send.ensures((callback,), Err(callback))
                || returned.is_none() && (exists|result: Result<(), C>|
                    result.is_ok() && send.ensures((callback,), result))
            },
        },
{
    let callback = slot.take()?;
    let returned = deliver(callback, ready, send);
    proof {
        if ready && returned.is_some() {
            assert(returned == Some(callback));
        }
    }
    returned
}

/// Move the guarded callback into the independent executor or its local fallback.
pub(super) fn execute_drop<C, R, Run, Fallback>(
    callback: C, runtime: Option<R>, execute: Run, fallback: Fallback,
)
    where Run: FnOnce(R, C), Fallback: FnOnce(C),
    requires
        runtime matches Some(executor) ==> execute.requires((executor, callback)),
        runtime.is_none() ==> fallback.requires((callback,)),
    ensures match runtime {
        Some(executor) => execute.ensures((executor, callback), ()),
        None => fallback.ensures((callback,), ()),
    },
{
    match runtime {
        Some(executor) => execute(executor, callback),
        None => fallback(callback),
    }
}

/// Report the original callback's execution result to the close waiter.
pub(super) fn run_and_report<C, P, Run, Report>(callback: C, run: Run, report: Report)
    where Run: FnOnce(C) -> Result<bool, P>, Report: FnOnce(Result<bool, P>),
    requires
        run.requires((callback,)),
        forall|outcome: Result<bool, P>| run.ensures((callback,), outcome) ==> report.requires((outcome,)),
    ensures exists|outcome: Result<bool, P>| run.ensures((callback,), outcome)
        && report.ensures((outcome,), ()),
{
    let outcome = run(callback);
    report(outcome);
}

/// Preserve the worker's explicit teardown result and distinguish a missing report.
pub(super) fn completion<P>(report: Option<Result<bool, P>>) -> (outcome: Result<bool, Option<P>>)
    ensures outcome == match report {
        Some(Ok(completed)) => Ok(completed),
        Some(Err(payload)) => Err(Some(payload)),
        None => Err(None),
    },
{
    match report {
        Some(Ok(completed)) => Ok(completed),
        Some(Err(payload)) => Err(Some(payload)),
        None => Err(None),
    }
}

}
