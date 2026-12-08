//! Bound guest sleep and record progress only after a positive completed wait.

use vstd::prelude::*;

verus! {

/// Per-call limit from the guest sleep contract.
pub(super) const SLEEP_NS_CAP: u64 = 60_000_000_000;

#[allow(clippy::manual_then_some)] // Verus does not model bool::then_some.
pub(super) fn sleep_duration(requested: u64) -> (admitted: Option<u64>)
    ensures admitted == if requested <= SLEEP_NS_CAP { Some(requested) } else { None },
{
    if requested <= SLEEP_NS_CAP { Some(requested) } else { None }
}

pub(super) fn complete_sleep<E>(
    completed: bool, duration: u64, yielded: &mut bool, cancelled: E,
) -> (result: Result<(), E>)
    ensures
        result == if completed { Ok(()) } else { Err(cancelled) },
        *final(yielded) == (*old(yielded) || completed && duration > 0),
{
    if !completed {
        return Err(cancelled);
    }
    if duration > 0 {
        *yielded = true;
    }
    Ok(())
}

}
