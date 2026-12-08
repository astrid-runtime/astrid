//! Bound guest sleep and record progress only after a positive completed wait.

use vstd::prelude::*;

verus! {

/// Per-call limit from the guest sleep contract.
pub(super) const SLEEP_NS_CAP: u64 = 60_000_000_000;

pub(super) fn sleep_duration(requested: u64) -> (admitted: Option<u64>)
    ensures admitted == if requested <= SLEEP_NS_CAP { Some(requested) } else { None },
{
    if requested <= SLEEP_NS_CAP { Some(requested) } else { None }
}

pub(super) fn complete_sleep<E>(
    timer_elapsed: bool, invocation_live: bool, device_live: bool,
    duration: u64, yielded: &mut bool, cancelled: E,
) -> (result: Result<(), E>)
    ensures
        result == if timer_elapsed && invocation_live && device_live { Ok(()) } else { Err(cancelled) },
        *final(yielded) == (*old(yielded) || timer_elapsed && invocation_live && device_live && duration > 0),
{
    if !timer_elapsed || !invocation_live || !device_live {
        return Err(cancelled);
    }
    if duration > 0 {
        *yielded = true;
    }
    Ok(())
}

}
