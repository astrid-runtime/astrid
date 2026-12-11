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

/// Pass the exact bounded duration to the admitted timer adapter.
pub(super) fn wait_for_guest_duration<T,E,Wait>(
    requested:u64, too_large:E, wait:Wait,
) -> (out:Result<T,E>)
    where Wait:FnOnce(u64)->Result<T,E>,
    requires requested <= SLEEP_NS_CAP ==> wait.requires((requested,)),
    ensures if requested > SLEEP_NS_CAP { out == Err(too_large) }
        else { wait.ensures((requested,),out) },
{
    let selected = sleep_duration(requested).ok_or(too_large)?;
    wait(selected)
}

/// Transfer the exact acquired host slot and admitted duration to the timer future.
pub(super) fn host_slot_timer<S,D,T,Timer>(slot:S, duration:D, timer:Timer) -> (out:T)
    where Timer:FnOnce(S,D)->T,
    requires timer.requires((slot,duration)),
    ensures timer.ensures((slot,duration),out),
{
    timer(slot,duration)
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
