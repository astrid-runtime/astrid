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

/// Acquire both guards in order before entering the guest sleep wait.
pub(super) fn admit_sleep<O,D,E,Operation,Device>(
    begin:Operation, device:Device,
) -> (out:Result<(O,D),E>)
    where Operation:FnOnce()->Result<O,E>, Device:FnOnce()->Result<D,E>,
    requires begin.requires(()), device.requires(()),
    ensures match out {
        Ok((operation,session)) => begin.ensures((),Ok(operation))
            && device.ensures((),Ok(session)),
        Err(error) => begin.ensures((),Err(error))
            || (exists|operation:O| #[trigger] begin.ensures((),Ok(operation))
                && device.ensures((),Err(error))),
    },
{
    let operation = begin()?;
    let session = device()?;
    Ok((operation,session))
}

/// Select the guest denial for an admission that has already failed.
pub(super) fn refused_sleep<E>(observed_cancelled:bool, cancelled:E, denied:E) -> (error:E)
    ensures error == if observed_cancelled { cancelled } else { denied },
{
    if observed_cancelled { cancelled } else { denied }
}

/// Transfer the exact acquired host slot and admitted duration to the timer future.
pub(super) fn host_slot_timer<S,D,T,Timer>(slot:S, duration:D, timer:Timer) -> (out:T)
    where Timer:FnOnce(S,D)->T,
    requires timer.requires((slot,duration)),
    ensures timer.ensures((slot,duration),out),
{
    timer(slot,duration)
}

/// A signed device must supply its retirement guard to admit completion.
pub(super) fn finish_with_device_guard<G,E>(
    guard:Option<Option<G>>, timer_elapsed:bool, invocation_live:bool,
    duration:u64, yielded:&mut bool, cancelled:E,
) -> (out:Result<(),E>)
    ensures out == if timer_elapsed && invocation_live && guard != Some(None) {
        Ok(())
    } else { Err(cancelled) },
    *final(yielded) == (*old(yielded) || timer_elapsed && invocation_live
        && guard != Some(None) && duration > 0),
{
    let device_live = !matches!(&guard, Some(None));
    let result = complete_sleep(timer_elapsed,invocation_live,device_live,duration,yielded,cancelled);
    // Keep ownership until after the progress write and result selection.
    let _retirement_guard = guard;
    result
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
