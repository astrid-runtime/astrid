//! Compose the guest timer bound and the progress update.

use crate::sleep_admission::{SLEEP_NS_CAP, finish_with_device_guard, sleep_duration};
use vstd::prelude::*;

verus! {

fn guest_sleep_result(
    requested: u64, timer_elapsed: bool, invocation_live: bool, device_live: bool, previous: bool,
)
    -> (outcome: (Result<(), u64>, bool))
    ensures outcome == if requested > SLEEP_NS_CAP { (Err(1), previous) }
        else if !timer_elapsed || !invocation_live || !device_live { (Err(2), previous) }
        else { (Ok(()), previous || requested > 0) },
{
    let mut progress = previous;
    match sleep_duration(requested) {
        None => (Err(1), progress),
        Some(duration) => {
            let observed = Some(if device_live { Some(()) } else { None });
            let result = finish_with_device_guard(
                observed, timer_elapsed, invocation_live, duration, &mut progress, 2,
            );
            (result, progress)
        },
    }
}

fn bounded_wait_preserves_requested_duration(requested:u64, ready:bool) -> (out:Result<u64,u8>)
    ensures out == if requested > SLEEP_NS_CAP { Err(1) }
        else if ready { Ok(requested) } else { Err(2) },
{
    crate::sleep_admission::wait_for_guest_duration(requested,1,
        |duration:u64| -> (observation:Result<u64,u8>)
            ensures observation == if ready { Ok(duration) } else { Err(2) },
        { if ready { Ok(duration) } else { Err(2) } },
    )
}

fn timer_uses_exact_host_slot_and_duration(slot:u64,duration:u64) -> (out:(u64,u64))
    ensures out == (slot,duration),
{
    crate::sleep_admission::host_slot_timer(slot,duration,
        |permit:u64, selected:u64| -> (timer:(u64,u64))
            ensures timer == (permit,selected),
        { (permit,selected) },
    )
}

/// The bounded operation preserves the reason sampled at the failed admission.
fn bounded_sleep_refusal(requested:u64,cancelled:bool) -> (out:Result<(),u8>)
    ensures out == if requested > SLEEP_NS_CAP { Err(1) }
        else if cancelled { Err(2) } else { Err(3) },
{
    crate::sleep_admission::wait_for_guest_duration(requested,1,
        |_:u64| -> (out:Result<(),u8>) ensures out == if cancelled { Err(2) } else { Err(3) },
        { Err(crate::sleep_admission::refused_sleep(cancelled,2,3)) },
    )
}

fn sleep_uses_the_admitted_device_and_operation(
    principal:Result<u64,u8>, device:Result<u64,u8>,
) -> (out:Result<(u64,u64),u8>)
    ensures out == match principal {
        Err(error) => Err(error),
        Ok(guard) => match device {
            Err(error) => Err(error),
            Ok(session) => Ok((guard,session)),
        },
    },
{
    crate::sleep_admission::admit_sleep(
        || -> (out:Result<u64,u8>) ensures out == principal, { principal },
        || -> (out:Result<u64,u8>) ensures out == device, { device },
    )
}

}
