//! Compose the guest timer bound and the progress update.

use crate::sleep_admission::{SLEEP_NS_CAP, complete_sleep, sleep_duration};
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
            let result = complete_sleep(
                timer_elapsed, invocation_live, device_live, duration, &mut progress, 2,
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

}
