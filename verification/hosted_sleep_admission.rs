//! Compose the guest timer bound and the progress update.

use crate::sleep_admission::{SLEEP_NS_CAP, complete_sleep, sleep_duration};
use vstd::prelude::*;

verus! {

fn guest_sleep_result(requested: u64, completed: bool, previous: bool)
    -> (outcome: (Result<(), u64>, bool))
    ensures outcome == if requested > SLEEP_NS_CAP { (Err(1), previous) }
        else if !completed { (Err(2), previous) }
        else { (Ok(()), previous || requested > 0) },
{
    let mut progress = previous;
    match sleep_duration(requested) {
        None => (Err(1), progress),
        Some(duration) => {
            let result = complete_sleep(completed, duration, &mut progress, 2);
            (result, progress)
        },
    }
}

}
