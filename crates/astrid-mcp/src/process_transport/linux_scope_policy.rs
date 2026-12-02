//! Discharge a recorded containment scope only with a matching host observation.

use vstd::prelude::*;

verus! {

pub(super) fn quiescent<P, E, F: FnOnce(P) -> Result<Option<u64>, E>>(
    same_boot: bool,
    same_namespace: bool,
    pid: P,
    recorded_ticks: u64,
    wrong_namespace: E,
    observe: F,
) -> (out: Result<bool, E>)
    requires same_boot && same_namespace ==> observe.requires((pid,)),
    ensures
        !same_boot ==> out == Ok(true),
        same_boot && !same_namespace ==> out == Err(wrong_namespace),
        same_boot && same_namespace ==> exists|seen: Result<Option<u64>, E>|
            #[trigger] observe.ensures((pid,), seen)
                && out == match seen {
                    Err(error) => Err(error),
                    Ok(None) => Ok(true),
                    Ok(Some(live_ticks)) => Ok(live_ticks != recorded_ticks),
                },
{
    if !same_boot {
        return Ok(true);
    }
    if !same_namespace {
        return Err(wrong_namespace);
    }
    match observe(pid)? {
        None => Ok(true),
        Some(ticks) => Ok(ticks != recorded_ticks),
    }
}

}
