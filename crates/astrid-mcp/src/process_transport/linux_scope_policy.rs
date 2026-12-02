//! Discharge a recorded containment scope only with a matching host observation.

use vstd::prelude::*;

verus! {

/// Return the observed ticks with the same descriptor used for the liveness check.
pub(super) fn bind_reaper<D, E, F: FnOnce(&D) -> Result<bool, E>>(
    descriptor: D,
    start_ticks: u64,
    expected_monitor: u32,
    namespace_matches: bool,
    observed_parent: Option<u32>,
    refused: E,
    exited: F,
) -> (out: Result<(u64, D), E>)
    requires namespace_matches && observed_parent == Some(expected_monitor)
        ==> exited.requires((&descriptor,)),
    ensures
        if namespace_matches && observed_parent == Some(expected_monitor) {
            exists|seen: Result<bool, E>| #[trigger] exited.ensures((&descriptor,), seen)
                && out == match seen {
                    Err(error) => Err(error),
                    Ok(true) => Err(refused),
                    Ok(false) => Ok((start_ticks, descriptor)),
                }
        } else {
            out == Err(refused)
        },
{
    if !namespace_matches || observed_parent != Some(expected_monitor) {
        return Err(refused);
    }
    if exited(&descriptor)? {
        return Err(refused);
    }
    Ok((start_ticks, descriptor))
}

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
