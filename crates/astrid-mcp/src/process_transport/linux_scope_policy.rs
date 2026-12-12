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

#[cfg(verus_keep_ghost)]
pub(super) enum ReaperStep<D, P, E> {
    Poll(D, Result<bool, E>),
    Read(P, Result<u64, E>),
}

pub(super) trait ReaperObservation<D, P, E> {
    spec fn history(&self) -> Seq<ReaperStep<D, P, E>>;

    fn poll(&mut self, descriptor: &D) -> (result: Result<bool, E>)
        ensures final(self).history() == old(self).history().push(ReaperStep::Poll(*descriptor, result));

    fn read(&mut self, pid: P) -> (result: Result<u64, E>)
        ensures final(self).history() == old(self).history().push(ReaperStep::Read(pid, result));
}

/// Treat a numeric PID read as live evidence only between two live polls
/// of the same descriptor.
pub(super) fn sample_live_ticks<D, P, E, O: ReaperObservation<D, P, E>>(
    observation: &mut O,
    descriptor: &D,
    pid: P,
) -> (out: Result<Option<u64>, E>)
    ensures ({
        let prior = old(observation).history();
        let completed = final(observation).history();
        exists|first: Result<bool, E>| {
            let polled = #[trigger] prior.push(ReaperStep::Poll(*descriptor, first));
            match first {
                Err(error) => completed == polled && out == Err(error),
                Ok(true) => completed == polled && out == Ok(None),
                Ok(false) => exists|ticks: Result<u64, E>, last: Result<bool, E>|
                    completed == #[trigger] polled.push(ReaperStep::Read(pid, ticks))
                        .push(ReaperStep::Poll(*descriptor, last))
                    && out == match last {
                        Err(error) => Err(error),
                        Ok(true) => Ok(None),
                        Ok(false) => match ticks {
                            Err(error) => Err(error),
                            Ok(value) => Ok(Some(value)),
                        },
                    },
            }
        }
    }),
{
    if observation.poll(descriptor)? {
        return Ok(None);
    }
    let ticks = observation.read(pid);
    if observation.poll(descriptor)? {
        return Ok(None);
    }
    match ticks {
        Ok(value) => Ok(Some(value)),
        Err(error) => Err(error),
    }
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
