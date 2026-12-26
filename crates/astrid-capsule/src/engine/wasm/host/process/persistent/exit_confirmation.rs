//! Preserve the monitor's exit record and distinguish missing observations.
use vstd::prelude::*;

verus! {

/// Decide what the live monitor may do after its wait returns.
pub(super) enum MonitorObservation<S, E> {
    Confirmed(S),
    Lost(E),
    Retry,
    Retire,
}

pub(super) fn monitor_observation<S, E, Lost: FnOnce(&E) -> bool, Interrupted: FnOnce(&E) -> bool>(
    observation: Result<S, E>, lost: Lost, interrupted: Interrupted,
) -> (out: MonitorObservation<S, E>)
    requires observation matches Err(error) ==>
        lost.requires((&error,)) && interrupted.requires((&error,)),
    ensures match (observation, out) {
        (Ok(status), MonitorObservation::Confirmed(confirmed)) => confirmed == status,
        (Err(error), MonitorObservation::Lost(reported)) =>
            reported == error && lost.ensures((&error,), true),
        (Err(error), MonitorObservation::Retry) =>
            lost.ensures((&error,), false) && interrupted.ensures((&error,), true),
        (Err(error), MonitorObservation::Retire) =>
            lost.ensures((&error,), false) && interrupted.ensures((&error,), false),
        _ => false,
    },
{
    match observation {
        Ok(status) => MonitorObservation::Confirmed(status),
        Err(error) => {
            if lost(&error) {
                MonitorObservation::Lost(error)
            } else if interrupted(&error) {
                MonitorObservation::Retry
            } else {
                MonitorObservation::Retire
            }
        },
    }
}

/// Act on a successful nonblocking wait only when the child was still running.
pub(super) fn signal_after_probe<C, S, E, Signal: FnOnce(C)>(
    child: C, observed: Result<Option<S>, E>, signal: Signal,
) -> (result: Result<Option<S>, E>)
    requires observed == Ok(None) ==> signal.requires((child,)),
    ensures result == observed,
        observed == Ok(None) ==> signal.ensures((child,), ()),
{
    if let Ok(None) = observed {
        signal(child);
    }
    observed
}

/// Finish retirement only on a confirmed post-kill status or lost custody.
pub(super) fn finish_retirement_probe<S, E, Lost: FnOnce(&E) -> bool>(
    observed: Result<Option<S>, E>, lost: Lost,
) -> (done: Option<Result<S, E>>)
    requires observed matches Err(error) ==> lost.requires((&error,)),
    ensures match observed {
        Ok(Some(status)) => done == Some(Ok(status)),
        Ok(None) => done.is_none(),
        Err(error) => if done.is_some() {
            done == Some(Err(error)) && lost.ensures((&error,), true)
        } else {
            lost.ensures((&error,), false)
        },
    },
{
    match observed {
        Ok(Some(status)) => Some(Ok(status)),
        Ok(None) => None,
        Err(error) => {
            if lost(&error) { Some(Err(error)) } else { None }
        },
    }
}

/// Cleanup custody after a confirmed exit or a classified loss of custody.
pub(super) enum RejectedCleanup<C> {
    Exited(C),
    Lost(C),
}

/// Return cleanup custody only when the native observation permits retirement.
pub(super) fn admit_rejected_cleanup<C, S, E, Lost: FnOnce(&E) -> bool>(
    cleanup: C, observation: Result<S, E>, lost: Lost,
) -> (out: Result<RejectedCleanup<C>, (C, E)>)
    requires observation matches Err(error) ==> lost.requires((&error,)),
    ensures match (observation, out) {
        (Ok(_), Ok(RejectedCleanup::Exited(ready))) => ready == cleanup,
        (Err(error), Ok(RejectedCleanup::Lost(ready))) =>
            ready == cleanup && lost.ensures((&error,), true),
        (Err(error), Err((retained, reported))) =>
            retained == cleanup && reported == error && lost.ensures((&error,), false),
        _ => false,
    },
{
    match observation {
        Ok(_) => Ok(RejectedCleanup::Exited(cleanup)),
        Err(error) => {
            if lost(&error) {
                Ok(RejectedCleanup::Lost(cleanup))
            } else {
                Err((cleanup, error))
            }
        },
    }
}

pub(super) enum ExitRefusal {
    ChannelClosed,
    Timeout,
}

/// Evidence that the selected monitor published an exit record.
pub(super) struct ConfirmedExit<E> {
    record: E,
}

impl<E> ConfirmedExit<E> {
    pub(super) closed spec fn observed(self) -> E {
        self.record
    }

    pub(super) fn into_record(self) -> (out: E)
        ensures out == self.observed(),
    {
        self.record
    }
}

pub(super) fn confirm<E, T>(
    observation: Result<Option<E>, T>,
) -> (out: Result<ConfirmedExit<E>, ExitRefusal>)
    ensures match observation {
        Ok(Some(exit)) => out matches Ok(confirmed) && confirmed.observed() == exit,
        Ok(None) => out == Err(ExitRefusal::ChannelClosed),
        Err(_) => out == Err(ExitRefusal::Timeout),
    },
{
    match observation {
        Ok(Some(record)) => Ok(ConfirmedExit { record }),
        Ok(None) => Err(ExitRefusal::ChannelClosed),
        Err(_) => Err(ExitRefusal::Timeout),
    }
}

/// Retire the exact selected row while retaining the confirmed exit for the reply.
pub(super) fn finish_confirmed<K, E, R, F: FnOnce(K) -> R>(
    key: K,
    exit: ConfirmedExit<E>,
    remove: F,
) -> (out: (E, R))
    requires remove.requires((key,)),
    ensures out.0 == exit.observed() && remove.ensures((key,),out.1),
{
    (exit.into_record(), remove(key))
}

/// Hand the removed entry to retirement and retain the selected cleanup receiver.
pub(super) fn retire_confirmed<K, E, Entry, Receiver, Remove, Reap>(
    key: K, exit: ConfirmedExit<E>, receiver: Receiver, remove: Remove, reap: Reap,
) -> (out: (E, Receiver))
    where Remove: FnOnce(K) -> Option<Entry>, Reap: FnOnce(Entry),
    requires remove.requires((key,)),
        forall|entry: Entry| #[trigger] remove.ensures((key,), Some(entry))
            ==> reap.requires((entry,)),
    ensures out.0 == exit.observed(), out.1 == receiver,
        remove.ensures((key,), None) || exists|entry: Entry|
            #[trigger] remove.ensures((key,), Some(entry)) && reap.ensures((entry,), ()),
{
    let (record, removed) = finish_confirmed(key, exit, remove);
    if let Some(entry) = removed {
        reap(entry);
    }
    (record, receiver)
}


}
