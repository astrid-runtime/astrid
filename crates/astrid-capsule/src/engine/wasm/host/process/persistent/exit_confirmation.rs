//! Preserve the monitor's exit record and distinguish missing observations.
use vstd::prelude::*;

verus! {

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

}
