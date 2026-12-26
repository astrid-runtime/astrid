//! Sample and renew a mount deadline under a single exclusive borrow.
#[cfg(verus_keep_ghost)]
use super::ClockObservation;
use super::IdleDeadline;
use vstd::prelude::*;

verus! {

impl<T> IdleDeadline<T> {
    /// Sample the clock against the current cutoff and poll under the same
    /// exclusive deadline borrow. The native caller holds the expiry lock.
    pub(crate) fn sample_then_poll<R, Sample, Poll: FnOnce() -> R>(
        &mut self, sample: Sample, poll: Poll,
    ) -> (result: Option<R>)
        where T: Copy, Sample: FnOnce(Option<T>) -> (bool, Option<u64>),
        requires
            sample.requires((old(self).monotonic,)),
            forall|reading: (bool, Option<u64>)|
                sample.ensures((old(self).monotonic,), reading)
                && old(self).monotonic.is_some()
                && (ClockObservation { within_idle: reading.0, now: reading.1,
                    expires: old(self).epoch_secs }).valid()
                ==> poll.requires(()),
        ensures
            exists|reading: (bool, Option<u64>)|
                #[trigger] sample.ensures((old(self).monotonic,), reading)
                && result.is_some() == (old(self).monotonic.is_some()
                    && (ClockObservation { within_idle: reading.0, now: reading.1,
                        expires: old(self).epoch_secs }).valid()),
            final(self).epoch_secs == old(self).epoch_secs,
            final(self).monotonic == if result.is_some() { old(self).monotonic } else { None },
            result matches Some(value) ==> poll.ensures((), value),
    {
        let (within_idle, now) = sample(self.monotonic);
        self.observe_then_poll(within_idle, now, poll)
    }

    /// Sample and update under one exclusive borrow of the deadline.
    pub(crate) fn sample_then_renew<Sample>(&mut self, sample: Sample) -> (renewed: bool)
        where T: Copy, Sample: FnOnce(Option<T>) -> (bool, Option<u64>, Option<(T, u64)>),
        requires sample.requires((old(self).monotonic,)),
        ensures
            renewed == final(self).monotonic.is_some(),
            exists|reading: (bool, Option<u64>, Option<(T, u64)>)|
                #[trigger] sample.ensures((old(self).monotonic,), reading)
                && final(self).monotonic == if old(self).monotonic.is_some()
                    && (ClockObservation { within_idle: reading.0, now: reading.1,
                        expires: old(self).epoch_secs }).valid() {
                    if let Some((cutoff, _)) = reading.2 { Some(cutoff) } else { None }
                } else { None }
                && final(self).epoch_secs == if final(self).monotonic.is_some() {
                    if let Some((_, expires)) = reading.2 { expires } else { old(self).epoch_secs }
                } else { old(self).epoch_secs },
    {
        let (within_idle, now, replacement) = sample(self.monotonic);
        self.renew(within_idle, now, || -> (next: Option<(T, u64)>)
            ensures next == replacement
        { replacement });
        self.monotonic.is_some()
    }
}

} // verus!
