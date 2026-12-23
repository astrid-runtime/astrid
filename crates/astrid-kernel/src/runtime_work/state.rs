//! State transitions for the kernel lifecycle work fence.
use vstd::prelude::*;

verus! {

/// A drain receipt carries the gate used for the registered observation.
pub(super) struct ObservedDrain<'a,G> {
    pub(super) gate:&'a G,
    pub(super) observation:DrainObservation,
}

impl<'a, G> ObservedDrain<'a, G> {
    /// Check each observed gate against its expected role before combining drains.
    #[cfg(any(unix, windows, verus_keep_ghost))]
    pub(super) fn acknowledge_pair<'expected, T, Current, First>(
        self, current: &'expected G, first: Self, expected_first: &'expected G,
        same_current: Current, same_first: First, subject: T,
    ) -> (out: Option<T>)
        where Current: FnOnce(&'a G, &'expected G) -> bool, First: FnOnce(&'a G, &'expected G) -> bool,
        requires same_current.requires((self.gate, current)),
            same_first.requires((first.gate, expected_first)),
        ensures exists|current_matches: bool, first_matches: bool|
            #[trigger] same_current.ensures((self.gate, current), current_matches)
            && #[trigger] same_first.ensures((first.gate, expected_first), first_matches)
            && out == if current_matches && first_matches { Some(subject) } else { None },
    {
        let current_matches = same_current(self.gate, current);
        let first_matches = same_first(first.gate, expected_first);
        let out = self.observation.acknowledge_matching(
            first.observation, current_matches, first_matches, subject,
        );
        proof {
            assert(same_current.ensures((self.gate, current), current_matches));
            assert(same_first.ensures((first.gate, expected_first), first_matches));
        }
        out
    }
}

pub(super) fn register_drain<'a,G,W,Register,Observe>(
    gate:&'a G,waiter:W,register:Register,observe:Observe,
) -> (out:Option<ObservedDrain<'a,G>>)
    where Register:FnOnce(W)->W,Observe:FnOnce(&'a G,&W)->Option<DrainObservation>,
    requires register.requires((waiter,)),
        forall|registered:W| #[trigger] register.ensures((waiter,),registered) ==>
            observe.requires((gate,&registered)),
    ensures exists|registered:W| #[trigger] register.ensures((waiter,),registered)
        && (match out {
            Some(evidence) => evidence.gate == gate
                && observe.ensures((gate,&registered),Some(evidence.observation)),
            None => observe.ensures((gate,&registered),None),
        }),
{
    let registered = register(waiter);
    let observation = observe(gate,&registered);
    match observation {
        Some(observation) => Some(ObservedDrain {gate,observation}),
        None => None,
    }
}

pub(super) struct State {
    closing: bool,
    active: usize,
}

/// A successful observation of the sealed, empty gate.
#[derive(Debug)]
pub(super) struct DrainObservation {
    _private: (),
}

impl DrainObservation {
    /// Attach the identity selected by the caller to this observation.
    #[expect(clippy::unused_self, reason = "Retirement must consume the drain witness")]
    pub(super) fn acknowledge<T>(self, identity: T) -> (acknowledged: T)
        ensures acknowledged == identity,
    {
        identity
    }

    /// Select from the same subject carried through the drain witness.
    #[cfg(any(not(all(target_arch = "wasm32", target_os = "unknown")), verus_keep_ghost))]
    pub(super) fn select<T, R, Select: FnOnce(T) -> R>(self, subject: T, select: Select)
        -> (result: R)
        requires select.requires((subject,)),
        ensures select.ensures((subject,), result),
    {
        select(self.acknowledge(subject))
    }

    /// Consume this drain only for the gate the native adapter identified.
    #[cfg(any(not(all(target_arch = "wasm32", target_os = "unknown")), verus_keep_ghost))]
    pub(super) fn select_matching<T, R, Select: FnOnce(T) -> R>(
        self, matches_gate: bool, subject: T, select: Select,
    ) -> (result: Option<R>)
        requires matches_gate ==> select.requires((subject,)),
        ensures result.is_some() == matches_gate,
            result matches Some(selected) ==> select.ensures((subject,), selected),
    {
        if matches_gate { Some(self.select(subject, select)) } else { None }
    }

    /// Consume an additional, independently checked drain without changing
    /// the retirement subject selected by the first observation.
    #[cfg(any(unix, windows, verus_keep_ghost))]
    pub(super) fn acknowledge_after<T>(self, first: Self, subject: T) -> (result: T)
        ensures result == subject,
    {
        self.acknowledge(first.acknowledge(subject))
    }

    #[cfg(any(unix, windows, verus_keep_ghost))]
    pub(super) fn acknowledge_matching<T>(self, first: Self, current_matches: bool,
        first_matches: bool, subject: T) -> (result: Option<T>)
        ensures result == if current_matches && first_matches { Some(subject) } else { None },
    {
        if current_matches && first_matches {
            Some(self.acknowledge_after(first, subject))
        } else {
            None
        }
    }

}

impl State {
    pub(super) closed spec fn parts(&self) -> (bool, usize) {
        (self.closing, self.active)
    }

    #[cfg(verus_keep_ghost)]
    pub(super) fn active_count(&self) -> (count: usize)
        ensures count == self.parts().1,
    {
        self.active
    }

    pub(super) const fn new() -> (state: Self)
        ensures state.parts() == (false, 0usize),
    {
        Self { closing: false, active: 0 }
    }

    pub(super) fn admit(&mut self) -> (admitted: bool)
        ensures
            admitted == (!old(self).parts().0 && old(self).parts().1 < usize::MAX),
            final(self).parts().0 == old(self).parts().0,
            final(self).parts().1 as int == old(self).parts().1 as int
                + if admitted { 1int } else { 0int },
    {
        if self.closing {
            return false;
        }
        let Some(active) = self.active.checked_add(1) else {
            return false;
        };
        self.active = active;
        true
    }

    /// Check live authority inside the same critical section that counts work.
    pub(super) fn admit_if<F: FnOnce() -> bool>(&mut self, live: F) -> (admitted: bool)
        requires !old(self).parts().0 ==> live.requires(()),
        ensures
            old(self).parts().0 ==> !admitted,
            !old(self).parts().0 && old(self).parts().1 < usize::MAX ==>
                live.ensures((), admitted),
            admitted ==> live.ensures((), true),
            final(self).parts().0 == old(self).parts().0,
            final(self).parts().1 as int == old(self).parts().1 as int
                + if admitted { 1int } else { 0int },
    {
        !self.closing && live() && self.admit()
    }

    /// Mint a permit only for a live admission counted by this gate.
    pub(super) fn admit_permit<P, Live, Mint>(&mut self, live: Live, mint: Mint)
        -> (permit: Option<P>)
        where Live: FnOnce() -> bool, Mint: FnOnce() -> P,
        requires
            !old(self).parts().0 ==> live.requires(()),
            !old(self).parts().0 && old(self).parts().1 < usize::MAX
                && live.ensures((), true) ==> mint.requires(()),
        ensures
            old(self).parts().0 || old(self).parts().1 == usize::MAX ==> permit.is_none(),
            !old(self).parts().0 && old(self).parts().1 < usize::MAX ==>
                live.ensures((), permit.is_some()),
            permit matches Some(value) ==> live.ensures((), true) && mint.ensures((), value),
            final(self).parts().0 == old(self).parts().0,
            final(self).parts().1 as int == old(self).parts().1 as int
                + if permit.is_some() { 1int } else { 0int },
    {
        if self.admit_if(live) { Some(mint()) } else { None }
    }

    pub(super) fn close(&mut self)
        ensures final(self).parts() == (true, old(self).parts().1),
    {
        self.closing = true;
    }

    pub(super) fn release(&mut self) -> (empty: Option<bool>)
        ensures
            final(self).parts().0 == old(self).parts().0,
            empty.is_none() == (old(self).parts().1 == 0),
            empty.is_none() ==> final(self).parts() == old(self).parts(),
            empty matches Some(last) ==> {
                &&& final(self).parts().1 as int == old(self).parts().1 as int - 1
                &&& last == (final(self).parts().1 == 0)
            },
    {
        let active = self.active.checked_sub(1)?;
        self.active = active;
        Some(active == 0)
    }

    /// Tell a waiting close operation that the sealed gate just drained.
    pub(super) fn release_for_drain(&mut self) -> (notify: Option<bool>)
        ensures
            final(self).parts().0 == old(self).parts().0,
            notify.is_none() == (old(self).parts().1 == 0),
            notify.is_none() ==> final(self).parts() == old(self).parts(),
            notify matches Some(wake) ==> {
                &&& final(self).parts().1 as int == old(self).parts().1 as int - 1
                &&& wake == (final(self).parts() == (true, 0usize))
            },
    {
        let last = self.release()?;
        Some(self.closing && last)
    }

    /// Notify the drain waiters only when the last counted permit is released.
    pub(super) fn release_and_notify<Notify: FnOnce()>(&mut self, notify: Notify)
        -> (released: Option<()>)
        requires old(self).parts() == (true, 1usize) ==> notify.requires(()),
        ensures
            released.is_some() == (old(self).parts().1 != 0),
            released.is_none() ==> final(self).parts() == old(self).parts(),
            released.is_some() ==> final(self).parts().0 == old(self).parts().0
                && final(self).parts().1 as int == old(self).parts().1 as int - 1,
            old(self).parts() == (true, 1usize) ==> notify.ensures((), ()),
    {
        if self.release_for_drain()? { notify(); }
        Some(())
    }

    /// Order one synchronous transport poll against sealing this fence.
    pub(super) fn while_open<T, F: FnOnce() -> T>(&self, poll: F) -> (result: Option<T>)
        requires !self.parts().0 ==> poll.requires(()),
        ensures
            self.parts().0 ==> result.is_none(),
            !self.parts().0 ==> (result matches Some(value) && poll.ensures((), value)),
    {
        if self.closing { None } else { Some(poll()) }
    }

    pub(super) fn observe_drain(&self) -> (evidence: Option<DrainObservation>)
        ensures evidence.is_some() == (self.parts() == (true, 0usize)),
    {
        if self.drained() { Some(DrainObservation { _private: () }) } else { None }
    }

    pub(super) fn drained(&self) -> (drained: bool)
        ensures drained == (self.parts().0 && self.parts().1 == 0),
    {
        self.closing && self.active == 0
    }
}

}
