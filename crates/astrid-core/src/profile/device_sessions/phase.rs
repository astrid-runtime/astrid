//! Transitions of one registered challenge or signed connection.

use vstd::hash_set::StringHashSet;
use vstd::prelude::*;

verus! {

/// Invoke the synchronous effect only while its observed session is live.
pub(super) fn poll_live<T, F: FnOnce() -> T>(retired: bool, effect: F) -> (result: Option<T>)
    requires !retired ==> effect.requires(()),
    ensures
        retired ==> result.is_none(),
        !retired ==> (result matches Some(value) && effect.ensures((), value)),
{
    if retired { None } else { Some(effect()) }
}


/// Retain the same read guard that supplied the retirement observation
/// until the synchronous effect has returned.
#[expect(clippy::needless_pass_by_value, reason = "The synchronous poll owns the retirement read guard until return")]
pub(super) fn poll_live_under_guard<Guard, Observe, Effect, T>(
    guard: Guard, observe: Observe, effect: Effect,
) -> (result: Option<T>)
    where Observe: FnOnce(&Guard) -> bool, Effect: FnOnce() -> T,
    requires observe.requires((&guard,)),
        observe.ensures((&guard,), false) ==> effect.requires(()),
    ensures
        result matches Some(value) ==> observe.ensures((&guard,), false) && effect.ensures((), value),
        result.is_none() ==> observe.ensures((&guard,), true),
{
    let retired = observe(&guard);
    poll_live(retired, effect)
}

/// Read retirement from a borrowed view and return that exact view on success.
pub(super) fn retain_live_session<'a,S,G,Borrow,Observe>(
    session:&'a S, borrow:Borrow, observe:Observe,
) -> (out:Option<G>)
    where Borrow:FnOnce(&'a S) -> G, Observe:FnOnce(&G) -> bool,
    requires borrow.requires((session,)),
        forall|guard:G| #[trigger] borrow.ensures((session,),guard) ==> observe.requires((&guard,)),
    ensures
        out matches Some(guard) ==> borrow.ensures((session,),guard) && observe.ensures((&guard,),false),
        out.is_none() ==> exists|guard:G| #[trigger] borrow.ensures((session,),guard) && observe.ensures((&guard,),true),
{
    let guard = borrow(session);
    let retired = observe(&guard);
    poll_live(retired, || -> (out:G) ensures out == guard, { guard })
}

/// Borrow and sample the retirement view from the exact session supplying
/// authority for this poll, and retain the view through the callback.
pub(super) fn poll_live_session<'a, Session, Guard, Borrow, Observe, Effect, T>(
    session: &'a Session, borrow: Borrow, observe: Observe, effect: Effect,
) -> (result: Option<T>)
    where
        Borrow: FnOnce(&'a Session) -> Guard,
        Observe: FnOnce(&Guard) -> bool,
        Effect: FnOnce() -> T,
    requires
        borrow.requires((session,)),
        forall|guard: Guard| #[trigger] borrow.ensures((session,), guard)
            ==> observe.requires((&guard,)),
        forall|guard: Guard| #[trigger] borrow.ensures((session,), guard)
            && observe.ensures((&guard,), false) ==> effect.requires(()),
    ensures
        result matches Some(value) ==> effect.ensures((), value)
            && exists|guard: Guard| #[trigger] borrow.ensures((session,), guard) && observe.ensures((&guard,), false),
        result.is_none() ==> exists|guard: Guard|
            #[trigger] borrow.ensures((session,), guard) && observe.ensures((&guard,), true),
{
    let guard = borrow(session);
    poll_live_under_guard(guard, observe, effect)
}

/// Select one asynchronous poll. A ready retirement observation takes
/// precedence over the work future, which is polled only when retirement waits.
pub(super) fn poll_retirement_first<C, T>(
    context: C,
    retirement_ready: impl FnOnce(C) -> (C, bool),
    poll_work: impl FnOnce(C) -> T,
) -> (out: Option<T>)
    requires retirement_ready.requires((context,)),
        forall|next: C| #[trigger] retirement_ready.ensures((context,),(next,false))
            ==> poll_work.requires((next,)),
    ensures
        out.is_none() ==> exists|next: C|
            #[trigger] retirement_ready.ensures((context,),(next,true)),
        forall|value: T| out == Some(value) ==> exists|next: C|
            #[trigger] retirement_ready.ensures((context,),(next,false))
            && poll_work.ensures((next,),value),
{
    let (context, ready) = retirement_ready(context);
    poll_live(ready, || -> (value:T)
        requires poll_work.requires((context,)),
        ensures poll_work.ensures((context,),value),
    { poll_work(context) })
}

/// Claim this exact connection's drain receipt only before close or retirement.
pub(super) fn poll_deferred_live<T, F: FnOnce() -> T>(
    closed: bool,
    retired: bool,
    claim: F,
) -> (result: Option<T>)
    requires !closed && !retired ==> claim.requires(()),
    ensures
        closed || retired ==> result.is_none(),
        !closed && !retired ==> (result matches Some(value) && claim.ensures((), value)),
{
    poll_live(closed || retired, claim)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RetirementScope {
    Fingerprint,
    Registration(Option<u128>),
}

impl RetirementScope {
    pub(super) open spec fn includes(self, live: Option<u128>) -> bool {
        match self { Self::Fingerprint => true, Self::Registration(expected) => expected == live }
    }

    fn includes_generation(self, live: Option<u128>) -> (included: bool)
        ensures included == self.includes(live),
    {
        match self {
            Self::Fingerprint => true,
            Self::Registration(expected) => match (expected, live) {
                (Some(expected), Some(live)) => expected == live,
                (None, None) => true,
                _ => false,
            },
        }
    }
}

pub(super) enum Phase {
    Challenge(StringHashSet),
    Serving(String, Option<u128>),
}

impl Phase {
    pub(super) closed spec fn excludes(&self, key: Seq<char>) -> bool {
        match self { Self::Challenge(keys) => keys@.contains(key), Self::Serving(..) => false }
    }

    pub(super) closed spec fn bound(&self) -> Option<Seq<char>> {
        match self { Self::Serving(key, _) => Some(key@), Self::Challenge(_) => None }
    }

    pub(super) closed spec fn generation(&self) -> Option<u128> {
        match self { Self::Serving(_, generation) => *generation, Self::Challenge(_) => None }
    }

    pub(super) closed spec fn consistent(&self) -> bool {
        match self { Self::Challenge(keys) => keys.well_formed(), Self::Serving(..) => true }
    }

    pub(super) fn challenge() -> (phase: Self)
        ensures phase.consistent(), phase.bound().is_none(), forall|key: Seq<char>| !phase.excludes(key),
    {
        Self::Challenge(StringHashSet::new())
    }

    pub(super) fn bind(&mut self, key: String, generation: Option<u128>) -> (ok: bool)
        requires old(self).consistent(),
        ensures
            final(self).consistent(),
            ok == (old(self).bound().is_none() && !old(self).excludes(key@)),
            ok ==> final(self).bound() == Some(key@) && final(self).generation() == generation,
            !ok ==> *final(self) == *old(self),
    {
        let Self::Challenge(retired) = self else { return false; };
        if retired.contains(&key) { return false; }
        *self = Self::Serving(key, generation);
        true
    }

    /// Return whether the caller must signal and drain this entry.
    pub(super) fn retire(&mut self, owner: &str, requested: &str, key: &str, scope: RetirementScope) -> (drain: bool)
        requires old(self).consistent(),
        ensures
            final(self).consistent(),
            drain == (owner@ == requested@ && old(self).bound() == Some(key@)
                && scope.includes(old(self).generation())),
            final(self).bound() == old(self).bound(),
            final(self).generation() == old(self).generation(),
            forall|other: Seq<char>| final(self).excludes(other) ==
                (old(self).excludes(other) || (old(self).bound().is_none()
                    && owner@ == requested@ && other == key@)),
    {
        if owner != requested { return false; }
        assert(owner@ =~= requested@);
        match self {
            Self::Challenge(keys) => { keys.insert(key.to_owned()); false }
            Self::Serving(bound, generation) => bound.as_str() == key && scope.includes_generation(*generation),
        }
    }
}

#[derive(Debug)]
pub(super) struct Entry<S> {
    pub(super) owner: String,
    pub(super) phase: Phase,
    pub(super) signal: S,
}

pub(super) enum Binding {
    Missing,
    Retired,
    Bound,
}

/// Bind the registered challenge identified by its channel, preserving every
/// other entry (including concurrent challenges for the same principal).
pub(super) fn bind_registered<S, F: Fn(&S, &S) -> bool>(
    entries: &mut [Entry<S>], challenge: &S, key: String, generation: Option<u128>, same_channel: F,
) -> (result: Binding)
    requires
        forall|j: int| 0 <= j < old(entries).len() ==> old(entries)@[j].phase.consistent(),
        forall|s: &S| #[trigger] same_channel.requires((challenge, s)),
    ensures
        final(entries).len() == old(entries).len(),
        match result {
            Binding::Missing => final(entries)@ == old(entries)@ &&
                forall|j: int| 0 <= j < old(entries).len() ==>
                    same_channel.ensures((challenge, &old(entries)@[j].signal), false),
            Binding::Retired | Binding::Bound => exists|i: int| 0 <= i < old(entries).len()
                && same_channel.ensures((challenge, &old(entries)@[i].signal), true)
                && (forall|j: int| 0 <= j < i ==>
                    same_channel.ensures((challenge, &old(entries)@[j].signal), false))
                && (forall|j: int| 0 <= j < old(entries).len() && j != i ==>
                    final(entries)@[j] == old(entries)@[j])
                && final(entries)@[i].owner == old(entries)@[i].owner
                && final(entries)@[i].signal == old(entries)@[i].signal
                && match result {
                    Binding::Bound => old(entries)@[i].phase.bound().is_none()
                        && !old(entries)@[i].phase.excludes(key@)
                        && final(entries)@[i].phase.bound() == Some(key@)
                        && final(entries)@[i].phase.generation() == generation
                        && final(entries)@[i].phase.consistent(),
                    _ => final(entries)@ == old(entries)@ && (old(entries)@[i].phase.bound().is_some()
                        || old(entries)@[i].phase.excludes(key@)),
                },
        },
{
    let mut i = 0usize;
    while i < entries.len()
        invariant entries@ == old(entries)@, i <= entries.len(),
            forall|j: int| 0 <= j < old(entries).len() ==> old(entries)@[j].phase.consistent(),
            forall|s: &S| #[trigger] same_channel.requires((challenge, s)),
            forall|j: int| 0 <= j < i ==> same_channel.ensures((challenge, &old(entries)@[j].signal), false),
        decreases entries.len() - i,
    {
        if same_channel(challenge, &entries[i].signal) {
            let ghost expected_key = key@;
            if entries[i].phase.bind(key,generation) {
                assert(entries@[i as int].phase.bound() == Some(expected_key));
                return Binding::Bound;
            }
            assert(entries@ =~= old(entries)@);
            return Binding::Retired;
        }
        i = i.saturating_add(1);
    }
    Binding::Missing
}

/// Bind only after sampling the challenge receiver under the registry lock.
pub(super) fn bind_live_registered<S, F: Fn(&S, &S) -> bool>(
    entries: &mut [Entry<S>], retired: bool, challenge: &S, key: String,
    generation: Option<u128>, same_channel: F,
) -> (out: Binding)
    requires
        forall|j: int| 0 <= j < old(entries).len() ==> old(entries)@[j].phase.consistent(),
        forall|s: &S| #[trigger] same_channel.requires((challenge, s)),
    ensures
        final(entries).len() == old(entries).len(),
        retired ==> out == Binding::Retired && final(entries)@ == old(entries)@,
        out is Bound ==> !retired && exists|i: int| 0 <= i < old(entries).len()
            && same_channel.ensures((challenge, &old(entries)@[i].signal), true)
            && final(entries)@[i].signal == old(entries)@[i].signal
            && final(entries)@[i].owner == old(entries)@[i].owner
            && final(entries)@[i].phase.bound() == Some(key@)
            && final(entries)@[i].phase.generation() == generation
            && (forall|j: int| 0 <= j < old(entries).len() && j != i
                ==> final(entries)@[j] == old(entries)@[j]),
        !(out is Bound) ==> final(entries)@ == old(entries)@,
{
    if retired {
        Binding::Retired
    } else {
        bind_registered(entries, challenge, key, generation, same_channel)
    }
}

/// Finish a successful bind with the same receiver the challenge owned.
pub(super) fn finish_bound_channel<Receiver, E, Session, Build>(
    binding: Result<(), E>, receiver: Receiver, build: Build,
) -> (out: Result<Session, (Receiver, E)>)
    where Build: FnOnce(Receiver) -> Session,
    requires binding.is_ok() ==> build.requires((receiver,)),
    ensures match binding {
        Ok(()) => out matches Ok(session) && build.ensures((receiver,), session),
        Err(error) => out == Err((receiver, error)),
    },
{
    match binding {
        Ok(()) => Ok(build(receiver)),
        Err(error) => Err((receiver, error)),
    }
}

/// Select every challenge and serving channel of this principal.
pub(super) fn principal_slots<S>(entries: &[Entry<S>], owner: &str) -> (slots: Vec<usize>)
    ensures
        forall|j: usize| #[trigger] slots@.contains(j) ==
            (j < entries.len() && entries@[j as int].owner@ == owner@),
        slots@.no_duplicates(),
{
    broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
    let mut slots = Vec::new();
    let mut i = 0usize;
    while i < entries.len()
        invariant
            i <= entries.len(),
            forall|j: usize| #[trigger] slots@.contains(j) ==
                (j < i && entries@[j as int].owner@ == owner@),
            slots@.no_duplicates(),
        decreases entries.len() - i,
    {
        assert(!slots@.contains(i));
        let selected = entries[i].owner.as_str() == owner;
        assert(selected == (entries@[i as int].owner@ == owner@));
        let ghost previous = slots@;
        if selected {
            slots.push(i);
            assert forall|a: int, b: int| 0 <= a < b < slots.len() implies slots@[a] != slots@[b] by {
                if b == previous.len() { assert(previous.contains(previous[a])); }
            };
        }
        assert forall|j: usize| #[trigger] slots@.contains(j) ==
            (j <= i && entries@[j as int].owner@ == owner@) by {
            assert(previous.contains(j) == (j < i && entries@[j as int].owner@ == owner@));
            if selected { vstd::seq_lib::lemma_seq_contains_after_push(previous, i, j); }
        }
        i = i.saturating_add(1);
    }
    slots
}

pub(super) open spec fn target<S>(entry: Entry<S>, owner: &str, key: &str, scope: RetirementScope) -> bool {
    entry.owner@ == owner@ && entry.phase.bound() == Some(key@) && scope.includes(entry.phase.generation())
}

pub(super) open spec fn updated<S>(before: Entry<S>, after: Entry<S>, owner: &str, key: &str) -> bool {
    &&& before.owner == after.owner
    &&& before.signal == after.signal
    &&& after.phase.consistent()
    &&& after.phase.bound() == before.phase.bound()
    &&& after.phase.generation() == before.phase.generation()
    &&& forall|other: Seq<char>| after.phase.excludes(other) ==
        (before.phase.excludes(other) || (before.phase.bound().is_none() &&
            before.owner@ == owner@ && other == key@))
}

/// Update every outstanding challenge and collect precisely the serving
/// slots whose channels the caller must signal and await under this snapshot.
pub(super) fn retire_entries<S>(entries: &mut [Entry<S>], owner: &str, key: &str, scope: RetirementScope)
    -> (drains: Vec<usize>)
    requires forall|j: int| 0 <= j < old(entries).len() ==> old(entries)@[j].phase.consistent(),
    ensures
        final(entries).len() == old(entries).len(),
        forall|j: int| 0 <= j < old(entries).len() ==>
            updated(old(entries)@[j], final(entries)@[j], owner, key),
        forall|j: usize| #[trigger] drains@.contains(j) ==
            (j < old(entries).len() && target(old(entries)@[j as int], owner, key, scope)),
        drains@.no_duplicates(),
{
    broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
    let mut drains = Vec::new();
    let mut i = 0usize;
    while i < entries.len()
        invariant
            i <= entries.len() == old(entries).len(),
            forall|j: int| i <= j < entries.len() ==> entries@[j] == old(entries)@[j],
            forall|j: int| 0 <= j < old(entries).len() ==> old(entries)@[j].phase.consistent(),
            forall|j: int| 0 <= j < i ==> updated(old(entries)@[j], entries@[j], owner, key),
            forall|j: usize| #[trigger] drains@.contains(j) ==
                (j < i && target(old(entries)@[j as int], owner, key, scope)),
            drains@.no_duplicates(),
        decreases entries.len() - i,
    {
        assert(!drains@.contains(i));
        let entry = &mut entries[i];
        let drain = entry.phase.retire(entry.owner.as_str(), owner, key, scope);
        assert(drain == target(old(entries)@[i as int], owner, key, scope));
        let ghost previous = drains@;
        if drain {
            drains.push(i);
            assert forall|a: int, b: int| 0 <= a < b < drains.len() implies drains@[a] != drains@[b] by {
                if b == previous.len() { assert(previous.contains(previous[a])); }
            };
        }
        assert forall|j: usize| #[trigger] drains@.contains(j) ==
            (j <= i && target(old(entries)@[j as int], owner, key, scope)) by {
            assert(previous.contains(j) == (j < i && target(old(entries)@[j as int], owner, key, scope)));
            if drain { vstd::seq_lib::lemma_seq_contains_after_push(previous, i, j); }
        }
        i = i.saturating_add(1);
    }
    drains
}

/// Capture channel handles while the registry is still locked. The returned
/// vector can be drained after the lock has been released.
pub(super) fn retire_and_capture<'a, S, T, F: Fn(&S) -> T>(
    entries: &mut [Entry<S>], owner: &'a str, key: &'a str, scope: RetirementScope, capture: F,
) -> (batch: DrainBatch<'a, T>)
    requires
        forall|j: int| 0 <= j < old(entries).len() ==> old(entries)@[j].phase.consistent(),
        forall|s: &S| #[trigger] capture.requires((s,)),
    ensures
        final(entries).len() == old(entries).len(),
        forall|j: int| 0 <= j < old(entries).len() ==>
            updated(old(entries)@[j], final(entries)@[j], owner, key),
        batch.identity() == (owner, key),
        batch.scope() == scope,
        exists|slots: Seq<usize>| slots.len() == batch.handles().len() && slots.no_duplicates()
            && (forall|j: usize| #[trigger] slots.contains(j) ==
                (j < old(entries).len() && target(old(entries)@[j as int], owner, key, scope)))
            && (forall|k: int| 0 <= k < slots.len() ==>
                capture.ensures((&old(entries)@[slots[k] as int].signal,), batch.handles()[k])),
{
    let slots = retire_entries(entries, owner, key, scope);
    let mut signals = Vec::with_capacity(slots.len());
    let mut i = 0usize;
    while i < slots.len()
        invariant
            i == signals.len() <= slots.len(),
            forall|j: usize| #[trigger] slots@.contains(j) ==
                (j < old(entries).len() && target(old(entries)@[j as int], owner, key, scope)),
            entries.len() == old(entries).len(),
            forall|j: int| 0 <= j < entries.len() ==>
                updated(old(entries)@[j], entries@[j], owner, key),
            forall|s: &S| #[trigger] capture.requires((s,)),
            forall|k: int| 0 <= k < i ==>
                capture.ensures((&old(entries)@[slots@[k] as int].signal,), signals@[k]),
        decreases slots.len() - i,
    {
        let slot = slots[i];
        assert(slots@.contains(slot));
        signals.push(capture(&entries[slot].signal));
        i = i.saturating_add(1);
    }
    assert(slots@.no_duplicates());
    DrainBatch { owner, key, scope, signals }
}

}

impl std::fmt::Debug for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Challenge(_) => f.write_str("Challenge"),
            Self::Serving(key, generation) => f
                .debug_tuple("Serving")
                .field(key)
                .field(generation)
                .finish(),
        }
    }
}

verus! {

/// The registry snapshot and the exact operation that selected its channels.
pub(super) struct DrainBatch<'a, S> {
    owner: &'a str,
    key: &'a str,
    scope: RetirementScope,
    signals: Vec<S>,
}

/// Evidence that the native device registry observed all selected channels closed.
#[derive(Debug)]
pub struct DeviceRetirement<'a> {
    owner: &'a str,
    key: &'a str,
    scope: RetirementScope,
}

impl<'a> DeviceRetirement<'a> {
    pub(super) closed spec fn scope(&self) -> RetirementScope { self.scope }

    pub closed spec fn identity(&self) -> (&'a str, &'a str) { (self.owner, self.key) }

    /// Principal whose device sessions were retired.
    #[must_use]
    pub fn principal(&self) -> (owner: &'a str)
        ensures owner == self.identity().0,
    { self.owner }

    /// Registered key whose device sessions were retired.
    #[must_use]
    pub fn key_id(&self) -> (key: &'a str)
        ensures key == self.identity().1,
    { self.key }

    pub closed spec fn covers_registration(&self, generation: Option<u128>) -> bool {
        self.scope == RetirementScope::Registration(generation)
    }

    /// Check the owner, key and exact registration covered by the drain.
    #[must_use]
    pub fn certifies_subject(&self, owner: &str, key: &str, generation: Option<u128>)
        -> (certified: bool)
        ensures certified == (owner@ == self.identity().0@ && key@ == self.identity().1@
            && self.covers_registration(generation)),
    {
        self.owner == owner && self.key == key && self.certifies_generation(generation)
    }

    /// Check that the receipt certifies this exact registration, including legacy rows.
    #[must_use]
    pub(super) fn certifies_generation(&self, generation: Option<u128>) -> (certified: bool)
        ensures certified == (self.scope() == RetirementScope::Registration(generation)),
        certified == self.covers_registration(generation),
    {
        match self.scope {
            RetirementScope::Fingerprint => false,
            scope @ RetirementScope::Registration(_) => scope.includes_generation(generation),
        }
    }
}

/// The last receiver, including a receiver retained for queued work, must
/// be gone before a retirement batch can certify this channel.
pub(super) fn receivers_drained(count: usize) -> (drained: bool)
    ensures drained == (count == 0),
{
    count == 0
}

impl<'a, S> DrainBatch<'a, S> {
    pub(super) closed spec fn identity(&self) -> (&'a str, &'a str) { (self.owner, self.key) }

    pub(super) closed spec fn scope(&self) -> RetirementScope { self.scope }

    pub(super) closed spec fn handles(&self) -> Seq<S> { self.signals@ }

    pub(super) fn signals(&self) -> (signals: &[S])
        ensures signals@ == self.handles(),
    { self.signals.as_slice() }

    /// A completed wait alone cannot mint a receipt. Observe closure on
    /// every selected channel before releasing either response identifier.
    pub(super) fn certify<F: Fn(&S) -> bool>(self, closed: F) -> (receipt: Option<DeviceRetirement<'a>>)
        requires forall|s: &S| #[trigger] closed.requires((s,)),
        ensures
            receipt matches Some(r) ==> r.identity() == self.identity() && r.scope() == self.scope(),
            receipt.is_some() ==> forall|j: int| 0 <= j < self.handles().len() ==>
                closed.ensures((&self.handles()[j],), true),
            receipt.is_none() ==> exists|j: int| 0 <= j < self.handles().len() &&
                closed.ensures((&self.handles()[j],), false),
    {
        let mut confirmed = 0usize;
        while confirmed < self.signals.len()
            invariant
                confirmed <= self.signals.len(),
                forall|s: &S| #[trigger] closed.requires((s,)),
                forall|j: int| 0 <= j < confirmed ==> closed.ensures((&self.handles()[j],), true),
            decreases self.signals.len() - confirmed,
        {
            let signal = &self.signals[confirmed];
            if !closed(signal) {
                assert(closed.ensures((&self.handles()[confirmed as int],), false));
                return None;
            }
            confirmed = confirmed.saturating_add(1);
        }
        Some(DeviceRetirement { owner: self.owner, key: self.key, scope: self.scope })
    }
}

}
