//! TCP quota accounting and admission from the listener’s pending slot.
use vstd::prelude::*;

verus! {
pub(super) fn reserve(count: usize, limit: usize) -> (next: Option<usize>)
    ensures if count < limit {
        next matches Some(n) && n as int == count as int + 1 && n <= limit
    } else { next.is_none() },
{
    if count < limit { Some(count + 1) } else { None }
}

/// A dropped reservation returns both of its charges before disposing of the socket.
pub(super) fn take_pending_for_release<S, R, Release>(
    slot: &mut Option<S>, release: Release,
) -> (taken: Option<(S, R)>)
    where Release: FnOnce() -> R,
    requires old(slot).is_some() ==> release.requires(()),
    ensures final(slot).is_none(),
        match *old(slot) {
            None => taken.is_none(),
            Some(accepted) => taken matches Some((socket, receipt))
                && socket == accepted && release.ensures((), receipt),
        },
{
    let accepted = slot.take()?;
    Some((accepted, release()))
}

pub(super) fn release_count(count: usize) -> (next: Option<usize>)
    ensures next == if count == 0 { None } else { Some((count - 1) as usize) },
{
    count.checked_sub(1)
}

pub(super) enum TcpAcceptAdmission<T> {
    Reserved(T),
    Fresh,
    Full,
}

pub(super) fn admit<T, F: FnOnce() -> usize>(slot: &mut Option<T>, limit: usize, occupancy: F)
    -> (admission: TcpAcceptAdmission<T>)
    requires occupancy.requires(()),
    ensures
        final(slot).is_none(),
        match admission {
            TcpAcceptAdmission::Reserved(value) => *old(slot) == Some(value),
            TcpAcceptAdmission::Fresh => old(slot).is_none()
                && exists|n: usize| #[trigger] occupancy.ensures((), n) && n < limit,
            TcpAcceptAdmission::Full => old(slot).is_none()
                && exists|n: usize| #[trigger] occupancy.ensures((), n) && n >= limit,
        },
{
    if let Some(connection) = slot.take() {
        TcpAcceptAdmission::Reserved(connection)
    } else if occupancy() >= limit {
        TcpAcceptAdmission::Full
    } else {
        TcpAcceptAdmission::Fresh
    }
}

pub(super) enum StreamCharge { Reserved, Fresh }
pub(super) enum RegisterError<E> { Quota, Table(E) }

#[cfg(verus_keep_ghost)]
pub(super) ghost enum Event<S,H,E> {
    Claim, Reserve(bool), Publish(S,Result<H,E>), Release,
}

pub(super) trait StreamTable<S,H,E> {
    spec fn events(&self) -> Seq<Event<S,H,E>>;
    fn claim(&mut self)
        ensures final(self).events() == old(self).events().push(Event::Claim);
    fn reserve(&mut self) -> (ok: bool)
        ensures final(self).events() == old(self).events().push(Event::Reserve(ok));
    fn publish(&mut self, socket: S) -> (r: Result<H,E>)
        ensures final(self).events() == old(self).events().push(Event::Publish(socket,r));
    fn release(&mut self)
        ensures final(self).events() == old(self).events().push(Event::Release);
}

pub(super) fn register<S,H,E,B:StreamTable<S,H,E>>(table: &mut B, socket: S, charge: StreamCharge)
    -> (out: Result<H, RegisterError<E>>)
    ensures ({
        let before = old(table).events();
        let charged = before.push(match charge {
            StreamCharge::Reserved => Event::Claim, StreamCharge::Fresh => Event::Reserve(true),
        });
        final(table).events() == match out {
            Ok(handle) => charged.push(Event::Publish(socket,Ok(handle))),
            Err(RegisterError::Table(e)) => charged.push(Event::Publish(socket,Err(e))).push(Event::Release),
            Err(RegisterError::Quota) => before.push(Event::Reserve(false)),
        }
        && (out matches Err(RegisterError::Quota) ==> charge is Fresh)
    }),
{
    match charge {
        StreamCharge::Reserved => table.claim(),
        StreamCharge::Fresh => if !table.reserve() { return Err(RegisterError::Quota); },
    }
    match table.publish(socket) {
        Ok(handle) => Ok(handle),
        Err(error) => { table.release(); Err(RegisterError::Table(error)) },
    }
}
/// Both the published caller and the watcher owner must remain admitted.
pub(super) fn admit_readiness<Retired: FnOnce() -> bool>(
    caller_matches: bool, device_admitted: bool, retired: Retired,
) -> (allowed: bool)
    requires caller_matches && device_admitted ==> retired.requires(()),
    ensures
        (!caller_matches || !device_admitted) ==> !allowed,
        caller_matches && device_admitted ==> retired.ensures((), !allowed),
{
    caller_matches && device_admitted && !retired()
}

/// The watcher may lock only the pending slot that accompanies its live listener.
pub(super) fn live_watcher<L,P,Listener:FnOnce()->Option<L>,Pending:FnOnce()->Option<P>>(
    listener:Listener,pending:Pending,
) -> (out:Option<(L,P)>)
    requires listener.requires(()),
        (exists|l:L| #[trigger] listener.ensures((),Some(l))) ==> pending.requires(()),
    ensures match out {
        Some((l,p))=>listener.ensures((),Some(l)) && pending.ensures((),Some(p)),
        None=>listener.ensures((),None) ||
            (exists|l:L| #[trigger] listener.ensures((),Some(l)) && pending.ensures((),None)),
    },
{
    let listener=listener()?;
    let pending=pending()?;
    Some((listener,pending))
}

/// Decide whether the admitted watcher needs a fresh native accept.
pub(super) enum ReadinessStart { Refused, Reserved, Accept }

pub(super) fn readiness_start(admitted:bool,reserved:bool) -> (out:ReadinessStart)
    ensures (out is Refused)==!admitted,
        (out is Reserved)==(admitted && reserved),
        (out is Accept)==(admitted && !reserved),
{
    if !admitted {ReadinessStart::Refused}
    else if reserved {ReadinessStart::Reserved}
    else {ReadinessStart::Accept}
}

/// An accepted socket and peer stay together until reservation or refusal.
pub(super) enum ReadinessAccept<S, P> {
    Stream(S, P),
    Stop { peer: Option<P> },
}

pub(super) fn finish_readiness_accept<S, P, E, Admit, Refuse>(
    accepted: Result<(S, P), E>, cancelled: bool, admit: Admit, refuse: Refuse,
) -> (outcome: ReadinessAccept<S, P>)
    where Admit: FnOnce() -> bool, Refuse: FnOnce(S),
    requires accepted.is_ok() && !cancelled ==> admit.requires(()),
        (cancelled || admit.ensures((), false))
            ==> (accepted matches Ok((stream, _)) ==> refuse.requires((stream,))),
    ensures match accepted {
        Err(_) => outcome == ReadinessAccept::Stop { peer: None },
        Ok((stream, peer)) => match outcome {
            ReadinessAccept::Stream(out_stream, out_peer) => !cancelled
                && admit.ensures((), true) && out_stream == stream && out_peer == peer,
            ReadinessAccept::Stop { peer: observed } => observed == Some(peer)
                && (cancelled || admit.ensures((), false)) && refuse.ensures((stream,), ()),
        },
    },
{
    let Ok((stream, peer)) = accepted else {
        return ReadinessAccept::Stop { peer: None };
    };
    if cancelled || !admit() {
        refuse(stream);
        ReadinessAccept::Stop { peer: Some(peer) }
    } else {
        ReadinessAccept::Stream(stream, peer)
    }
}

/// Use the quota decision to audit and publish the same accepted connection.
pub(super) fn reserve_readiness<S, Charge, Audit>(
    accepted: S, update: Result<usize, usize>, charge: Charge, audit: Audit,
) -> (reserved: Option<S>)
    where Charge: FnOnce(), Audit: FnOnce(&S, bool),
    requires update.is_ok() ==> charge.requires(()),
        (update.is_err() || charge.ensures((), ())) ==> audit.requires((&accepted, update.is_ok())),
    ensures
        reserved == if update.is_ok() { Some(accepted) } else { None },
        update.is_ok() ==> charge.ensures((), ()),
        audit.ensures((&accepted, update.is_ok()), ()),
{
    let quota = update.is_ok();
    if quota {
        charge();
    }
    audit(&accepted, quota);
    if quota { Some(accepted) } else { None }
}

/// Refuse an accepted connection before handing it to stream registration.
pub(super) fn authorize_tcp_delivery<S, D, E, Refuse>(
    accepted: S, rechecked: Result<D, E>, refuse: Refuse,
) -> (delivery: Result<(S, D), E>)
    where Refuse: FnOnce(S),
    requires rechecked.is_err() ==> refuse.requires((accepted,)),
    ensures match rechecked {
        Ok(admitted) => delivery == Ok((accepted, admitted)),
        Err(error) => delivery == Err(error) && refuse.ensures((accepted,), ()),
    },
{
    match rechecked {
        Ok(admitted) => Ok((accepted, admitted)),
        Err(error) => {
            refuse(accepted);
            Err(error)
        }
    }
}

/// Resolve the selected listener and retain its admission through publication.
pub(super) fn subscribe_listener<T,L,G,C,E,Lookup,Admit,Publish>(
    table:T, requested:u32, lookup:Lookup, admit:Admit, publish:Publish,
) -> (out:Result<C,E>)
    where Lookup:FnOnce(&T,u32)->Result<L,E>,Admit:FnOnce(&T,&L)->Result<G,E>,
        Publish:FnOnce(T,L,&G)->Result<C,E>,
    requires lookup.requires((&table,requested)),
        forall|listener:&L| #[trigger] lookup.ensures((&table,requested),Ok(*listener))
            ==> admit.requires((&table,listener)),
        forall|listener:L,guard:&G| lookup.ensures((&table,requested),Ok(listener))
            && admit.ensures((&table,&listener),Ok(*guard)) ==> #[trigger] publish.requires((table,listener,guard)),
    ensures
        (out matches Err(error) && lookup.ensures((&table,requested),Err(error))) ||
        exists|listener:L| #[trigger] lookup.ensures((&table,requested),Ok(listener)) && (
            (out matches Err(error) && admit.ensures((&table,&listener),Err(error))) ||
            exists|guard:G| #[trigger] admit.ensures((&table,&listener),Ok(guard))
                && publish.ensures((table,listener,&guard),out)
        ),
{
    let listener=lookup(&table,requested)?;
    let guard=admit(&table,&listener)?;
    publish(table,listener,&guard)
}

/// A readiness watcher is published only through a child of that exact entry.
pub(super) trait ReadinessTable<W, P, C, E> {
    spec fn readiness_events(&self) -> Seq<ReadinessEvent<W, P, C, E>>;
    fn insert_watcher(&mut self, watcher: W) -> (result: Result<P, E>)
        ensures final(self).readiness_events()
            == old(self).readiness_events().push(ReadinessEvent::Insert(watcher, result));
    fn subscribe_watcher(&mut self, parent: P) -> (result: Result<C, E>)
        ensures final(self).readiness_events()
            == old(self).readiness_events().push(ReadinessEvent::Subscribe(parent, result));
    fn discard_watcher(&mut self, parent: P)
        ensures final(self).readiness_events()
            == old(self).readiness_events().push(ReadinessEvent::Discard(parent));
}

#[cfg(verus_keep_ghost)]
pub(super) ghost enum ReadinessEvent<W, P, C, E> {
    Insert(W, Result<P, E>),
    Subscribe(P, Result<C, E>),
    Discard(P),
}

pub(super) fn register_readiness<W, P: Copy, C, E, B: ReadinessTable<W, P, C, E>>(
    table: &mut B, watcher: W,
) -> (outcome: Result<C, E>)
    ensures ({
        let before = old(table).readiness_events();
        let after = final(table).readiness_events();
        ||| outcome matches Err(error) && after == before.push(ReadinessEvent::Insert(watcher, Err(error)))
        ||| exists|parent: P| after == #[trigger] before.push(ReadinessEvent::Insert(watcher, Ok(parent)))
            .push(ReadinessEvent::Subscribe(parent, outcome))
            + if outcome.is_err() { seq![ReadinessEvent::Discard(parent)] } else { Seq::empty() }
    }),
{
    let parent = table.insert_watcher(watcher)?;
    let outcome = table.subscribe_watcher(parent);
    if outcome.is_err() {
        table.discard_watcher(parent);
    }
    outcome
}


}
