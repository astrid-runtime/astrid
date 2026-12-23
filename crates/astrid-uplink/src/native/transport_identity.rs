//! Match the immutable principal incarnation carried by a native connection.

use vstd::prelude::*;

verus! {

/// Hand off the accepted stream and its admission permit with the serving runtime.
pub(super) fn handoff_connection<R, S, P, H, Start>(
    runtime: R, stream: S, permit: P, start: Start,
) -> (out: H)
    where Start: FnOnce(R, S, P) -> H,
    requires start.requires((runtime, stream, permit)),
    ensures start.ensures((runtime, stream, permit), out),
{
    start(runtime, stream, permit)
}

/// Start serving with the stream, identity and session from the handshake.
pub(super) fn serve_with_session<'a, S, I, D, P, R, Serve>(
    stream: S, identity: I, session: Option<&'a D>, permit: P, serve: Serve,
) -> (out: R)
    where Serve: FnOnce(S, P, I, Option<&'a D>) -> R,
    requires serve.requires((stream, permit, identity, session)),
    ensures serve.ensures((stream, permit, identity, session), out),
{
    serve(stream, permit, identity, session)
}

/// Select the reply owner appropriate to the admitted request.
pub(super) fn ingress_request_owner<O: Copy>(
    connection: O, human_reply: Option<O>, chat_input: bool, turn: impl FnOnce() -> Option<O>,
) -> (owner: O)
    requires human_reply.is_none() && chat_input ==> turn.requires(()),
    ensures match human_reply {
        Some(reply) => owner == reply,
        None if !chat_input => owner == connection,
        None => exists|active: Option<O>| #[trigger] turn.ensures((), active)
            && owner == active.unwrap_or(connection),
    },
{
    if let Some(reply) = human_reply { reply }
    else if chat_input { turn().unwrap_or(connection) }
    else { connection }
}

/// Associate the client request with the provenance selected by the host.
pub(super) fn bind_ingress<'a, Request, Session, Provenance, Stamp>(
    request: Request, session: &'a Session, stamp: Stamp,
) -> (out: (Request, Provenance))
    where Stamp: FnOnce(&'a Session) -> Provenance,
    requires stamp.requires((session,)),
    ensures out.0 == request, stamp.ensures((session,), out.1),
{
    (request, stamp(session))
}

/// Host-selected authority fields shared by the native envelope and proof.
pub(super) struct IngressAuthority<'a,U,K,G> {
    pub(super) alias: &'a str,
    pub(super) uid: Option<U>,
    pub(super) key: Option<K>,
    pub(super) generation: Option<G>,
}

pub(super) fn ingress_authority<U,K,G>(
    alias: &str, uid: Option<U>, key: Option<K>, generation: Option<G>,
) -> (out: IngressAuthority<'_,U,K,G>)
    ensures out.alias == alias, out.uid == uid, out.key == key, out.generation == generation,
{
    IngressAuthority { alias, uid, key, generation }
}

/// Overwrite the authority fields of the envelope selected for publication.
pub(super) fn stamp_ingress<U,K,G>(
    authority: IngressAuthority<'_,U,K,G>,
    principal: &mut Option<String>, uid: &mut Option<U>,
    key: &mut Option<K>, generation: &mut Option<G>,
)
    ensures
        *final(principal) matches Some(alias) && alias@ == authority.alias@,
        *final(uid) == authority.uid, *final(key) == authority.key,
        *final(generation) == authority.generation,
{
    *principal = Some(authority.alias.to_owned());
    *uid = authority.uid;
    *key = authority.key;
    *generation = authority.generation;
}

/// An absent session is admissible only when no device identity was stamped.
pub(super) fn admit_ingress_device<S,E,Matches>(
    unstamped:bool, session:Option<S>, matches:Matches, denied:E,
) -> (out:Result<Option<S>,E>)
    where Matches:FnOnce(&S) -> bool,
    requires session matches Some(selected) ==> matches.requires((&selected,)),
    ensures match session {
        Some(selected) => matches.ensures((&selected,),out.is_ok())
            && (out.is_ok() ==> out == Ok(Some(selected)))
            && (out.is_err() ==> out == Err(denied)),
        None => out == if unstamped { Ok(None) } else { Err(denied) },
    },
{
    match session {
        Some(selected) => {
            if matches(&selected) { Ok(Some(selected)) } else { Err(denied) }
        }
        None => if unstamped { Ok(None) } else { Err(denied) },
    }
}

/// Acquire authority at commit time. An unstamped session needs no device guard.
#[expect(clippy::option_option, reason = "distinguish a refused commit from an unstamped connection")]
pub(super) fn ingress_commit_guard<S,G,Hold>(
    session:Option<S>, hold:Hold,
) -> (out:Option<Option<G>>)
    where Hold:FnOnce(S) -> Option<G>,
    requires session matches Some(selected) ==> hold.requires((selected,)),
    ensures match session {
        Some(selected) => (out matches Some(guard) && guard.is_some() && hold.ensures((selected,),guard))
            || (out.is_none() && hold.ensures((selected,),None)),
        None => out == Some(None),
    },
{
    match session {
        Some(selected) => {
            let guard = hold(selected)?;
            Some(Some(guard))
        }
        None => Some(None),
    }
}

pub(super) fn same_uid(expected: &[u8; 32], observed: Option<&[u8; 32]>) -> (matches: bool)
    ensures matches == (observed matches Some(uid) && uid@ == expected@),
{
    let Some(uid) = observed else { return false; };
    if uid.as_slice() != expected.as_slice() { return false; }
    assert(uid@ =~= expected@);
    true
}

/// Match the optional immutable owner on both sides of a queue binding.
pub(super) fn same_captured_uid(left: Option<&[u8; 32]>, right: Option<&[u8; 32]>) -> (matches: bool)
    ensures matches == match left {
        Some(uid) => right matches Some(peer) && peer@ == uid@,
        None => right.is_none(),
    },
{
    match left {
        Some(uid) => same_uid(uid, right),
        None => right.is_none(),
    }
}

/// Admit a connection observation and optional reply address together.
pub(super) fn allows(
    captured: Option<&[u8; 32]>,
    live: Option<&[u8; 32]>,
    reply: Option<&[u8; 32]>,
    must_capture: bool,
) -> (allowed: bool)
    ensures allowed == match captured {
        Some(uid) => (live matches Some(current) && current@ == uid@)
            && (match reply { Some(target) => target@ == uid@, None => true }),
        None => !must_capture && reply.is_none(),
    },
{
    let Some(uid) = captured else { return !must_capture && reply.is_none(); };
    if !same_uid(uid, live) { return false; }
    match reply {
        Some(target) => same_uid(target, Some(uid)),
        None => true,
    }
}

/// Match the complete signed target to the session that gates this poll.
pub(super) fn matches_session(
    principal: &str,
    fingerprint: Option<&str>,
    captured: Option<u128>,
    session_principal: &str,
    session_fingerprint: &str,
    session_registration: Option<u128>,
) -> (matches: bool)
    ensures matches == (principal@ == session_principal@
        && (fingerprint matches Some(key) && key@ == session_fingerprint@)
        && captured == session_registration),
{
    principal == session_principal
        && match fingerprint { Some(key) => key == session_fingerprint, None => false }
        && captured == session_registration
}

/// Match the session metadata and retain the very same object for polling.
pub(super) fn bind_socket_session<'a, Session, Inspect>(
    principal: &str, fingerprint: Option<&str>, registration: Option<u128>,
    session: &'a Session, inspect: Inspect,
) -> (out: Option<&'a Session>)
    where Inspect: FnOnce(&'a Session) -> (&'a str, &'a str, Option<u128>),
    requires inspect.requires((session,)),
    ensures out matches Some(selected) ==> selected == session
        && exists|name: &'a str, key: &'a str, generation: Option<u128>|
            #[trigger] inspect.ensures((session,), (name, key, generation))
            && name@ == principal@ && (fingerprint matches Some(expected) && expected@ == key@)
            && generation == registration,
{
    let (name, key, generation) = inspect(session);
    if matches_session(principal, fingerprint, registration, name, key, generation) {
        Some(session)
    } else {
        None
    }
}

/// Delay only an untouched poll on its first profile contention.
pub(super) fn retry_profile_contention(contended: bool, untouched: bool, retrying: bool) -> (retry: bool)
    ensures retry == (contended && untouched && !retrying),
{
    contended && untouched && !retrying
}

/// Whether a hosted write scope could be sampled for this poll.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WriteScopeOutcome {
    /// The scope check finished. The callback may have been denied.
    Checked,
    /// The exact profile view was temporarily contended and the callback was not run.
    ProfileContended,
}

pub(super) enum ScopedPoll<T> {
    Effect(T),
    RetryProfile,
    Refused,
}

/// Poll an armed profile delay before taking any new scope observation.
pub(super) fn poll_profile_retry_delay<D, Ready>(
    delay: &mut Option<D>, ready: Ready,
) -> (out: Option<bool>)
    where Ready: FnOnce(D) -> (D, bool),
    requires forall|timer: D| *old(delay) == Some(timer) ==> ready.requires((timer,)),
    ensures
        old(delay).is_none() ==> out == Some(false) && final(delay).is_none(),
        old(delay).is_some() ==> out != Some(false),
        out.is_some() ==> final(delay).is_none(),
        out.is_none() ==> exists|before: D, after: D|
            *old(delay) == Some(before) && *final(delay) == Some(after)
                && #[trigger] ready.ensures((before,), (after, false)),
        out == Some(true) ==> exists|before: D, after: D|
            *old(delay) == Some(before) && #[trigger] ready.ensures((before,), (after, true)),
{
    let Some(timer) = delay.take() else {
        return Some(false);
    };
    let (timer, elapsed) = ready(timer);
    if elapsed {
        Some(true)
    } else {
        *delay = Some(timer);
        None
    }
}

/// Translate the scoped poll into the caller's output without interpreting
/// a backend result as a scheduler retry or an authority refusal.
pub(super) fn publish_scoped_poll<T, Retry, Refuse>(
    decision: ScopedPoll<T>, retry: Retry, refuse: Refuse,
) -> (out: T)
    where Retry: FnOnce() -> T, Refuse: FnOnce() -> T,
    requires decision is RetryProfile ==> retry.requires(()),
        decision is Refused ==> refuse.requires(()),
    ensures match decision {
        ScopedPoll::Effect(result) => out == result,
        ScopedPoll::RetryProfile => retry.ensures((), out),
        ScopedPoll::Refused => refuse.ensures((), out),
    },
{
    match decision {
        ScopedPoll::Effect(result) => result,
        ScopedPoll::RetryProfile => retry(),
        ScopedPoll::Refused => refuse(),
    }
}

/// Keep the backend result separate from a scheduler retry or an authority refusal.
pub(super) fn finish_scoped_poll<T>(
    contended: bool, untouched: bool, retrying: bool, outcome: Option<T>,
) -> (pending: ScopedPoll<T>)
    requires untouched ==> outcome.is_none(),
    ensures match pending {
        ScopedPoll::Effect(result) => outcome == Some(result) && !untouched,
        ScopedPoll::RetryProfile => contended && untouched && !retrying,
        ScopedPoll::Refused => outcome.is_none() && !(contended && untouched && !retrying),
    },
{
    if retry_profile_contention(contended, untouched, retrying) {
        ScopedPoll::RetryProfile
    } else {
        match outcome {
            Some(result) => ScopedPoll::Effect(result),
            None => ScopedPoll::Refused,
        }
    }
}

/// Consume the pending effect so a scope cannot poll it twice.
pub(super) fn take_poll<F>(operation: &mut Option<F>) -> (claimed: Option<F>)
    ensures claimed == *old(operation), final(operation).is_none(),
{
    operation.take()
}

/// Hand one pending socket poll to the device guard. Later visits leave its
/// first outcome intact, including a refusal from a retired device.
pub(super) fn poll_once_under_device_guard<F, T, Guard>(
    operation: &mut Option<F>, outcome: &mut Option<T>, guard: Guard,
)
    where Guard: FnOnce(F) -> Option<T>,
    requires forall|poll: F| *old(operation) == Some(poll) ==> guard.requires((poll,)),
    ensures
        final(operation).is_none(),
        old(operation).is_none() ==> *final(outcome) == *old(outcome),
        forall|poll: F| *old(operation) == Some(poll)
            ==> guard.ensures((poll,), *final(outcome)),
{
    if let Some(poll) = take_poll(operation) {
        *outcome = guard(poll);
    }
}

/// Submit one connection's captured binding and poll to its host scope.
pub(super) fn request_bound_socket_poll<'a, Principal, Uid, Stamp, Poll, Scope, Output>(
    principal: &'a Principal, uid: Uid, stamp: Stamp, poll: Poll, scope: Scope,
) -> (out: Output)
    where Scope: FnOnce(&'a Principal, Uid, Stamp, Poll) -> Output,
    requires scope.requires((principal, uid, stamp, poll)),
    ensures scope.ensures((principal, uid, stamp, poll), out),
{
    scope(principal, uid, stamp, poll)
}

/// Invoke one backend write with the same slice offered to the scoped writer.
pub(super) fn write_offered_socket_slice<'a, T, Write>(
    offered: &'a [u8], write: Write,
) -> (out: T)
    where Write: FnOnce(&'a [u8]) -> T,
    requires write.requires((offered,)),
    ensures write.ensures((offered,), out),
{
    write(offered)
}

/// The live writer retains one pending callback and the result of its first visit.
pub(super) struct BoundSocketPoll<F, T> {
    operation: Option<F>,
    outcome: Option<T>,
}

impl<F, T> BoundSocketPoll<F, T> {
    pub(super) closed spec fn unclaimed(&self) -> Option<F> { self.operation }
    pub(super) closed spec fn observation(&self) -> Option<T> { self.outcome }

    pub(super) fn new(operation: F) -> (state: Self)
        ensures state.unclaimed() == Some(operation), state.observation().is_none(),
    {
        Self { operation: Some(operation), outcome: None }
    }

    pub(super) fn visit<Guard>(&mut self, guard: Guard)
        where Guard: FnOnce(F) -> Option<T>,
        requires forall|poll: F| old(self).unclaimed() == Some(poll) ==> guard.requires((poll,)),
        ensures
            final(self).unclaimed().is_none(),
            old(self).unclaimed().is_none() ==> final(self).observation() == old(self).observation(),
            forall|poll: F| old(self).unclaimed() == Some(poll)
                ==> guard.ensures((poll,), final(self).observation()),
    {
        poll_once_under_device_guard(&mut self.operation, &mut self.outcome, guard);
    }

    pub(super) fn finish(self, contended: bool, retrying: bool) -> (out: (bool, ScopedPoll<T>))
        requires self.unclaimed().is_some() ==> self.observation().is_none(),
        ensures
            out.0 == self.unclaimed().is_some(),
            match out.1 {
                ScopedPoll::Effect(result) => self.observation() == Some(result) && !out.0,
                ScopedPoll::RetryProfile => contended && out.0 && !retrying,
                ScopedPoll::Refused => self.observation().is_none() && !(contended && out.0 && !retrying),
            },
    {
        let untouched = self.operation.is_some();
        (untouched, finish_scoped_poll(contended, untouched, retrying, self.outcome))
    }
}

}
