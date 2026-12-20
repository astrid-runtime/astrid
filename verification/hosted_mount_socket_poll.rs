//! Mount socket outcomes at the kernel scope and device session boundary.
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;

use crate::native_profile_handoff::GatewayResponseAuthorization;
use crate::native_transport_identity::WriteScopeOutcome;
#[path = "../crates/astrid-daemon/src/native_scope_outcome.rs"]
mod native_scope_outcome;

verus! {

// Classify one observed kernel-scope invocation and the device guard's
// outcome using the same decision as the live native writer.
pub(crate) fn finish_mount_socket_observation<T, Poll>(
    scope: Result<bool, crate::native_profile_handoff::GatewayResponseAuthorization>,
    device_retired: bool, retrying: bool, poll: Poll,
) -> (out: crate::native_transport_identity::ScopedPoll<T>)
    where Poll: FnOnce() -> T,
    requires scope == Ok(true) && !device_retired ==> poll.requires(()),
    ensures
        out is RetryProfile ==> scope == Err(crate::native_profile_handoff::GatewayResponseAuthorization::ProfileContended)
            && !retrying,
        out matches crate::native_transport_identity::ScopedPoll::Effect(result) ==>
            scope == Ok(true) && !device_retired && poll.ensures((), result),
        out is Refused ==> !(scope == Err(crate::native_profile_handoff::GatewayResponseAuthorization::ProfileContended)
            && !retrying) && !(scope == Ok(true) && !device_retired),
{
    let acquisition = match scope {
        Ok(_) => Ok(()),
        Err(reason) => Err(reason),
    };
    let mut released = false;
    let mut state = crate::native_transport_identity::BoundSocketPoll::new(poll);
    if matches!(scope, Ok(true)) {
        crate::native_profile_handoff::invoke_response_callback(
            &mut released,
            &mut state,
            |state: &mut crate::native_transport_identity::BoundSocketPoll<Poll, T>|
                requires old(state).unclaimed() == Some(poll), !device_retired ==> poll.requires(()),
                ensures final(state).unclaimed().is_none(),
                    device_retired ==> final(state).observation().is_none(),
                    !device_retired ==> (final(state).observation() matches Some(value) && poll.ensures((), value)),
            {
                state.visit(
                    |claimed: Poll| -> (result: Option<T>)
                        requires claimed == poll, !device_retired ==> claimed.requires(()),
                        ensures device_retired ==> result.is_none(),
                            !device_retired ==> (result matches Some(value) && poll.ensures((), value)),
                    {
                        crate::device_session_phase::poll_live_under_guard(
                            device_retired,
                            |signal: &bool| -> (retired: bool)
                                ensures retired == *signal,
                            { *signal },
                            claimed,
                        )
                    },
                );
            },
        );
        assert(device_retired == state.observation().is_none());
        let ghost first = state.observation();
        state.visit(|_unused: Poll| -> (result: Option<T>) { None });
        assert(state.observation() == first);
    }
    let decision = crate::native_profile_handoff::response_authorization(acquisition, released);
    let contended = matches!(
        native_scope_outcome::native_write_scope(decision),
        WriteScopeOutcome::ProfileContended,
    );
    state.finish(contended, retrying).1
}

// Both binding observations refer to the same read view passed to the check.
fn retain_mount_principal_binding<'a, Guard, Observe>(
    held: Guard, alias: &'a [u8], uid: &'a [u8; 32], observe: Observe,
) -> (out: Option<Guard>)
    where Observe: FnOnce(&Guard) -> (Option<&'a [u8; 32]>, Option<&'a [u8]>),
    requires observe.requires((&held,)),
    ensures out matches Some(retained) ==> retained == held
        && exists|forward: Option<&'a [u8; 32]>, reverse: Option<&'a [u8]>|
            #[trigger] observe.ensures((&held,), (forward, reverse))
            && (forward matches Some(owner) && owner@ == uid@)
            && (reverse matches Some(name) && name@ == alias@),
{
    crate::principal_binding::retain_matching_view(
        held,
        |view: &Guard| -> (live: bool)
            requires *view == held,
            ensures live ==> exists|forward: Option<&'a [u8; 32]>, reverse: Option<&'a [u8]>|
                #[trigger] observe.ensures((view,), (forward, reverse))
                && (forward matches Some(owner) && owner@ == uid@)
                && (reverse matches Some(name) && name@ == alias@),
        {
            let (forward, reverse) = observe(view);
            crate::principal_binding::matches_pair(alias, uid, forward, reverse)
        },
    )
}

// A changed or missing snapshot cannot yield an authorized callback or retry.
fn mount_profile_snapshot_decision<Guard, Check>(
    held: Result<Guard, crate::SnapshotGuardError>, check: Check,
) -> (out: Result<Guard, GatewayResponseAuthorization>)
    where Check: FnOnce(&Guard) -> Option<bool>,
    requires held matches Ok(guard) ==> check.requires((&guard,)),
    ensures
        (held == Err(crate::SnapshotGuardError::Contended))
            == (out == Err(GatewayResponseAuthorization::ProfileContended)),
        held is Ok ==> out != Err(GatewayResponseAuthorization::ProfileContended),
        out matches Ok(retained) ==> held == Ok(retained) && check.ensures((&retained,), Some(true)),
{
    let ghost initial = held;
    let selected = crate::cached_snapshot_guard::retain_snapshot(held, check);
    if let Ok(guard) = &selected {
        assert(held == Ok(*guard));
        assert(check.ensures((guard,), Some(true)));
    }
    let out = crate::native_profile_handoff::snapshot_authorization(selected);
    proof {
        match &initial {
            Err(reason) => {
                assert(selected == Err(*reason));
                match *reason {
                    crate::SnapshotGuardError::Contended => {
                        assert(out == Err(GatewayResponseAuthorization::ProfileContended));
                    },
                    _ => {
                        assert(out == Err(GatewayResponseAuthorization::Refused));
                    },
                }
            },
            Ok(guard) => {
                assert(held == Ok(*guard));
                assert(selected != Err(crate::SnapshotGuardError::Contended));
            },
        }
    }
    if let Ok(guard) = &out {
        assert(selected == Ok(*guard));
        assert(held == Ok(*guard) && check.ensures((guard,), Some(true)));
    }
    out
}

// A release is possible only while the matching directory view and exact
// profile view are both retained by the kernel handoff.
fn write_under_mount_binding_and_profile<'a, Retirement, Binding, Snapshot, FenceView, Session, Signal, Inspect, ReadSignal, Retired, Contains, Observe, Check, Lookup, Poll>(
    retirement: Retirement, contains: Contains, binding: Binding, principal: &'a str, alias: &'a [u8], uid: &'a [u8; 32], observe: Observe,
    snapshot: Result<Snapshot, crate::SnapshotGuardError>, check: Check,
    rows: &'a [crate::hosted_device_profile::Registration], enabled: bool, keypair: bool,
    fingerprint: &'a str, generation: Option<u128>,
    session: &'a Session, inspect: Inspect, read_signal: ReadSignal, session_retired: Retired,
    fence: &'a FenceView, Ghost(fenced): Ghost<Set<([u8; 32], Seq<char>, Option<u128>)>>,
    lookup: Lookup, retrying: bool, poll: Poll,
    frame: &mut crate::native_frame_segments::FrameSegments<'a>,
) -> (result: (crate::native_transport_identity::ScopedPoll<Result<Option<usize>, u8>>,
    Option<Result<Option<crate::native_frame_segments::WriteProgress>, u8>>))
    where
        Inspect: FnOnce(&'a Session) -> (&'a str, &'a str, Option<u128>),
        ReadSignal: FnOnce(&'a Session) -> Signal,
        Retired: FnOnce(&Signal) -> bool,
        Contains: FnOnce(&Retirement, &[u8]) -> bool,
        Observe: FnOnce(&Binding) -> (Option<&'a [u8; 32]>, Option<&'a [u8]>),
        Check: FnOnce(&Snapshot) -> Option<bool>,
        Lookup: FnOnce(&'a FenceView, &'a [u8; 32], &'a str, Option<u128>) -> bool,
        Poll: FnOnce(&'a [u8]) -> Result<Option<usize>, u8>,
    requires
        alias@ == principal.spec_bytes(),
        contains.requires((&retirement, alias)),
        observe.requires((&binding,)),
        snapshot matches Ok(view) ==> check.requires((&view,)),
        lookup.requires((fence, uid, fingerprint, generation)),
        forall|found: bool| #[trigger] lookup.ensures((fence, uid, fingerprint, generation), found)
            ==> found == fenced.contains((*uid, fingerprint@, generation)),
        inspect.requires((session,)), read_signal.requires((session,)),
        forall|signal: Signal| #[trigger] read_signal.ensures((session,), signal)
            ==> session_retired.requires((&signal,)),
        forall|offered: &'a [u8]| 0 < offered.len()
            && offered.len() == old(frame).offered()
            && offered@ == old(frame).remaining().take(offered.len() as int)
            ==> #[trigger] poll.requires((offered,)),
    ensures
        old(frame).remaining().len() == 0 ==> result.0 is Refused,
        result.1.is_some() == (result.0 is Effect),
        result.0 == crate::native_transport_identity::ScopedPoll::Effect(Ok(None))
            ==> result.1 == Some(Ok(None)),
        forall|error: u8| result.0 == crate::native_transport_identity::ScopedPoll::Effect(Err(error))
            ==> result.1 == Some(Err(error)),
        forall|count: usize| result.0 == crate::native_transport_identity::ScopedPoll::Effect(Ok(Some(count)))
            ==> match result.1 {
                Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) => 0 < count <= old(frame).offered(),
                Some(Ok(Some(crate::native_frame_segments::WriteProgress::WriteZero))) => count == 0,
                Some(Ok(Some(crate::native_frame_segments::WriteProgress::BeyondOffer))) => count > old(frame).offered(),
                _ => false,
            },
        !(result.1 matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))))
            ==> final(frame).prefix_remaining() == old(frame).prefix_remaining(),
        !(result.1 matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))))
            ==> final(frame).remaining() == old(frame).remaining(),
        result.1 matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) ==>
            exists|count: usize| result.0 == crate::native_transport_identity::ScopedPoll::Effect(Ok(Some(count)))
                && 0 < count <= old(frame).offered()
                && final(frame).remaining() == old(frame).remaining().skip(count as int)
                && final(frame).prefix_remaining() == if count <= old(frame).prefix_remaining() {
                    old(frame).prefix_remaining() - count
                } else { old(frame).prefix_remaining() as int },
        result.0 is RetryProfile ==> snapshot == Err(crate::SnapshotGuardError::Contended) && !retrying,
        result.0 matches crate::native_transport_identity::ScopedPoll::Effect(out) ==>
        (exists|signal: Signal| #[trigger] read_signal.ensures((session,), signal)
            && session_retired.ensures((&signal,), false))
        && (exists|offered: &'a [u8]| #[trigger] poll.ensures((offered,), out)
            && 0 < offered.len() && offered.len() == old(frame).offered()
            && offered@ == old(frame).remaining().take(offered.len() as int))
        && contains.ensures((&retirement, alias), false)
        && (exists|name: &'a str, key: &'a str, epoch: Option<u128>|
            #[trigger] inspect.ensures((session,), (name, key, epoch))
            && name@ == principal@ && key@ == fingerprint@ && epoch == generation)
        && (exists|forward: Option<&'a [u8; 32]>, reverse: Option<&'a [u8]>|
            #[trigger] observe.ensures((&binding,), (forward, reverse))
            && (forward matches Some(owner) && owner@ == uid@)
            && (reverse matches Some(name) && name@ == principal.spec_bytes()))
        && (exists|view: Snapshot| snapshot == Ok(view) && #[trigger] check.ensures((&view,), Some(true)))
        && enabled && keypair
        && (exists|i: int| crate::hosted_device_profile::eligible(rows@, fingerprint, generation, i))
        && !fenced.contains((*uid, fingerprint@, generation)),
{
    let Some(offered) = frame.next_write() else {
        return (crate::native_transport_identity::ScopedPoll::Refused, None);
    };
    let ghost remaining = frame.remaining();
    let Some(selected) = crate::native_transport_identity::bind_socket_session(
        principal, Some(fingerprint), generation, session, inspect,
    ) else {
        return (crate::native_transport_identity::ScopedPoll::Refused, None);
    };
    let Some(unfenced) = crate::principal_fences::retain_unfenced(retirement, alias, contains) else {
        return (crate::native_transport_identity::ScopedPoll::Refused, None);
    };
    let Some(retained) = retain_mount_principal_binding(binding, alias, uid, observe) else {
        return (crate::native_transport_identity::ScopedPoll::Refused, None);
    };
    let profile_view = mount_profile_snapshot_decision(snapshot, check);
    let Ok(held_profile) = profile_view else {
        let Err(reason) = profile_view else { return (crate::native_transport_identity::ScopedPoll::Refused, None); };
        let denied = finish_mount_socket_observation(
            Err(reason), false, retrying,
            || -> (out: Result<Option<usize>, u8>)
                requires poll.requires((offered,)),
                ensures poll.ensures((offered,), out),
            { crate::native_transport_identity::write_offered_socket_slice(offered, poll) },
        );
        return (denied, None);
    };
    let out = crate::native_profile_handoff::with_profile_guards(
        (unfenced, retained),
        Ok(held_profile),
        uid,
        rows,
        |guards: &(Retirement, Binding), loaded: &Snapshot, selected_uid: &'a [u8; 32],
            selected_rows: &'a [crate::hosted_device_profile::Registration]|
            -> (decision: crate::native_transport_identity::ScopedPoll<Result<Option<usize>, u8>>)
            requires selected_uid == uid, selected_rows == rows,
                guards.0 == retirement, guards.1 == binding, snapshot == Ok(*loaded),
            ensures !(decision is RetryProfile),
                decision matches crate::native_transport_identity::ScopedPoll::Effect(out)
                ==> (exists|signal: Signal| #[trigger] read_signal.ensures((session,), signal)
                        && session_retired.ensures((&signal,), false)) && poll.ensures((offered,), out)
                    && enabled && keypair
                    && (exists|i: int| crate::hosted_device_profile::eligible(rows@, fingerprint, generation, i))
                    && !fenced.contains((*uid, fingerprint@, generation)),
        {
            let Some(_) = crate::hosted_device_profile::resolve(
                enabled, keypair, selected_rows, fingerprint, generation,
            ) else {
                return crate::native_transport_identity::ScopedPoll::Refused;
            };
            let scoped = crate::hosted_mount_admission::hosted_mount_registry_history::reply_delivery::poll_under_mount_fence(
                fence, selected_uid, fingerprint, generation, Ghost(fenced), lookup,
                |_: &'a FenceView| -> (outcome: crate::native_transport_identity::ScopedPoll<Result<Option<usize>, u8>>)
                    requires selected == session, read_signal.requires((session,)), poll.requires((offered,)),
                    ensures !(outcome is RetryProfile),
                        outcome matches crate::native_transport_identity::ScopedPoll::Effect(value)
                        ==> (exists|signal: Signal| #[trigger] read_signal.ensures((session,), signal)
                                && session_retired.ensures((&signal,), false)) && poll.ensures((offered,), value),
                {
                    let mut state = crate::native_transport_identity::BoundSocketPoll::new(poll);
                    state.visit(
                        |effect: Poll| -> (out: Option<Result<Option<usize>, u8>>)
                            requires effect == poll, poll.requires((offered,)), read_signal.requires((selected,)),
                            ensures out matches Some(value) ==> poll.ensures((offered,), value)
                                && (exists|signal: Signal| #[trigger] read_signal.ensures((session,), signal)
                                    && session_retired.ensures((&signal,), false)),
                        {
                            let signal = read_signal(selected);
                            let out = crate::device_session_phase::poll_live_under_guard(
                                signal, session_retired,
                                || -> (backend: Result<Option<usize>, u8>)
                                    requires effect.requires((offered,)),
                                    ensures effect.ensures((offered,), backend),
                                { crate::native_transport_identity::write_offered_socket_slice(offered, effect) },
                            );
                            if out.is_some() {
                                assert(read_signal.ensures((session,), signal)
                                    && session_retired.ensures((&signal,), false));
                            }
                            out
                        },
                    );
                    state.finish(false, retrying).1
                },
            );
            match scoped {
                Some(outcome) => outcome,
                None => crate::native_transport_identity::ScopedPoll::Refused,
            }
        },
    );
    let Ok(decision) = out else {
        return (crate::native_transport_identity::ScopedPoll::Refused, None);
    };
    let status = match &decision {
        crate::native_transport_identity::ScopedPoll::Effect(backend) =>
            super::update_mount_write_cursor(frame, offered, *backend),
        _ => None,
    };
    proof {
        if status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) {
            if let crate::native_transport_identity::ScopedPoll::Effect(Ok(Some(count))) = &decision {
                assert(offered@.take(*count as int) + frame.remaining() == remaining);
                assert(frame.remaining() =~= remaining.skip(*count as int));
            } else {
                assert(false);
            }
        }
    }
    (decision, status)
}

// The host callback receives the same principal, owner and registration
// captured by the native connection, along with the selected backend effect.
fn poll_captured_mount_binding<'a, Principal, Uid, Stamp, Poll, Scope, T>(
    principal: &'a Principal, uid: Uid, stamp: Stamp, poll: Poll, scope: Scope,
    retired: bool, retrying: bool,
) -> (result: crate::native_transport_identity::ScopedPoll<T>)
    where Poll: FnOnce() -> T,
        Scope: FnOnce(&'a Principal, Uid, Stamp, Poll) -> (Result<bool, crate::native_profile_handoff::GatewayResponseAuthorization>, Poll),
    requires
        scope.requires((principal, uid, stamp, poll)),
        forall|released: Result<bool, crate::native_profile_handoff::GatewayResponseAuthorization>, effect: Poll|
            #[trigger] scope.ensures((principal, uid, stamp, poll), (released, effect)) ==> effect == poll,
        poll.requires(()),
    ensures result matches crate::native_transport_identity::ScopedPoll::Effect(out) ==>
        !retired && poll.ensures((), out)
            && scope.ensures((principal, uid, stamp, poll), (Ok(true), poll)),
{
    let (released, effect) = crate::native_transport_identity::request_bound_socket_poll(
        principal, uid, stamp, poll, scope,
    );
    finish_mount_socket_observation(released, retired, retrying, effect)
}

/// A profile retry and a backend Pending both suspend the writer, but only
/// the profile retry arms the contention delay before the next scope check.
pub(crate) fn publish_mount_poll_observation<T>(
    decision: crate::native_transport_identity::ScopedPoll<(Result<Option<T>, u8>, bool)>,
    refusal: u8,
) -> (out: (Result<Option<T>, u8>, bool))
    requires decision matches crate::native_transport_identity::ScopedPoll::Effect((_, delay))
        ==> !delay,
    ensures match decision {
        crate::native_transport_identity::ScopedPoll::Effect((backend, _)) => out == (backend, false),
        crate::native_transport_identity::ScopedPoll::RetryProfile => out == (Ok(None), true),
        crate::native_transport_identity::ScopedPoll::Refused => out == (Err(refusal), false),
    },
{
    crate::native_transport_identity::publish_scoped_poll(
        decision,
        || -> (out: (Result<Option<T>, u8>, bool)) ensures out == (Ok(None), true) { (Ok(None), true) },
        || -> (out: (Result<Option<T>, u8>, bool)) ensures out == (Err(refusal), false) { (Err(refusal), false) },
    )
}

/// A single poll observation can supply a backend result for the frame
/// replay, a profile retry, or a terminal refusal. Preserve the distinction
/// between a backend failure and a refusal even if their errors coincide.
pub(crate) fn mount_reply_backend_result<T>(
    decision: crate::native_transport_identity::ScopedPoll<(Result<Option<T>, u8>, bool)>,
) -> (backend: Option<Result<Option<T>, u8>>)
    requires decision matches crate::native_transport_identity::ScopedPoll::Effect((_, delay))
        ==> !delay,
    ensures match decision {
        crate::native_transport_identity::ScopedPoll::Effect((result, _)) => backend == Some(result),
        _ => backend.is_none(),
    },
{
    let authorized = matches!(&decision, crate::native_transport_identity::ScopedPoll::Effect(_));
    let (status, armed) = publish_mount_poll_observation(decision, 0);
    if authorized && !armed { Some(status) } else { None }
}

/// Project an outcome into a transcript sample only when the checked
/// callback ran. A write sample needs the bytes offered on that poll.
pub(crate) fn mount_write_backend_sample<'a, Poll>(
    offered: &'a [u8], decision: crate::native_transport_identity::ScopedPoll<(Result<Option<usize>, u8>, bool)>,
    Ghost(poll): Ghost<Poll>,
) -> (result: Option<Result<Option<usize>, u8>>)
    where Poll: FnOnce(&'a [u8]) -> Result<Option<usize>, u8>,
    requires decision matches crate::native_transport_identity::ScopedPoll::Effect((backend, delay))
        ==> !delay && poll.ensures((offered,), backend),
    ensures
        result.is_some() == (decision is Effect),
        result matches Some(backend) ==> poll.ensures((offered,), backend)
            && decision == crate::native_transport_identity::ScopedPoll::Effect((backend, false)),
{
    mount_reply_backend_result(decision)
}

/// True exactly when this observation publishes Pending and schedules a
/// fresh scope check after the contention delay.
pub(crate) fn publish_mount_contention(retrying: bool) -> (armed: bool)
    ensures armed == !retrying,
{
    let disposition = finish_mount_socket_observation(
        Err(GatewayResponseAuthorization::ProfileContended), false, retrying,
        || -> (out: (Result<Option<()>, u8>, bool))
            ensures out == (Ok(None), false),
        { (Ok(None), false) },
    );
    let (status, delay) = publish_mount_poll_observation(disposition, 0);
    status == Ok(None) && delay
}

/// An armed but unready delay leaves the scope callback untouched. An
/// elapsed delay triggers a fresh observation and cannot arm a second retry.
fn poll_mount_flush_after_delay<D, Ready, Observe>(
    delay: &mut Option<D>, ready: Ready, observe: Observe,
) -> (out: (Result<Option<()>, u8>, bool))
    where
        Ready: FnOnce(D) -> (D, bool),
        Observe: FnOnce(bool) -> crate::native_transport_identity::ScopedPoll<(Result<Option<()>, u8>, bool)>,
    requires
        forall|timer: D| *old(delay) == Some(timer) ==> ready.requires((timer,)),
        observe.requires((true,)), observe.requires((false,)),
        forall|retrying: bool, observed: crate::native_transport_identity::ScopedPoll<(Result<Option<()>, u8>, bool)>|
            #[trigger] observe.ensures((retrying,), observed)
            ==> (observed matches crate::native_transport_identity::ScopedPoll::Effect((_, armed)) ==> !armed),
        !observe.ensures((true,), crate::native_transport_identity::ScopedPoll::RetryProfile),
    ensures
        final(delay).is_some() ==> out == (Ok(None), false),
        old(delay).is_some() ==> !out.1,
        out.0 == Ok(Some(())) ==> final(delay).is_none()
            && exists|retrying: bool| #[trigger] observe.ensures(
                (retrying,), crate::native_transport_identity::ScopedPoll::Effect((Ok(Some(())), false)))
                && retrying == old(delay).is_some(),
{
    let Some(retrying) = crate::native_transport_identity::poll_profile_retry_delay(delay, ready)
        else { return (Ok(None), false); };
    let decision = observe(retrying);
    let ghost observed = decision;
    assert(observe.ensures((retrying,), observed));
    let published = publish_mount_poll_observation(decision, 0);
    proof {
        if published.0 == Ok(Some(())) {
            assert(observed == crate::native_transport_identity::ScopedPoll::Effect((Ok(Some(())), false)));
            assert(observe.ensures((retrying,), crate::native_transport_identity::ScopedPoll::Effect((Ok(Some(())), false))));
        }
    }
    published
}

// The pending backend result and the next poll's authority are separate.
// No authorization observed before Pending is carried into the second poll.
fn pending_mount_flush_rechecks_session<Again>(
    retry_scope: Result<bool, crate::native_profile_handoff::GatewayResponseAuthorization>,
    retired_on_retry: bool, next_flush: Again,
) -> (out: crate::native_transport_identity::ScopedPoll<Option<()>>)
    where Again: FnOnce() -> Option<()>,
    requires retry_scope == Ok(true) && !retired_on_retry ==> next_flush.requires(()),
    ensures
        out matches crate::native_transport_identity::ScopedPoll::Effect(status) ==>
            retry_scope == Ok(true) && !retired_on_retry && next_flush.ensures((), status),
        retired_on_retry && retry_scope == Ok(true) ==> out is Refused,
{
    let first = finish_mount_socket_observation(
        Ok(true), false, false, || -> (status: Option<()>) ensures status == None { None },
    );
    assert(first matches crate::native_transport_identity::ScopedPoll::Effect(None));
    finish_mount_socket_observation(retry_scope, retired_on_retry, false, next_flush)
}

}
