//! Preserve mount reply identity and admission through the transport poll.
use crate::storage_callback;
use vstd::prelude::*;

verus! {

// The native adapter supplies the bound lease's gate and its sampled
// deadline. A success keeps the reply identity through one transport poll.
pub(super) fn poll_bound_mount_success<L, Q, R, Poll>(
    state: &crate::runtime_work_state::State, lease: L, request: Q,
    outcome: crate::mount_wire_reply::StorageFilesystemSuccessV2, live: bool,
    stale_message: &str, poll: Poll,
) -> (result: Option<R>)
    where Poll: FnOnce(L, Q, crate::mount_wire_reply::StorageFilesystemOutcomeV2) -> R,
    requires !state.parts().0 && live ==> poll.requires(
        (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)),
    ),
    ensures
        result.is_some() == (!state.parts().0 && live),
        result matches Some(value) ==> poll.ensures(
            (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)), value,
        ),
{
    use crate::mount_wire_reply::StorageFilesystemOutcomeV2 as Outcome;
    use crate::storage_callback::{BoundReply, finish_reply_poll};
    let (selected, (correlation, payload)) =
        BoundReply::new(lease, (request, Outcome::Success(outcome))).into_parts();
    let requires_live = payload.requires_live_lease(stale_message);
    assert(requires_live);
    let observed = state.while_open(|| -> (out: Option<R>)
        requires !state.parts().0
        ensures out.is_some() == live,
            out matches Some(value) ==> poll.ensures(
                (selected, correlation, Outcome::Success(outcome)), value,
            ),
    {
        poll_success_on_live_observation(live,
            || -> (value: R) requires live
                ensures poll.ensures((selected, correlation, Outcome::Success(outcome)), value)
            { poll(selected, correlation, payload) },
        )
    });
    finish_reply_poll(observed)
}

fn poll_success_on_live_observation<R, Send: FnOnce() -> R>(
    live: bool, send: Send,
) -> (result: Option<R>)
    requires live ==> send.requires(()),
    ensures result.is_some() == live,
        result matches Some(value) ==> send.ensures((), value),
{
    crate::storage_callback::poll_reply(true, send,
        |selected: Send| -> (result: Option<R>)
            requires live ==> selected.requires(())
            ensures result.is_some() == live,
                result matches Some(value) ==> selected.ensures((), value),
        { if live { Some(selected()) } else { None } },
    )
}

// The native transport adapter completes a refused poll with a terminal
// error. It forwards a permitted transport result, including Pending.
fn bound_mount_success_transport_result<L, Q, R, Poll, Deny>(
    state: &crate::runtime_work_state::State, lease: L, request: Q,
    outcome: crate::mount_wire_reply::StorageFilesystemSuccessV2, live: bool,
    stale_message: &str, poll: Poll, deny: Deny,
) -> (result: R)
    where Poll: FnOnce(L, Q, crate::mount_wire_reply::StorageFilesystemOutcomeV2) -> R,
        Deny: FnOnce() -> R,
    requires
        !state.parts().0 && live ==> poll.requires(
            (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)),
        ),
        state.parts().0 || !live ==> deny.requires(()),
    ensures
        !state.parts().0 && live ==> poll.ensures(
            (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)),
            result,
        ),
        state.parts().0 || !live ==> deny.ensures((), result),
{
    let observed = poll_bound_mount_success(state, lease, request, outcome, live, stale_message, poll);
    crate::storage_callback::transport_poll_result(observed, deny)
}

// A supplied clock sample is checked against the same idle deadline used
// by the native reply adapter. A sealed gate leaves the deadline untouched.
fn mount_success_samples_deadline<Q, R, Poll, Deny>(
    state: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>, within_idle: bool, now: Option<u64>,
    lease: u64, request: Q, outcome: crate::mount_wire_reply::StorageFilesystemSuccessV2,
    stale_message: &str, poll: Poll, deny: Deny,
) -> (result: R)
    where Poll: FnOnce(u64, Q, crate::mount_wire_reply::StorageFilesystemOutcomeV2) -> R,
        Deny: FnOnce() -> R,
    requires
        poll.requires((lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome))),
        deny.requires(()),
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        state.parts().0 ==> final(deadline).monotonic == old(deadline).monotonic,
        !state.parts().0 ==> {
            let live = old(deadline).monotonic.is_some() && (storage_callback::ClockObservation {
                within_idle, now, expires: old(deadline).epoch_secs,
            }).valid();
            &&& final(deadline).monotonic == if live { old(deadline).monotonic } else { None }
            &&& if live {
                poll.ensures((lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)), result)
            } else { deny.ensures((), result) }
        },
        state.parts().0 ==> deny.ensures((), result),
{
    use crate::mount_wire_reply::StorageFilesystemOutcomeV2 as Outcome;
    use crate::storage_callback::{BoundReply, transport_poll_result};
    let (selected, (correlation, payload)) =
        BoundReply::new(lease, (request, Outcome::Success(outcome))).into_parts();
    let requires_live = payload.requires_live_lease(stale_message);
    assert(requires_live);

    let open = state.while_open(|| ()).is_some();
    let observed = if open {
        deadline.observe_then_poll(within_idle, now,
            || -> (value: R)
                ensures poll.ensures((selected, correlation, Outcome::Success(outcome)), value)
            { poll(selected, correlation, payload) },
        )
    } else { None };
    transport_poll_result(observed, deny)
}

// An old-credential failure uses the live transport path on both wire
// versions. A withheld poll becomes the adapter's terminal refusal.
pub(super) fn bound_credential_refusal_samples_deadline<R, Poll, Deny>(
    state: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>, within_idle: bool, now: Option<u64>,
    lease: u64, reply: crate::mount_wire_reply::StorageFilesystemReply,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
    request: String, stale_message: &str, poll: Poll, deny: Deny,
) -> (result: R)
    where Poll: FnOnce(u64, crate::mount_wire_reply::StorageFilesystemReply) -> R,
        Deny: FnOnce() -> R,
    requires crate::lease_model::exact_credential_refusal(reply, version, request),
        poll.requires((lease,reply)), deny.requires(()),
    ensures final(deadline).epoch_secs == old(deadline).epoch_secs,
        state.parts().0 ==> final(deadline).monotonic == old(deadline).monotonic
            && deny.ensures((),result),
        !state.parts().0 ==> {
            let live = old(deadline).monotonic.is_some() && (storage_callback::ClockObservation {
                within_idle, now, expires: old(deadline).epoch_secs,
            }).valid();
            &&& final(deadline).monotonic == if live { old(deadline).monotonic } else { None }
            &&& if live { poll.ensures((lease,reply),result) } else { deny.ensures((),result) }
        },
{
    use crate::storage_callback::{BoundReply, transport_poll_result};
    let (selected, envelope) = BoundReply::new(lease,reply).into_parts();
    let requires_live = envelope.requires_live_lease(stale_message);
    assert(requires_live);
    let open = state.while_open(|| ()).is_some();
    let observed = if open {
        deadline.observe_then_poll(within_idle,now,
            || -> (value: R) ensures poll.ensures((selected,envelope),value)
            { poll(selected,envelope) },
        )
    } else { None };
    transport_poll_result(observed,deny)
}


fn callback_frame_prefix_round_trips(length: usize, limit: usize) -> (accepted: Option<usize>)
    ensures accepted == if length <= limit && length as int <= u32::MAX as int {
        Some(length)
    } else { None },
{
    let Ok(prefix) = storage_callback::reply_frame_prefix(length, limit) else { return None; };
    let accepted = storage_callback::request_frame_length(prefix, limit);
    assert(storage_callback::frame_prefix(length as u32) == prefix@);
    assert((length as u32) as usize == length);
    accepted
}

}
