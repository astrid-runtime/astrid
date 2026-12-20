//! Mount socket outcomes at the kernel scope and device session boundary.
use vstd::prelude::*;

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
    let contended = matches!(scope, Err(crate::native_profile_handoff::GatewayResponseAuthorization::ProfileContended));
    let mut state = crate::native_transport_identity::BoundSocketPoll::new(poll);
    if matches!(scope, Ok(true)) {
        state.visit(
            |claimed: Poll| -> (result: Option<T>)
                requires claimed == poll, !device_retired ==> claimed.requires(()),
                ensures device_retired ==> result.is_none(),
                    !device_retired ==> (result matches Some(value) && poll.ensures((), value)),
            { crate::device_session_phase::poll_live(device_retired, claimed) },
        );
        assert(device_retired == state.observation().is_none());
        let ghost first = state.observation();
        state.visit(|_unused: Poll| -> (result: Option<T>) { None });
        assert(state.observation() == first);
        state.finish(contended, retrying).1
    } else {
        state.finish(contended, retrying).1
    }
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
