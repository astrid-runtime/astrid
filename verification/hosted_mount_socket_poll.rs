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
    if matches!(scope, Ok(true)) {
        let mut operation = Some(poll);
        let mut outcome = None;
        crate::native_transport_identity::poll_once_under_device_guard(
            &mut operation, &mut outcome,
            |claimed: Poll| -> (result: Option<T>)
                requires claimed == poll, !device_retired ==> claimed.requires(()),
                ensures device_retired ==> result.is_none(),
                    !device_retired ==> (result matches Some(value) && poll.ensures((), value)),
            { crate::device_session_phase::poll_live(device_retired, claimed) },
        );
        assert(operation == None);
        assert(device_retired == outcome.is_none());
        // A repeated visit to the live scope cannot replace the first outcome.
        let ghost first = outcome;
        crate::native_transport_identity::poll_once_under_device_guard(
            &mut operation, &mut outcome,
            |_unused: Poll| -> (result: Option<T>) { None },
        );
        assert(outcome == first);
        crate::native_transport_identity::finish_scoped_poll(contended, operation.is_some(), retrying, outcome)
    } else {
        crate::native_transport_identity::finish_scoped_poll(contended, true, retrying, None)
    }
}

}
