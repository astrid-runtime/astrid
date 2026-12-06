//! Compose the broker ticket checked at dequeue with recipient and socket checks.
//! `AdmittedFrame` retains the checked event. Ticket retirement after dequeue
//! does not rescind that admission; the recipient is checked at the socket.
use vstd::prelude::*;

verus! {

fn broker_reply_to_socket(
    ticket_at_dequeue: &crate::ipc_ticket::Ticket<'_>,
    topic: &[u8],
    principal: &[u8],
    owner: Option<u128>,
    source: u128,
    reply_uid: Option<&[u8; 32]>,
    reply_device: Option<&[u8]>,
    reply_registration: Option<u128>,
    socket_principal: &[u8],
    socket_owner: u128,
    socket_uid: Option<&[u8; 32]>,
    live_uid: Option<&[u8; 32]>,
    socket_device: Option<&[u8]>,
    socket_registration: Option<u128>,
    must_capture_uid: bool,
) -> (admitted: bool)
    ensures admitted ==> ticket_at_dequeue.live
        && ticket_at_dequeue.topic@ == topic@
        && ticket_at_dequeue.principal@ == principal@
        && ticket_at_dequeue.source == source
        && owner == Some(ticket_at_dequeue.owner)
        && ticket_at_dequeue.owner == socket_owner
        && principal@ == socket_principal@
        && (match socket_uid {
            Some(uid) => (live_uid matches Some(current) && current@ == uid@)
                && (match reply_uid { Some(target) => target@ == uid@, None => true }),
            None => !must_capture_uid && reply_uid.is_none(),
        }),
        ticket_at_dequeue.live
        && ticket_at_dequeue.topic@ == topic@
        && ticket_at_dequeue.principal@ == principal@
        && ticket_at_dequeue.source == source
        && owner == Some(ticket_at_dequeue.owner)
        && ticket_at_dequeue.owner == socket_owner
        && principal@ == socket_principal@
        && reply_device.is_none() && reply_registration.is_none()
        && socket_device.is_none() && socket_registration.is_none()
        && (match (reply_uid, socket_uid, live_uid) {
            (Some(reply), Some(socket), Some(live)) =>
                reply@ == socket@ && live@ == socket@,
            _ => false,
        }) ==> admitted,
{
    let frame = crate::ipc_ticket::Frame { topic, principal, owner, source };
    let offered = crate::native_recipient::Address {
        principal: Some(principal),
        uid: match reply_uid { Some(uid) => Some(uid.as_slice()), None => None },
        device: reply_device,
        registration: reply_registration,
        session: None,
    };
    let socket = crate::native_recipient::Address {
        principal: Some(socket_principal),
        uid: match socket_uid { Some(uid) => Some(uid.as_slice()), None => None },
        device: socket_device,
        registration: socket_registration,
        session: None,
    };
    let ticket_ok = crate::ipc_ticket::matches_frame(ticket_at_dequeue, &frame);
    let owner_ok = crate::native_recipient::management_owner(owner, socket_owner);
    let recipient_ok = crate::native_recipient::admits(
        &offered, &socket, true, false,
        crate::native_recipient::FrameKind::Ordinary,
    );
    let transport_ok = crate::native_transport_identity::allows(
        socket_uid, live_uid, reply_uid, must_capture_uid,
    );
    proof {
        if ticket_at_dequeue.live
            && ticket_at_dequeue.topic@ == topic@
            && ticket_at_dequeue.principal@ == principal@
            && ticket_at_dequeue.source == source
            && owner == Some(ticket_at_dequeue.owner)
            && ticket_at_dequeue.owner == socket_owner
            && principal@ == socket_principal@
            && reply_device.is_none() && reply_registration.is_none()
            && socket_device.is_none() && socket_registration.is_none()
            && (match (reply_uid, socket_uid, live_uid) {
                (Some(reply), Some(socket), Some(live)) =>
                    reply@ == socket@ && live@ == socket@,
                _ => false,
            }) {
            assert(ticket_ok);
            assert(owner_ok);
            assert(crate::native_recipient::present_equal(offered.principal, socket.principal));
            assert(crate::native_recipient::present_equal(offered.uid, socket.uid));
            assert(recipient_ok);
            assert(transport_ok);
        }
    }
    ticket_ok && owner_ok && recipient_ok && transport_ok
}

/// Matching a ticket is insufficient when its request owner is another socket.
fn different_owner_refused(
    topic: &[u8], principal: &[u8], uid: &[u8; 32],
    owner: u128, other_owner: u128, source: u128,
) -> (admitted: bool)
    requires owner != other_owner,
    ensures !admitted,
{
    let ticket = crate::ipc_ticket::Ticket {
        topic, principal, owner, source, generation: 1, live: true,
    };
    broker_reply_to_socket(
        &ticket, topic, principal, Some(owner), source,
        Some(uid), None, None, principal, other_owner,
        Some(uid), Some(uid), None, None, true,
    )
}

/// A retired generation may finish a reply admitted at dequeue, but its
/// admitted frame still cannot be delivered to a different connection owner.
fn retirement_after_dequeue_preserves_recipient(
    topic: &[u8], principal: &[u8], uid: &[u8; 32],
    owner: u128, other_owner: u128, source: u128,
) -> (wrong_owner: bool)
    requires owner != other_owner,
    ensures !wrong_owner,
{
    let ticket_at_dequeue = crate::ipc_ticket::Ticket {
        topic, principal, owner, source, generation: 1, live: true,
    };
    let ticket_after_retirement = crate::ipc_ticket::Ticket {
        topic, principal, owner, source, generation: 1, live: false,
    };
    assert(!ticket_after_retirement.live);
    let wrong_owner = broker_reply_to_socket(
        &ticket_at_dequeue, topic, principal, Some(owner), source,
        Some(uid), None, None, principal, other_owner,
        Some(uid), Some(uid), None, None, true,
    );
    wrong_owner
}

/// Retirement after queue dequeue cannot retroactively discard a frame
/// already admitted for the same live socket identity.
fn admitted_owner_can_finish_after_retirement(
    topic: &[u8], principal: &[u8], uid: &[u8; 32],
    owner: u128, source: u128,
) -> (admitted: bool)
    ensures admitted,
{
    let ticket_at_dequeue = crate::ipc_ticket::Ticket {
        topic, principal, owner, source, generation: 1, live: true,
    };
    let ticket_after_retirement = crate::ipc_ticket::Ticket {
        topic, principal, owner, source, generation: 1, live: false,
    };
    assert(!ticket_after_retirement.live);
    broker_reply_to_socket(
        &ticket_at_dequeue, topic, principal, Some(owner), source,
        Some(uid), None, None, principal, owner,
        Some(uid), Some(uid), None, None, true,
    )
}

}
