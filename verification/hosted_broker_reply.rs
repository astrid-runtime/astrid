//! Compose the production broker ticket, native recipient and live socket selectors.
//! The native route supplies these observations from one queued frame and socket.
use vstd::prelude::*;

verus! {

fn broker_reply_to_socket(
    ticket: &crate::ipc_ticket::Ticket<'_>,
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
    ensures admitted ==> ticket.live
        && ticket.topic@ == topic@
        && ticket.principal@ == principal@
        && ticket.source == source
        && owner == Some(ticket.owner)
        && ticket.owner == socket_owner
        && principal@ == socket_principal@
        && (match socket_uid {
            Some(uid) => (live_uid matches Some(current) && current@ == uid@)
                && (match reply_uid { Some(target) => target@ == uid@, None => true }),
            None => !must_capture_uid && reply_uid.is_none(),
        }),
{
    let frame = crate::ipc_ticket::Frame { topic, principal, owner, source };
    let offered = crate::native_recipient::Address {
        principal: Some(principal),
        uid: reply_uid.map(|uid| uid.as_slice()),
        device: reply_device,
        registration: reply_registration,
        session: None,
    };
    let socket = crate::native_recipient::Address {
        principal: Some(socket_principal),
        uid: socket_uid.map(|uid| uid.as_slice()),
        device: socket_device,
        registration: socket_registration,
        session: None,
    };
    crate::ipc_ticket::matches_frame(ticket, &frame)
        && crate::native_recipient::management_owner(owner, socket_owner)
        && crate::native_recipient::admits(
            &offered, &socket, true, false,
            crate::native_recipient::FrameKind::Ordinary,
        )
        && crate::native_transport_identity::allows(
            socket_uid, live_uid, reply_uid, must_capture_uid,
        )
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

}
