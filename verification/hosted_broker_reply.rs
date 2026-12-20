//! Compose the broker ticket checked at dequeue with recipient and socket checks.
//! `AdmittedFrame` retains the checked event. Ticket retirement after dequeue
//! does not rescind that admission; the recipient is checked at the socket.
use vstd::prelude::*;

#[path = "../crates/astrid-kernel/src/kernel_router/response/recipient.rs"]
pub(crate) mod reply_recipient;

#[path = "hosted_mount_socket_poll.rs"]
mod mount_socket_poll;
pub(crate) use mount_socket_poll::publish_mount_contention;
use mount_socket_poll::{finish_mount_socket_observation, mount_reply_backend_result, mount_write_backend_sample};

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

/// Compose the sync completion with the production native recipient checks.
fn native_mount_sync_reply(
    lease: u64, target: u64, backing: u64, lock: u64, guard: u64,
    live: bool, callback: u64, permit: Option<u64>,
    authority: Result<(), u8>, checkpoint: Result<(), u8>,
    owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>,
    socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    reply_uid: Option<&[u8; 32]>, require_uid: bool, scope_live: bool, device_live: bool,
) -> (reply: Option<u64>)
    ensures reply matches Some(receipt) ==> receipt == lease && authority.is_ok()
        && checkpoint.is_ok() && scope_live && device_live && owner == Some(socket_owner)
        && crate::native_recipient::present_equal(offered.principal, socket.principal)
        && (offered.device.is_some() ==> crate::native_recipient::present_equal(offered.device, socket.device)
            && offered.registration == socket.registration)
        && (match socket_uid {
            Some(uid) => (current_uid matches Some(current) && current@ == uid@)
                && (match reply_uid { Some(target) => target@ == uid@, None => true }),
            None => !require_uid && reply_uid.is_none(),
        }),
        owner != Some(socket_owner) ==> reply.is_none(),
        authority.is_err() || checkpoint.is_err() || !scope_live || !device_live ==> reply.is_none(),
{
    if !crate::native_recipient::management_owner(owner, socket_owner)
        || !crate::native_recipient::admits(
            offered, socket, true, false, crate::native_recipient::FrameKind::Ordinary,
        )
        || !crate::native_transport_identity::allows(
            socket_uid, current_uid, reply_uid, require_uid,
        ) {
        return None;
    }
    let receipt = match crate::hosted_mount_admission::administrative_sync_receipt(
        lease, target, backing, lock, guard, live, callback, permit, authority, checkpoint, |_| (),
    ) {
        Some(Ok(receipt)) => Some(receipt),
        _ => None,
    };
    poll_native_mount_sync_reply(receipt, scope_live, device_live).0
}

/// Carry the exact retirement outcome through the native recipient and poll gates.
fn native_mount_revocation_reply<V>(
    callbacks: &crate::runtime_work_state::State,
    connections: &crate::runtime_work_state::State,
    requested: u64, initial: Option<u64>, current: Option<u64>,
    issued: Option<[u8; 32]>, caller: Option<[u8; 32]>,
    grants: &crate::mount_management_authority::MountGrants,
    listener: u64, exit: &Result<V, ()>,
    callback_matches: bool, connection_matches: bool, removed: bool, absent: bool,
    missing: String, denied: String, drain_error: String, replaced: String,
    cleanup: Result<(), String>,
    removal_error: String, endpoint: Result<(), String>, endpoint_lease: u64,
    owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>,
    socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    reply_uid: Option<&[u8; 32]>, require_uid: bool, scope_live: bool, device_live: bool,
) -> (reply: Option<Result<u64, String>>)
    ensures
        reply.is_some() ==> owner == Some(socket_owner) && scope_live && device_live
            && crate::native_recipient::present_equal(offered.principal, socket.principal)
            && (offered.device.is_some() ==> crate::native_recipient::present_equal(offered.device, socket.device)
                && offered.registration == socket.registration)
            && (match socket_uid {
                Some(uid) => (current_uid matches Some(live_uid) && live_uid@ == uid@)
                    && (match reply_uid { Some(target) => target@ == uid@, None => true }),
                None => !require_uid && reply_uid.is_none(),
            }),
        reply matches Some(Ok(id)) ==> id == requested
            && (initial matches Some(lease) && endpoint_lease == lease && listener == lease
                && (current.is_none() || current == Some(lease) && cleanup.is_ok() && removed && absent))
            && (grants.full || grants.write
                || (issued matches Some(issued_uid) && caller matches Some(uid) && uid@ == issued_uid@))
            && endpoint.is_ok() && exit.is_err()
            && callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
            && callback_matches && connection_matches,
{
    let exact_request_owner = crate::native_recipient::management_owner(owner, socket_owner);
    if !exact_request_owner
        || !crate::native_recipient::admits(
            offered, socket, true, false, crate::native_recipient::FrameKind::Ordinary,
        )
        || !crate::native_transport_identity::allows(socket_uid, current_uid, reply_uid, require_uid)
        || !scope_live || !device_live {
        return None;
    }
    let body = crate::hosted_shutdown_collection::render_authorized_native_revocation(
        callbacks, connections, requested, initial, current, issued, caller, grants, listener,
        exit, callback_matches, connection_matches, removed, absent, missing, denied,
        drain_error, replaced, cleanup,
        removal_error, endpoint, endpoint_lease,
    );
    let mut pending = Some(body);
    crate::native_transport_identity::take_poll(&mut pending)
}

/// A refused installation supplies no credential. A published credential
/// reaches the selected native poll only through the captured owner and
/// current recipient, UID and device checks.
fn native_mount_issuance_reply(
    publication: Result<u64, String>, captured_owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>, socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    reply_uid: Option<&[u8; 32]>, require_uid: bool, scope_live: bool, device_live: bool,
) -> (reply: Option<u64>)
    ensures
        reply matches Some(credential) ==> publication == Ok(credential)
            && captured_owner == Some(socket_owner) && scope_live && device_live
            && crate::native_recipient::present_equal(offered.principal, socket.principal)
            && (offered.device.is_some() ==> crate::native_recipient::present_equal(offered.device, socket.device)
                && offered.registration == socket.registration)
            && match socket_uid {
                Some(uid) => (current_uid matches Some(current) && current@ == uid@)
                    && (match reply_uid { Some(target) => target@ == uid@, None => true }),
                None => !require_uid && reply_uid.is_none(),
            },
        publication.is_err() || captured_owner != Some(socket_owner) || !scope_live || !device_live
            ==> reply.is_none(),
{
    if !crate::native_recipient::management_owner(captured_owner, socket_owner)
        || !crate::native_recipient::admits(
            offered, socket, true, false, crate::native_recipient::FrameKind::Ordinary,
        )
        || !crate::native_transport_identity::allows(socket_uid, current_uid, reply_uid, require_uid)
    {
        return None;
    }
    poll_native_mount_sync_reply(publication.ok(), scope_live, device_live).0
}

/// A queued completion can supply at most one operation to a scoped poll.
fn poll_native_mount_sync_reply(
    receipt: Option<u64>, scope_live: bool, device_live: bool,
) -> (poll: (Option<u64>, Option<u64>))
    ensures poll.0 == if scope_live && device_live { receipt } else { None },
        poll.1 == if scope_live { None } else { receipt },
{
    let mut pending = receipt;
    let result = if scope_live {
        let claimed = crate::native_transport_identity::take_poll(&mut pending);
        if device_live { claimed } else { None }
    } else {
        None
    };
    (result, pending)
}

/// An authorized poll offers only the unaccepted part of the active segment.
fn offer_native_mount_frame<'a, Encode>(
    receipt: Option<u64>, scope_live: bool, device_live: bool,
    prefix: &'a [u8; 4], body: &'a [u8], header_written: usize, body_written: usize,
    encode: Encode,
) -> (offer: Option<&'a [u8]>)
    where Encode: FnOnce(u64) -> &'a [u8],
    requires
        header_written <= 4,
        body_written <= body.len(),
        body_written != 0 ==> header_written == 4,
        scope_live && device_live ==> match receipt {
            Some(id) => encode.requires((id,)) &&
                forall|bytes: &'a [u8]| #[trigger] encode.ensures((id,), bytes) ==> bytes@ == body@,
            None => true,
        },
    ensures
        offer.is_some() == (receipt.is_some() && scope_live && device_live
            && (header_written < 4 || body_written < body.len())),
        offer.is_some() ==> exists|id: u64, bytes: &'a [u8]|
            receipt == Some(id) && encode.ensures((id,), bytes) && bytes@ == body@,
        offer matches Some(bytes) ==> bytes@ == if header_written == 4 {
            body@.skip(body_written as int)
        } else {
            prefix@.skip(header_written as int)
        },
{
    let id = poll_native_mount_sync_reply(receipt, scope_live, device_live).0?;
    let encoded = encode(id);
    assert(encode.ensures((id,), encoded));
    assert(encoded@ == body@);
    let mut frame = crate::native_frame_segments::FrameSegments::new(prefix, encoded);
    if header_written != 0 {
        let progress = frame.record_write(header_written);
        assert(matches!(progress, crate::native_frame_segments::WriteProgress::Advanced));
        assert((prefix@ + body@).skip(header_written as int)
            =~= prefix@.skip(header_written as int) + body@);
    }
    if header_written == 4 {
        assert(prefix@.skip(header_written as int) =~= Seq::<u8>::empty());
        assert(frame.remaining() =~= body@);
        if body_written != 0 {
            let progress = frame.record_write(body_written);
            assert(matches!(progress, crate::native_frame_segments::WriteProgress::Advanced));
        }
        assert(frame.remaining() =~= body@.skip(body_written as int));
    }
    let bytes = frame.next_write()?;
    assert(bytes@ =~= if header_written == 4 {
        body@.skip(body_written as int)
    } else {
        prefix@.skip(header_written as int)
    });
    Some(bytes)
}

/// Offer bytes only from the exact success payload of the requested retirement.
fn offer_native_mount_revocation_frame<'a, Encode>(
    requested: u64, reply: Option<Result<u64, String>>,
    scope_live: bool, device_live: bool,
    prefix: &'a [u8; 4], body: &'a [u8], header_written: usize, body_written: usize,
    encode: Encode,
) -> (offer: Option<&'a [u8]>)
    where Encode: FnOnce(u64) -> &'a [u8],
    requires
        header_written <= 4, body_written <= body.len(), body_written != 0 ==> header_written == 4,
        scope_live && device_live && (reply matches Some(Ok(id)) && id == requested)
            ==> encode.requires((requested,))
                && forall|bytes: &'a [u8]| #[trigger] encode.ensures((requested,), bytes)
                    ==> bytes@ == body@,
    ensures
        offer.is_some() == ((reply matches Some(Ok(id)) && id == requested)
            && scope_live && device_live && (header_written < 4 || body_written < body.len())),
        offer matches Some(bytes) ==> bytes@ == (if header_written == 4 {
            body@.skip(body_written as int)
        } else {
            prefix@.skip(header_written as int)
        }) && exists|encoded: &'a [u8]| encode.ensures((requested,), encoded) && encoded@ == body@,
{
    let Some(Ok(id)) = reply else { return None; };
    if id != requested { return None; }
    offer_native_mount_frame(
        Some(id), scope_live, device_live, prefix, body, header_written, body_written, encode,
    )
}

/// An authorized issuance reply offers the exact frame suffix at the
/// cursor of the active header or body segment.
fn offer_native_mount_issuance_frame<'a, Encode>(
    publication: Result<u64, String>, captured_owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>, socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    reply_uid: Option<&[u8; 32]>, require_uid: bool, scope_live: bool, device_live: bool,
    prefix: &'a [u8; 4], body: &'a [u8], header_written: usize, body_written: usize,
    encode: Encode,
) -> (offer: Option<&'a [u8]>)
    where Encode: FnOnce(u64) -> &'a [u8],
    requires
        header_written <= 4, body_written <= body.len(),
        body_written != 0 ==> header_written == 4,
        publication matches Ok(credential) ==> encode.requires((credential,))
            && forall|bytes: &'a [u8]| #[trigger] encode.ensures((credential,), bytes) ==> bytes@ == body@,
    ensures
        offer matches Some(bytes) ==> bytes@ == (if header_written == 4 {
                body@.skip(body_written as int)
            } else {
                prefix@.skip(header_written as int)
            }) && captured_owner == Some(socket_owner)
            && scope_live && device_live
            && exists|credential: u64, encoded: &'a [u8]| publication == Ok(credential)
                && encode.ensures((credential,), encoded) && encoded@ == body@,
        publication.is_err() || captured_owner != Some(socket_owner) || !scope_live || !device_live
            || (header_written == 4 && body_written == body.len())
            ==> offer.is_none(),
{
    let credential = native_mount_issuance_reply(
        publication, captured_owner, socket_owner, offered, socket, socket_uid,
        current_uid, reply_uid, require_uid, scope_live, device_live,
    )?;
    offer_native_mount_frame(
        Some(credential), scope_live, device_live, prefix, body, header_written, body_written, encode,
    )
}

/// Compose one scoped backend poll with the active frame cursor.
pub(crate) fn poll_mount_sync_segment<'a, Poll>(
    frame: &mut crate::native_frame_segments::FrameSegments<'a>,
    scope_live: bool, retired: bool, poll: Poll,
) -> (status: Option<Result<Option<crate::native_frame_segments::WriteProgress>, u8>>)
    where Poll: FnOnce(&'a [u8]) -> Result<Option<usize>, u8>,
    requires
        forall|bytes: &'a [u8]| scope_live && !retired && bytes.len() > 0
            && bytes.len() == old(frame).offered()
            && bytes@ == old(frame).remaining().take(bytes.len() as int)
            ==> #[trigger] poll.requires((bytes,)),
    ensures
        status.is_some() == (scope_live && !retired && old(frame).remaining().len() > 0),
        status == Some(Ok(None)) ==> exists|bytes: &'a [u8]|
            #[trigger] poll.ensures((bytes,), Ok(None))
            && bytes.len() == old(frame).offered()
            && bytes@ == old(frame).remaining().take(bytes.len() as int),
        forall|error: u8| status == Some(Err(error)) ==> exists|bytes: &'a [u8]|
            #[trigger] poll.ensures((bytes,), Err(error))
            && bytes.len() == old(frame).offered()
            && bytes@ == old(frame).remaining().take(bytes.len() as int),
        final(frame).remaining() == old(frame).remaining()
            || (status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced)))),
        !(status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))))
            ==> final(frame).prefix_remaining() == old(frame).prefix_remaining(),
        status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) ==>
            exists|bytes: &'a [u8], count: usize| #[trigger] poll.ensures((bytes,), Ok(Some(count)))
                && bytes.len() == old(frame).offered()
                && bytes@ == old(frame).remaining().take(bytes.len() as int)
                && 0 < count <= bytes.len()
                && final(frame).prefix_remaining() == if count <= old(frame).prefix_remaining() {
                    old(frame).prefix_remaining() - count
                } else { old(frame).prefix_remaining() as int }
                && old(frame).remaining() == bytes@.take(count as int) + final(frame).remaining(),
{
    let bytes = frame.next_write()?;
    let poll_witness = Ghost(poll);
    let decision = finish_mount_socket_observation(
        Ok(scope_live), retired, false,
        || -> (observed: (Result<Option<usize>, u8>, bool))
            requires poll.requires((bytes,)),
            ensures poll.ensures((bytes,), observed.0), !observed.1,
        { (crate::native_transport_identity::write_offered_socket_slice(bytes, poll), false) },
    );
    let result = mount_write_backend_sample::<Poll>(bytes, decision, poll_witness)?;
    let ghost sample = result;
    let outcome = update_mount_write_cursor(frame, bytes, result);
    proof {
        if outcome.is_some() {
            assert(poll.ensures((bytes,), sample));
        }
    }
    outcome
}

/// Apply a backend sample to the exact offered cursor position. A scoped
/// refusal is filtered before this step, so only backend completion counts.
pub(crate) fn update_mount_write_cursor<'a>(
    frame: &mut crate::native_frame_segments::FrameSegments<'a>,
    bytes: &'a [u8], result: Result<Option<usize>, u8>,
) -> (status: Option<Result<Option<crate::native_frame_segments::WriteProgress>, u8>>)
    requires
        bytes.len() == old(frame).offered(),
        bytes@ == old(frame).remaining().take(bytes.len() as int),
    ensures
        status.is_some(),
        status == Some(Ok(None)) ==> result == Ok(None),
        forall|error: u8| status == Some(Err(error)) ==> result == Err(error),
        final(frame).remaining() == old(frame).remaining()
            || (status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced)))),
        !(status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))))
            ==> final(frame).prefix_remaining() == old(frame).prefix_remaining(),
        status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) ==>
            (exists|count: usize| result == Ok(Some(count))
                && 0 < count <= bytes.len()
                && final(frame).prefix_remaining() == if count <= old(frame).prefix_remaining() {
                    old(frame).prefix_remaining() - count
                } else { old(frame).prefix_remaining() as int }
                && old(frame).remaining() == bytes@.take(count as int) + final(frame).remaining()),
{
    match result {
        Ok(Some(count)) => {
            let completed = frame.complete_write_result::<u8>(bytes, Ok(count));
            let Ok(progress) = completed else { return None; };
            Some(Ok(Some(progress)))
        },
        Ok(None) => {
            Some(Ok(None))
        },
        Err(error) => {
            let completed = frame.complete_write_result(bytes, Err(error));
            assert(completed == Err(error));
            let Err(failure) = completed else { return None; };
            Some(Err(failure))
        },
    }
}

/// The final flush poll is available only after all frame bytes were accepted.
pub(crate) fn poll_mount_sync_flush<Flush>(
    frame: &crate::native_frame_segments::FrameSegments<'_>,
    scope_live: bool, retired: bool, flush: Flush,
) -> (result: Option<Result<Option<()>, u8>>)
    where Flush: FnOnce() -> Result<Option<()>, u8>,
    requires frame.remaining().len() == 0 && scope_live && !retired ==> flush.requires(()),
    ensures
        result.is_some() == (frame.remaining().len() == 0 && scope_live && !retired),
        result matches Some(status) ==> flush.ensures((), status),
{
    if !scope_live {
        return None;
    }
    frame.flush_when_complete(
        || -> (out: Option<Result<Option<()>, u8>>)
            requires !retired ==> flush.requires(()),
            ensures out.is_some() == !retired, out matches Some(status) ==> flush.ensures((), status),
        { poll_native_retirement_socket(scope_live, retired, flush) },
    )?
}

/// A completed credential frame can flush only under the same recipient
/// and live device checks that guard its write polls.
fn poll_native_mount_issuance_flush<Flush>(
    publication: Result<u64, String>, captured_owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>, socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    reply_uid: Option<&[u8; 32]>, require_uid: bool, scope_live: bool, device_live: bool,
    frame: &crate::native_frame_segments::FrameSegments<'_>, flush: Flush,
) -> (result: Option<Result<Option<()>, u8>>)
    where Flush: FnOnce() -> Result<Option<()>, u8>,
    requires frame.remaining().len() == 0 && scope_live && device_live ==> flush.requires(()),
    ensures
        result matches Some(status) ==> publication.is_ok() && captured_owner == Some(socket_owner)
            && frame.remaining().len() == 0 && scope_live && device_live
            && crate::native_recipient::present_equal(offered.principal, socket.principal)
            && flush.ensures((), status),
        publication.is_err() || captured_owner != Some(socket_owner) || !scope_live || !device_live
            || frame.remaining().len() != 0 ==> result.is_none(),
{
    native_mount_issuance_reply(
        publication, captured_owner, socket_owner, offered, socket,
        socket_uid, current_uid, reply_uid, require_uid, scope_live, device_live,
    )?;
    poll_mount_sync_flush(frame, scope_live, !device_live, flush)
}

/// Replay completed socket writes using the same transitions as the async writer.
pub(crate) fn mount_sync_frame_write_history<'a>(
    prefix: &'a [u8; 4], body: &'a [u8], counts: &[usize],
) -> (result: (crate::native_frame_segments::FrameSegments<'a>, usize))
    ensures
        result.1 <= counts.len(),
        0 <= mount_sync_written(counts@.take(result.1 as int)) <= (prefix@ + body@).len(),
        result.0.remaining() =~= (prefix@ + body@).skip(
            mount_sync_written(counts@.take(result.1 as int))
        ),
        result.1 < counts.len() ==> result.0.remaining().len() == 0
            || counts@[result.1 as int] == 0
            || counts@[result.1 as int] > result.0.offered(),
{
    let mut frame = crate::native_frame_segments::FrameSegments::new(prefix, body);
    let mut index = 0usize;
    while index < counts.len()
        invariant
            index <= counts.len(),
            frame.remaining() =~= (prefix@ + body@).skip(
                mount_sync_written(counts@.take(index as int))
            ),
            0 <= mount_sync_written(counts@.take(index as int)) <= (prefix@ + body@).len(),
        decreases counts.len() - index,
    {
        let Some(offered) = frame.next_write() else {
            return (frame, index);
        };
        let count = counts[index];
        if count == 0 || count > offered.len() {
            return (frame, index);
        }
        let ghost before = frame.remaining();
        let ghost written = mount_sync_written(counts@.take(index as int));
        let progress = frame.record_write(count);
        assert(matches!(progress, crate::native_frame_segments::WriteProgress::Advanced));
        proof {
            let previous = counts@.take(index as int);
            let next = counts@.take(index as int + 1);
            assert(next.drop_last() =~= previous);
            assert(next.last() == count);
            reveal(mount_sync_written);
            assert(mount_sync_written(next) == written + count);
            assert(before.skip(count as int) =~= (prefix@ + body@).skip(written + count));
            assert(written + count <= (prefix@ + body@).len());
            assert(frame.remaining() =~= (prefix@ + body@).skip(mount_sync_written(next)));
        }
        index += 1;
    }
    (frame, index)
}

pub(crate) closed spec fn mount_sync_written(counts: Seq<usize>) -> int
    decreases counts.len(),
{
    if counts.len() == 0 { 0 } else {
        mount_sync_written(counts.drop_last()) + counts.last()
    }
}

fn poll_native_retirement_socket<T, Poll>(scope_live: bool, retired: bool, poll: Poll)
    -> (outcome: Option<Result<Option<T>, u8>>)
    where Poll: FnOnce() -> Result<Option<T>, u8>,
    requires scope_live && !retired ==> poll.requires(()),
    ensures
        !scope_live || retired ==> outcome.is_none(),
        scope_live && !retired ==> (outcome matches Some(value) && poll.ensures((), value)),
{
    let decision = finish_mount_socket_observation(
        Ok(scope_live), retired, false,
        || -> (observed: (Result<Option<T>, u8>, bool))
            requires scope_live && !retired, poll.requires(()),
            ensures poll.ensures((), observed.0), !observed.1,
        { (poll(), false) },
    );
    mount_reply_backend_result(decision)
}

/// Flush only after all bytes of the correlated retirement frame were accepted.
fn flush_encoded_mount_revocation<'a, Encode, Flush>(
    requested: u64, reply: Option<Result<u64, String>>, scope_live: bool, device_live: bool,
    prefix: &'a [u8; 4], body: &'a [u8], counts: &[usize], encode: Encode, flush: Flush,
) -> (out: Option<Result<Option<()>, u8>>)
    where Encode: FnOnce(u64) -> &'a [u8], Flush: FnOnce() -> Result<Option<()>, u8>,
    requires
        scope_live && device_live && (reply matches Some(Ok(id)) && id == requested)
            ==> encode.requires((requested,)) && flush.requires(())
                && forall|bytes: &'a [u8]| #[trigger] encode.ensures((requested,), bytes)
                    ==> bytes@ == body@,
    ensures
        out matches Some(status) ==> scope_live && device_live
            && reply == Some(Ok(requested)) && flush.ensures((), status)
            && exists|bytes: &'a [u8], used: int| encode.ensures((requested,), bytes)
                && bytes@ == body@ && 0 <= used <= counts.len()
                && mount_sync_written(counts@.take(used)) == (prefix@ + body@).len(),
{
    let Some(Ok(id)) = reply else { return None; };
    if id != requested || !scope_live || !device_live { return None; }
    let encoded = encode(id);
    assert(encode.ensures((id,), encoded));
    assert(encoded@ == body@);
    let (frame, used) = mount_sync_frame_write_history(prefix, encoded, counts);
    let status = poll_mount_sync_flush(&frame, scope_live, !device_live, flush)?;
    assert(frame.remaining().len() == 0);
    let ghost written = mount_sync_written(counts@.take(used as int));
    assert(written == (prefix@ + encoded@).len());
    Some(status)
}

/// Carry the completed native frame through the same correlation checks as AdminClient.
/// The caller supplies a decoding contract for the production JSON envelope.
fn receive_mount_revocation_frame<'a, Decode>(
    bytes: &'a [u8], limit: usize, topic: &str, request_id: &str,
    decode: Decode,
) -> (reply: Option<(u128, &'a [u8], &'a str, &'a str)>)
    where Decode: FnOnce(&'a [u8]) -> Option<(&'a str, Option<&'a str>, Result<u128, u8>)>,
    requires
        forall|body: &'a [u8]| bytes.len() >= 4
            && crate::native_frame_segments::declared(bytes@) <= limit
            && 4 + crate::native_frame_segments::declared(bytes@) <= bytes.len()
            && body@ == bytes@.subrange(4, 4 + crate::native_frame_segments::declared(bytes@))
            ==> #[trigger] decode.requires((body,)),
    ensures
        reply matches Some((mount, body, observed_topic, observed_id)) ==> bytes.len() >= 4
            && crate::native_frame_segments::declared(bytes@) <= limit
            && 4 + crate::native_frame_segments::declared(bytes@) <= bytes.len()
            && body@ == bytes@.subrange(4, 4 + crate::native_frame_segments::declared(bytes@))
            && decode.ensures((body,), Some((observed_topic, Some(observed_id), Ok(mount))))
            && observed_topic@ == topic@ && observed_id@ == request_id@,
{
    let crate::native_frame_segments::Incoming::Complete { body, .. } =
        crate::native_frame_segments::incoming(bytes, limit) else { return None; };
    let decoded = decode(body);
    assert(decode.ensures((body,), decoded));
    let (actual_topic, actual_id, outcome) = decoded?;
    if !crate::native_admin_reply::matches_topic(topic, actual_topic) {
        return None;
    }
    let selected = crate::native_admin_reply::select_body(request_id, actual_id, outcome)?;
    let Some(id) = actual_id else { return None; };
    let Ok(mount) = selected else { return None; };
    assert(decode.ensures((body,), Some((actual_topic, Some(id), Ok(mount)))));
    assert(id@ == request_id@);
    Some((mount, body, actual_topic, id))
}

/// Relate a fully accepted writer frame to the exact success read by AdminClient.
fn deliver_mount_revocation_frame<'a, Decode>(
    requested: u128, reply: Option<Result<u128, String>>, scope_live: bool, device_live: bool,
    body: &'a [u8], wire: &'a [u8], counts: &[usize], limit: usize,
    topic: &'a str, request_id: &'a str, decode: Decode,
) -> (delivered: Option<u128>)
    where Decode: FnOnce(&'a [u8]) -> Option<(&'a str, Option<&'a str>, Result<u128, u8>)>,
    requires
        forall|input: &'a [u8]| input@ == body@ ==> #[trigger] decode.requires((input,)),
        forall|input: &'a [u8], decoded: Option<(&'a str, Option<&'a str>, Result<u128, u8>)>|
            input@ == body@ && #[trigger] decode.ensures((input,), decoded)
                ==> decoded == Some((topic, Some(request_id), Ok(requested))),
    ensures
        delivered matches Some(mount) ==> mount == requested && reply == Some(Ok(requested))
            && scope_live && device_live && body.len() <= limit && wire.len() >= 4
            && crate::native_frame_segments::declared(wire@) == body.len()
            && wire@.subrange(4, 4 + body.len() as int) == body@
            && exists|used: int| 0 <= used <= counts.len()
                && mount_sync_written(counts@.take(used)) == wire.len(),
{
    let Some(Ok(mount)) = reply else { return None; };
    if mount != requested || !scope_live || !device_live || body.len() > limit {
        return None;
    }
    let expected_prefix = crate::native_frame_segments::body_prefix(body)?;
    let (frame, used) = mount_sync_frame_write_history(&expected_prefix, body, counts);
    if frame.next_write().is_some() {
        return None;
    }
    let ghost written = mount_sync_written(counts@.take(used as int));
    assert(written == (expected_prefix@ + body@).len());
    let crate::native_frame_segments::Incoming::Complete { body: received, consumed } =
        crate::native_frame_segments::incoming(wire, limit) else { return None; };
    if consumed != wire.len() || received != body {
        return None;
    }
    assert(received@ =~= body@);
    assert(crate::native_frame_segments::declared(wire@) == body.len());
    let (id, checked_body, _, _) = receive_mount_revocation_frame(wire, limit, topic, request_id, decode)?;
    assert(checked_body@ =~= received@);
    assert(id == requested);
    assert(exists|accepted: int| 0 <= accepted <= counts.len()
        && mount_sync_written(counts@.take(accepted)) == wire.len()) by {
        assert(0 <= used as int <= counts.len());
        assert(written == wire.len());
    }
    Some(id)
}

/// Use the mount ID observed by the requesting client in the fresh-boot lookup.
fn restart_after_delivered_mount_revocation<'a, Decode, Table, PendingEmpty, LiveEmpty, Probe, Lookup>(
    requested: u128, reply: Option<Result<u128, String>>, scope_live: bool, device_live: bool,
    body: &'a [u8], wire: &'a [u8], counts: &[usize], limit: usize,
    topic: &'a str, request_id: &'a str, decode: Decode,
    pending: &Table, live: &Table, pending_empty: PendingEmpty, live_empty: LiveEmpty,
    probe: Probe, lookup: Lookup, listener: Result<u64, u8>, policy: Result<(), u8>, missing: u64,
) -> (result: Option<(u128, Result<u64, u64>)>)
    where Decode: FnOnce(&'a [u8]) -> Option<(&'a str, Option<&'a str>, Result<u128, u8>)>,
        PendingEmpty: FnOnce(&&Table) -> bool, LiveEmpty: FnOnce(&&Table) -> bool,
        Probe: FnOnce(&Table, &u128) -> Option<u64>,
        Lookup: FnOnce(&Table, &u128) -> Option<u64>,
    requires
        probe.requires((pending, &requested)),
        pending_empty.requires((&pending,)), live_empty.requires((&live,)),
        live_empty.ensures((&live,), true) ==> lookup.requires((live, &requested)),
        live_empty.ensures((&live,), true) ==> forall|entry: u64|
            !lookup.ensures((live, &requested), Some(entry)),
        forall|input: &'a [u8]| input@ == body@ ==> #[trigger] decode.requires((input,)),
        forall|input: &'a [u8], decoded: Option<(&'a str, Option<&'a str>, Result<u128, u8>)>|
            input@ == body@ && #[trigger] decode.ensures((input,), decoded)
                ==> decoded == Some((topic, Some(request_id), Ok(requested))),
    ensures
        result matches Some((observed, refusal)) ==> observed == requested
            && reply == Some(Ok(requested)) && scope_live && device_live
            && pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), true)
            && listener.is_ok() && policy.is_ok()
            && probe.ensures((pending, &observed), None)
            && lookup.ensures((live, &observed), None) && refusal == Err(missing),
{
    let observed = deliver_mount_revocation_frame(
        requested, reply, scope_live, device_live, body, wire, counts, limit,
        topic, request_id, decode,
    )?;
    let live_row = crate::lease_model::fresh_boot_mount_lookup(
        pending, live, &observed, pending_empty, live_empty,
        |table: &&Table, id: &u128| -> (entry: Option<u64>)
            requires lookup.requires((*table, id)),
            ensures lookup.ensures((*table, id), entry),
        { lookup(*table, id) },
        |_entry: u64| -> (out: Result<u64, u64>) requires false { unreached() },
    )?;
    assert(live_row == Ok(None));
    let claimed = crate::native_ingress::claim_for_ingress(
        (pending, live),
        |_: &(&Table, &Table)| -> (out: Result<u64, u8>) ensures out == listener { listener },
    ).ok()?;
    let configured = claimed.configure(
        |_: &(&Table, &Table)| -> (out: Result<(), u8>) ensures out == policy { policy },
    ).ok()?;
    let (pending_row, Ghost(selected)) = configured.start_on_bus(
        |tables: &(&Table, &Table)| -> (selected: &Table) ensures selected == tables.0 { tables.0 },
        |tables: (&Table, &Table), _: u64, selected: &Table, _: ()| -> (row: Option<u64>)
            requires tables == (pending, live), selected == pending,
                probe.requires((selected, &observed)),
            ensures probe.ensures((pending, &observed), row),
        { probe(selected, &observed) },
    );
    assert(selected == pending);
    let refusal = crate::hosted_shutdown_collection::confirmed_mount_id_is_missing_on_fresh_boot(
        observed, pending_row, None::<u64>, missing,
        |entry: u64| -> (result: Result<u64, u64>) ensures result == Ok(entry) { Ok(entry) },
    )?;
    Some((observed, refusal))
}

/// A retirement ID observed on the wire stays missing through every later
/// reservation covered by the recovered durable allocator history.
fn durable_history_after_delivered_revocation<'a, Decode>(
    requested: u128, reply: Option<Result<u128, String>>, scope_live: bool, device_live: bool,
    body: &'a [u8], wire: &'a [u8], counts: &[usize], limit: usize,
    topic: &'a str, request_id: &'a str, decode: Decode,
    live: &mut std::collections::HashMap<u128, u64>,
    namespace: u64, acknowledged: u64, recovered: u64,
    Ghost(history): Ghost<Seq<(u64, u64)>>, Ghost(indices): Ghost<(int, int)>,
    admissions: &[(u64, u128, u64, bool)],
) -> (out: Option<u128>)
    where Decode: FnOnce(&'a [u8]) -> Option<(&'a str, Option<&'a str>, Result<u128, u8>)>,
    requires
        vstd::std_specs::hash::hash_map_inv(old(live)), !old(live)@.contains_key(requested),
        (requested & 0x3fff_ffff_ffff_ffff) | (((requested >> 64) & 3) << 62) == acknowledged as u128,
        0 <= indices.0 <= indices.1 < history.len(),
        history[indices.0] == (namespace, acknowledged), history[indices.1] == (namespace, recovered),
        forall|i: int| 0 <= i < history.len() - 1 ==>
            (#[trigger] history[i]).0 == history[i + 1].0 && history[i].1 <= history[i + 1].1,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < (#[trigger] admissions@[i]).0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
        forall|input: &'a [u8]| input@ == body@ ==> #[trigger] decode.requires((input,)),
        forall|input: &'a [u8], decoded: Option<(&'a str, Option<&'a str>, Result<u128, u8>)>|
            input@ == body@ && #[trigger] decode.ensures((input,), decoded)
                ==> decoded == Some((topic, Some(request_id), Ok(requested))),
    ensures
        out.is_none() ==> final(live)@ == old(live)@,
        out matches Some(id) ==> id == requested && !final(live)@.contains_key(id)
            && acknowledged <= recovered && reply == Some(Ok(requested)) && scope_live && device_live,
{
    let retired = deliver_mount_revocation_frame(
        requested, reply, scope_live, device_live, body, wire, counts, limit,
        topic, request_id, decode,
    )?;
    let frontier = crate::hosted_mount_generation::recover_mount_sequence_from_history(
        namespace, acknowledged, recovered, Ghost(history), Ghost(indices),
    );
    crate::hosted_mount_id_history::publish_mount_history_without_reviving_retired_id(
        live, retired, acknowledged, frontier, admissions,
    );
    Some(retired)
}

/// Reserve the first replacement from the recovered System watermark.
/// The retired ID stays absent and publication requires the advancing CAS.
fn reserve_after_delivered_revocation<'a, P: Ord, Decode, Checkpoint, Publish>(
    requested: u128, reply: Option<Result<u128, String>>, scope_live: bool, device_live: bool,
    body: &'a [u8], wire: &'a [u8], counts: &[usize], limit: usize,
    topic: &'a str, request_id: &'a str, decode: Decode,
    live: &mut std::collections::HashMap<u128, u64>,
    recovered: &crate::hosted_recovered_roots::Loaded<P>, system: &P,
    captured_root: crate::RootState, overlay: &crate::overlay::OverlayMap, checkpoint: Checkpoint,
    namespace: u64, acknowledged: u64, frontier: u64,
    allocation: u64, pending: bool, checked_registry: Result<(), u8>,
    observed: Result<Option<Vec<u8>>, u8>, publish: Publish,
    missing: u8, mismatch: u8, absent: u8, malformed: u8, exhausted: u8,
) -> (out: Option<Result<Option<u128>, u8>>)
    where Decode: FnOnce(&'a [u8]) -> Option<(&'a str, Option<&'a str>, Result<u128, u8>)>,
        Checkpoint: FnOnce(crate::RootState, &[u8]) -> Result<Option<Vec<u8>>, u8>,
        Publish: FnOnce(crate::RootState, Vec<crate::kv_replacement::Replacement>) -> Result<bool, u8>,
    requires
        vstd::std_specs::hash::hash_map_inv(old(live)), !old(live)@.contains_key(requested),
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        namespace < (1u64 << 58),
        (((requested >> 80) << 10) | ((requested >> 66) & 0x3ff)) == namespace as u128,
        (requested & 0x3fff_ffff_ffff_ffff) | (((requested >> 64) & 3) << 62) == acknowledged as u128,
        forall|key: &[u8]| key@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] checkpoint.requires((captured_root, key)),
        forall|key: &[u8], row: Vec<u8>| key@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] checkpoint.ensures((captured_root, key), Ok(Some(row)))
            ==> frontier >= acknowledged
                && crate::mount_watermark_codec::decoded_mount_watermark(row@) == Some((namespace, frontier)),
        overlay.value_at(crate::hosted_mount_generation::mount_watermark_address()) matches Some(Some(row))
            ==> frontier >= acknowledged
                && crate::mount_watermark_codec::decoded_mount_watermark(row@) == Some((namespace, frontier)),
        forall|rows: Vec<crate::kv_replacement::Replacement>|
            rows.len() == 1 && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] publish.requires((captured_root, rows)),
        forall|input: &'a [u8]| input@ == body@ ==> #[trigger] decode.requires((input,)),
        forall|input: &'a [u8], decoded: Option<(&'a str, Option<&'a str>, Result<u128, u8>)>|
            input@ == body@ && #[trigger] decode.ensures((input,), decoded)
                ==> decoded == Some((topic, Some(request_id), Ok(requested))),
    ensures
        !(out matches Some(Ok(Some(_)))) ==> final(live)@ == old(live)@,
        !final(live)@.contains_key(requested),
        out matches Some(Ok(Some(id))) ==> id != requested
            && final(live)@ == old(live)@.insert(id, allocation)
            && recovered.roots@.get(*system) == Some(captured_root)
            && acknowledged <= frontier && reply == Some(Ok(requested))
            && (observed matches Ok(Some(old))
                && crate::mount_watermark_codec::decoded_mount_watermark(old@) == Some((namespace, frontier)))
            && exists|rows: Vec<crate::kv_replacement::Replacement>|
                #[trigger] publish.ensures((captured_root, rows), Ok(true))
                && rows.len() == 1
                && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
                && (rows@[0].fields().1 matches Some(next)
                    && crate::mount_watermark_codec::decoded_mount_watermark(next)
                        == Some((namespace, (frontier + 1) as u64))),
{
    let retired = deliver_mount_revocation_frame(
        requested, reply, scope_live, device_live, body, wire, counts, limit,
        topic, request_id, decode,
    )?;
    let watermark = crate::hosted_mount_generation::read_later_mount_watermark(
        recovered, system, captured_root, overlay, checkpoint,
        namespace, acknowledged, missing, mismatch, absent, malformed,
    ).ok()?;
    if watermark.sequence != frontier { return None; }
    let commit = |_: Vec<u8>, _: Vec<u8>| -> (out: Result<bool, u8>)
        ensures out == Ok(true) ==> (observed matches Ok(Some(old))
            && crate::mount_watermark_codec::decoded_mount_watermark(old@) == Some((namespace, frontier)))
            && exists|rows: Vec<crate::kv_replacement::Replacement>|
                #[trigger] publish.ensures((captured_root, rows), Ok(true))
                && rows.len() == 1
                && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
                && (rows@[0].fields().1 matches Some(next)
                    && crate::mount_watermark_codec::decoded_mount_watermark(next)
                        == Some((namespace, (frontier + 1) as u64))),
    {
        let accepted = crate::hosted_mount_generation::acknowledge_native_watermark_cas(
            captured_root, namespace, frontier, observed, exhausted, publish,
        )?;
        Ok(matches!(accepted, Some(true)))
    };
    let replacement = crate::hosted_mount_id_history::reserve_and_publish_after_recovery(
        live, retired, namespace, acknowledged, watermark.namespace, watermark.sequence,
        allocation, pending, checked_registry, exhausted, commit,
    );
    proof {
        if replacement matches Ok(Some(_)) {
            let (expected, replacement_row) = choose|expected: Vec<u8>, replacement_row: Vec<u8>|
                #[trigger] commit.ensures((expected, replacement_row), Ok(true))
                && crate::mount_watermark_codec::decoded_mount_watermark(expected@) == Some((namespace, frontier))
                && crate::mount_watermark_codec::decoded_mount_watermark(replacement_row@)
                    == Some((namespace, (frontier + 1) as u64));
            assert(commit.ensures((expected, replacement_row), Ok(true)));
        }
    }
    Some(replacement)
}

/// Replay accepted writes for the exact encoded credential before
/// admitting its final flush. Counts describe prior accepted writes.
fn flush_encoded_mount_issuance<'a, Encode, Flush>(
    publication: Result<u64, String>, captured_owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>, socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    reply_uid: Option<&[u8; 32]>, require_uid: bool, scope_live: bool, device_live: bool,
    counts: &[usize], encode: Encode, flush: Flush,
) -> (result: Option<Result<Option<()>, u8>>)
    where Encode: FnOnce(u64) -> &'a [u8], Flush: FnOnce() -> Result<Option<()>, u8>,
    requires publication matches Ok(credential) ==> encode.requires((credential,)),
        scope_live && device_live ==> flush.requires(()),
    ensures
        result matches Some(status) ==> flush.ensures((), status)
            && captured_owner == Some(socket_owner) && scope_live && device_live
            && exists|credential: u64, body: &'a [u8], prefix: [u8; 4], accepted: int|
                publication == Ok(credential) && encode.ensures((credential,), body)
                && crate::native_frame_segments::declared(prefix@) == body.len()
                && 0 <= accepted <= counts.len()
                && (prefix@ + body@).skip(mount_sync_written(counts@.take(accepted))).len() == 0,
        publication.is_err() || captured_owner != Some(socket_owner) || !scope_live || !device_live
            ==> result.is_none(),
{
    let credential = native_mount_issuance_reply(
        publication, captured_owner, socket_owner, offered, socket, socket_uid,
        current_uid, reply_uid, require_uid, scope_live, device_live,
    )?;
    let body = encode(credential);
    assert(encode.ensures((credential,), body));
    let prefix = crate::native_frame_segments::body_prefix(body)?;
    let (frame, accepted) = mount_sync_frame_write_history(&prefix, body, counts);
    let result = poll_mount_sync_flush(&frame, scope_live, !device_live, flush);
    proof {
        if result.is_some() {
            assert((prefix@ + body@).skip(mount_sync_written(counts@.take(accepted as int))).len() == 0);
        }
    }
    result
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
