//! Carry a single observed sync reply through the native FIFO and guarded writer.

use super::{
    SyncSocketEvent, complete_dequeued_sync_reply, enqueue_selected_sync_reply,
    offer_sync_event_to_its_kernel_bus, serialize_mount_sync_reply, sync_queue_recipient, sync_reply_requires_guest_ticket,
};
use super::sync_reply_delivery::{
    MountFlushPoll, MountWritePoll, flush_completed, write_prefix_authorized,
    write_prefix_bytes, write_prefix_segment_bounded,
};
use crate::native_delivery_queue::DeliveryQueue;
use vstd::prelude::*;

verus! {

// The permanent bus observer uses the default accept-all filter. Carry the
// publication input through subscriber dispatch and the bus-aware callback.
fn notify_permanent_sync_observer<'event, 'bus, Event, Bus, Notify, Observed>(
    event: &'event Event, bus: &'bus Bus, notify: Notify,
) -> (out: Observed)
    where Notify: FnOnce(&'event Event, &'bus Bus) -> Observed,
    requires notify.requires((event, bus)),
    ensures notify.ensures((event, bus), out),
{
    crate::bus_publication::notify_observers(
        event, bus,
        |published: &'event Event, publisher: &'bus Bus| -> (out: Observed)
            requires published == event, publisher == bus,
            ensures notify.ensures((event, bus), out),
        {
            let observed = crate::bus_publication::notify_subscriber(
                published,
                |_: &'event Event| -> (accepted: bool)
                    ensures accepted
                { true },
                |accepted: &'event Event| -> (out: Observed)
                    requires accepted == event,
                    ensures notify.ensures((event, bus), out),
                { crate::bus_publication::notify_observers(accepted, publisher, notify) },
            );
            match observed {
                Some(output) => output,
                None => { assert(false); unreached() },
            }
        },
    )
}

// The same serialized, stamped event goes to broadcast and to the registry.
fn publish_serialized_sync_to_kernel_bus<'request, Payload, Bus, Guard, Receipt, Error, Encode, Send, Notify>(
    requested: u128, joined: Result<Result<u128, u8>, u8>, request_id: Option<&'request str>,
    owner: Option<u128>, uid: Option<[u8; 32]>, encode: Encode, bus: &Bus,
    principal: Vec<u8>, device: Option<Vec<u8>>, registration: Option<u128>, source: u128,
    configured: Option<u64>, publisher: u64, public_transport: bool, guard: Option<Guard>,
    sequence: u64, send: Send, notify: Notify,
) -> (serialized: bool)
    where Encode: FnOnce((Option<&'request str>, Result<u128, u8>)) -> Result<Payload, Error>,
        Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
    requires
        forall|body: Result<u128,u8>| encode.requires(((request_id, body),)),
        forall|event: SyncSocketEvent<Payload>| send.requires((bus, &event)),
        forall|event: SyncSocketEvent<Payload>, receipt: Receipt|
            #[trigger] send.ensures((bus, &event), receipt)
                ==> notify.requires((&event, bus, &receipt)),
    ensures serialized && configured == Some(publisher) && public_transport && guard.is_some()
        ==> exists|event: SyncSocketEvent<Payload>,
                   receipt: Receipt, body: Result<u128,u8>|
            #[trigger] send.ensures((bus, &event), receipt)
            && #[trigger] notify.ensures((&event, bus, &receipt), ())
            && #[trigger] encode.ensures(((request_id, body),), Ok(event.body.1))
            && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
            && event.body.2 == principal && event.body.3 == device && event.body.4 == registration && event.body.5 == source && !event.body.6
            && event.recipient == (owner, uid) && event.stamp == configured && event.sequence == sequence
            && body == match joined {
                Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                Ok(Err(error)) => Err(error),
                Err(_) => Err(2),
            },
{
    use crate::hosted_mount_revoke_reply::MountReplyEvent;
    let ghost ready = configured == Some(publisher) && public_transport && guard.is_some();
    let offer = |recipient: (Option<u128>, Option<[u8; 32]>), payload: Payload|
        ensures ready ==> exists|event: SyncSocketEvent<Payload>, receipt: Receipt|
            #[trigger] send.ensures((bus, &event), receipt)
            && #[trigger] notify.ensures((&event, bus, &receipt), ())
            && event.body.1 == payload
            && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
            && event.body.2 == principal && event.body.3 == device && event.body.4 == registration && event.body.5 == source && !event.body.6
            && event.recipient == recipient
            && event.stamp == configured && event.sequence == sequence,
    {
        let offered = MountReplyEvent {
            body: ("astrid.v1.admin.response.storage.mount.sync".to_owned(), payload, principal, device, registration, source, false),
            recipient,
            stamp: None,
            sequence: 0,
        };
        let send_and_notify = |selected_bus: &Bus, event: SyncSocketEvent<Payload>|
            -> (receipt: Receipt)
            requires selected_bus == bus,
            ensures send.ensures((bus, &event), receipt) && notify.ensures((&event, bus, &receipt), ()),
        {
            let receipt = send(selected_bus, &event);
            notify_permanent_sync_observer(
                &event, selected_bus,
                |observed: &SyncSocketEvent<Payload>, observed_bus: &Bus|
                    requires observed == &event, observed_bus == bus,
                    ensures notify.ensures((observed, observed_bus, &receipt), ()),
                { notify(observed, observed_bus, &receipt); },
            );
            receipt
        };
        let result = offer_sync_event_to_its_kernel_bus(
            bus, offered, configured, publisher, public_transport, guard, sequence, send_and_notify,
        );
        proof {
            if let Some(receipt) = &result {
                let event = choose|event: SyncSocketEvent<Payload>|
                    #[trigger] send_and_notify.ensures((bus, event), *receipt)
                    && event.body.1 == payload
                    && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
                    && event.body.2 == principal && event.body.3 == device && event.body.4 == registration && event.body.5 == source && !event.body.6
                    && event.recipient == recipient
                    && event.stamp == configured && event.sequence == sequence;
                assert(send.ensures((bus, &event), *receipt));
                assert(notify.ensures((&event, bus, receipt), ()));
            }
        }
        assert(ready ==> result.is_some());
    };
    let serialized = serialize_mount_sync_reply(requested, joined, request_id, owner, uid, encode, offer);
    proof {
        if serialized && ready {
            let (payload, body) = choose|payload: Payload, body: Result<u128,u8>|
                #[trigger] offer.ensures(((owner, uid), payload), ())
                && #[trigger] encode.ensures(((request_id, body),), Ok(payload))
                && body == match joined {
                    Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(2),
                };
            let (event, receipt) = choose|event: SyncSocketEvent<Payload>, receipt: Receipt|
                #[trigger] send.ensures((bus, &event), receipt)
                && #[trigger] notify.ensures((&event, bus, &receipt), ())
                && event.body.1 == payload
                && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
                && event.body.2 == principal && event.body.3 == device && event.body.4 == registration && event.body.5 == source && !event.body.6
                && event.recipient == (owner, uid)
                && event.stamp == configured && event.sequence == sequence;
            assert(encode.ensures(((request_id, body),), Ok(event.body.1)));
            assert(send.ensures((bus, &event), receipt));
        }
    }
    serialized
}

pub(super) fn prepare_admitted_sync_queue_event<Payload>(
    event: SyncSocketEvent<Payload>, client: &crate::native_recipient::Address<'_>,
) -> (queued: Option<SyncSocketEvent<Payload>>)
    requires crate::native_topic_policy::requires_mount_reply_publisher_spec(
        vstd::utf8::encode_utf8(event.body.0@),
    ),
    ensures queued matches Some(reply) ==> reply == event && sync_queue_recipient(event, client),
{
    crate::native_topic_policy::admit_queue_event(
        event,
        |candidate: &SyncSocketEvent<Payload>| -> (admitted: bool)
            ensures admitted ==> sync_queue_recipient(*candidate, client),
        {
            let target = crate::native_recipient::Address {
                principal: Some(candidate.body.2.as_slice()),
                uid: match candidate.recipient.1.as_ref() {
                    Some(uid) => Some(uid.as_slice()),
                    None => None,
                },
                device: match candidate.body.3.as_ref() {
                    Some(device) => Some(device.as_slice()),
                    None => None,
                },
                registration: candidate.body.4,
                session: None,
            };
            crate::native_recipient::admits(
                &target, client, true, false, crate::native_recipient::FrameKind::Ordinary,
            )
        },
        |candidate: SyncSocketEvent<Payload>| -> (prepared: SyncSocketEvent<Payload>)
            requires candidate == event,
            ensures prepared == candidate,
        {
            crate::native_topic_policy::prepare_routed_event(
                candidate,
                |observed: &SyncSocketEvent<Payload>| -> (preserved: bool)
                    ensures preserved == crate::native_topic_policy::requires_mount_reply_publisher_spec(
                        vstd::utf8::encode_utf8(observed.body.0@),
                    ),
                { crate::native_topic_policy::requires_mount_reply_publisher(observed.body.0.as_str().as_bytes()) },
                |event: SyncSocketEvent<Payload>| -> (out: SyncSocketEvent<Payload>)
                    requires false
                { event },
            )
        },
    )
}

fn deliver_observed_sync_reply<'wire, 'request, Payload, Frame, Bus, Receipt, Notify, Observe, Match, Build, Encode, Decode, PayloadEncoder, PayloadError>(
    queue: &mut DeliveryQueue<SyncSocketEvent<Payload>>,
    published: SyncSocketEvent<Payload>, bus: &Bus, receipt: &Receipt,
    notify: &Notify, observe: Observe, registry_live: bool, publisher: Option<u64>, owner: u128,
    client: &crate::native_recipient::Address<'_>,
    matches: Match, ahead: usize, charge: usize, slots: usize, budget: usize,
    schedule: &[bool], arrivals: Vec<(SyncSocketEvent<Payload>, usize, bool)>,
    captured: Option<&[u8; 32]>, current: Option<&[u8; 32]>, require_uid: bool,
    build: Build, encode: Encode, writes: &[MountWritePoll], flushes: &[MountFlushPoll],
    wire: &'wire [u8], chunks: &[&[u8]], read_limit: usize, expected_id: &'request str, decode: Decode,
    payload_encoder: &PayloadEncoder,
    Ghost(request): Ghost<(u128, Result<Result<u128, u8>, u8>, Result<u128, u8>)>,
) -> (delivery: (Option<Result<u128, u8>>, Ghost<Option<(Vec<u8>, usize, usize, [u8; 4])>>, Ghost<(bool, bool)>))
    where Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
        Observe: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt) -> bool,
        Match: FnOnce(&SyncSocketEvent<Payload>) -> bool,
        Build: FnOnce(&String, &Payload, u128, Option<&Vec<u8>>, Option<u128>) -> Frame,
        Encode: FnOnce(Frame) -> Result<Vec<u8>, u8>,
        Decode: FnOnce(&'wire [u8]) -> Result<(&'wire str, Option<&'wire str>, Result<u128, u8>), ()>,
        PayloadEncoder: FnOnce((Option<&'request str>, Result<u128, u8>)) -> Result<Payload, PayloadError>,
    requires request.2 == match request.1 {
            Ok(Ok(id)) => if id == request.0 { Ok(id) } else { Err(1) },
            Ok(Err(error)) => Err(error),
            Err(_) => Err(2),
        },
        payload_encoder.ensures(((Some(expected_id), request.2),), Ok(published.body.1)),
        old(queue).contents().len() == ahead, ahead < usize::MAX,
        notify.ensures((&published, bus, receipt), ()), observe.requires((&published, bus, receipt)),
        matches.requires((&published,)),
        forall|event: &SyncSocketEvent<Payload>| *event == published ==> build.requires((
            &event.body.0, &event.body.1, event.body.5,
            Some(&event.body.2), event.recipient.0,
        )),
        forall|event: &SyncSocketEvent<Payload>, frame: Frame| *event == published
            && #[trigger] build.ensures((&event.body.0, &event.body.1, event.body.5,
                Some(&event.body.2), event.recipient.0), frame)
            ==> encode.requires((frame,)),
        forall|bytes: &'wire [u8]| decode.requires((bytes,)),
        forall|frame: Frame, encoded: Vec<u8>, bytes: &'wire [u8],
            topic: &'wire str, echoed: Option<&'wire str>, reply: Result<u128, u8>|
            #[trigger] build.ensures((&published.body.0, &published.body.1, published.body.5,
                Some(&published.body.2), published.recipient.0), frame)
            && #[trigger] encode.ensures((frame,), Ok(encoded))
            && bytes@ == encoded@
            && #[trigger] decode.ensures((bytes,), Ok((topic, echoed, reply)))
            ==> reply == request.2,
    ensures delivery.0 matches Some(reply) ==> reply == request.2
            && (reply.is_ok() ==> reply == Ok(request.0) && request.1 == Ok(Ok(request.0))),
        !registry_live ==> !delivery.2@.0,
        !delivery.2@.1 ==>
            delivery.0.is_none() && delivery.1@.is_none()
            && final(queue).contents() == old(queue).contents()
            && final(queue).retained() == old(queue).retained()
            && final(queue).terminal() == old(queue).terminal(),
        delivery.2@.1 ==> delivery.2@.0,
        delivery.2@.0 ==> registry_live && observe.ensures((&published, bus, receipt), true),
        registry_live && !delivery.2@.0 ==> observe.ensures((&published, bus, receipt), false),
        delivery.1@ matches Some((bytes, used, flushed, prefix)) ==>
        delivery.2@.1 && registry_live && notify.ensures((&published, bus, receipt), ()) && observe.ensures((&published, bus, receipt), true)
        && published.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
        && !final(queue).terminal() && sync_queue_recipient(published, client)
        && !sync_reply_requires_guest_ticket(published)
        && publisher.is_some() && published.stamp == publisher
        && published.recipient.0 == Some(owner)
        && (match captured {
            Some(uid) => (current matches Some(live) && live@ == uid@)
                && (published.recipient.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && published.recipient.1.is_none(),
        })
        && (exists|frame: Frame| #[trigger] build.ensures((
            &published.body.0, &published.body.1, published.body.5,
            Some(&published.body.2), published.recipient.0,
        ), frame) && #[trigger] encode.ensures((frame,), Ok(bytes)))
        && write_prefix_authorized(writes@, used as int)
        && write_prefix_segment_bounded(writes@, used as int, bytes@.len() as int + 4)
        && write_prefix_bytes(writes@, used as int) == bytes@.len() + 4
        && crate::native_frame_segments::declared(prefix@) == bytes.len()
        && flush_completed(flushes@, flushed as int),
        match delivery.0 {
            Some(reply) => match delivery.1@ {
                Some(written) => exists|bytes: &'wire [u8], topic: &'wire str, echoed: Option<&'wire str>|
                    #[trigger] decode.ensures((bytes,), Ok((topic, echoed, reply)))
                    && topic@ == "astrid.v1.admin.response.storage.mount.sync"@
                    && (echoed matches Some(id) && id@ == expected_id@)
                    && bytes@ == written.0@ && wire.len() >= 4 && wire@ == written.3@ + bytes@
                    && bytes.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
                    && crate::native_frame_segments::declared(wire@) == bytes.len()
                    && super::sync_reply_delivery::mount_body_observed(chunks@, bytes@)
                    && flush_completed(flushes@, written.2 as int),
                None => false,
            },
            None => true,
        },
{
    let admit_to_registry = |event: &SyncSocketEvent<Payload>| -> (accepted: bool)
        requires *event == published,
        ensures accepted ==> registry_live,
            registry_live ==> observe.ensures((event, bus, receipt), accepted),
    {
        let notify_registry = |observed: &SyncSocketEvent<Payload>, publisher: &Bus| -> (accepted: bool)
            requires observed == event, publisher == bus,
            ensures accepted ==> registry_live,
            registry_live ==> observe.ensures((event, bus, receipt), accepted),
        {
            let registry = if registry_live { Some(()) } else { None };
            crate::native_topic_policy::route_to_live_registry(
                observed, registry,
                |_: (), selected: &SyncSocketEvent<Payload>| -> (accepted: bool)
                    requires selected == event,
                    ensures observe.ensures((event, bus, receipt), accepted),
                { observe(selected, publisher, receipt) },
            ).unwrap_or(false)
        };
        notify_permanent_sync_observer(event, bus, notify_registry)
    };
    let Some(observed) = crate::bus_publication::matching_event(published, admit_to_registry)
        else {
            assert(admit_to_registry.ensures((&published,), false));
            return (None, Ghost(None), Ghost((false, false)));
        };
    assert(observed == published);
    assert(admit_to_registry.ensures((&published,), true));
    let (dequeued, Ghost(recipient_admitted)) = enqueue_selected_sync_reply(
        queue, observed, publisher, owner, matches, client,
        ahead, charge, slots, budget, schedule, arrivals,
    );
    let Some(dequeued) = dequeued else {
        return (None, Ghost(None), Ghost((true, recipient_admitted)));
    };
    let project = |event: &SyncSocketEvent<Payload>| -> (out: Result<Frame, u8>)
        requires *event == published,
        ensures out matches Ok(frame)
            && build.ensures((&event.body.0, &event.body.1, event.body.5,
                Some(&event.body.2), event.recipient.0), frame),
    {
        let payload = crate::native_frame_segments::select_wire_payload(
            Some(&event.body.1),
            |raw: &Payload| -> (preserved: &Payload) ensures preserved == raw { raw },
            || -> (fallback: Result<&Payload, u8>) requires false { Err(0) },
        )?;
        let fields = crate::native_frame_segments::wire_fields(
            &event.body.0, payload, event.body.5,
            Some(&event.body.2), event.recipient.0,
        );
        Ok(crate::native_frame_segments::build_wire_object(fields, build))
    };
    let result = complete_dequeued_sync_reply(
        dequeued, owner, captured, current, require_uid, project, encode, writes, flushes,
    );
    let ghost encoded_frame = if let Some((bytes, _, _, _)) = &result {
            let frame = choose|frame: Frame| #[trigger] project.ensures((&published,), Ok(frame))
                && #[trigger] encode.ensures((frame,), Ok(*bytes));
            assert(build.ensures((&published.body.0, &published.body.1, published.body.5,
                Some(&published.body.2), published.recipient.0), frame));
            Some(frame)
    } else { None };
    let write = || -> (written: Option<(Vec<u8>,usize,usize,[u8;4])>)
        ensures written == result
    { result };
    let out = read_sync_writer_result(write, wire, chunks, read_limit, expected_id, decode, writes, flushes);
    assert(out.1@ == result);
    proof {
        if let Some(reply) = out.0 {
            let written = out.1@.unwrap();
            let frame = encoded_frame.unwrap();
            let (bytes, topic, echoed) = choose|bytes: &'wire [u8], topic: &'wire str, echoed: Option<&'wire str>|
                #[trigger] decode.ensures((bytes,), Ok((topic, echoed, reply)))
                && topic@ == "astrid.v1.admin.response.storage.mount.sync"@
                && (echoed matches Some(id) && id@ == expected_id@)
                && bytes@ == written.0@ && wire.len() >= 4 && wire@ == written.3@ + bytes@
                && bytes.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
                && crate::native_frame_segments::declared(wire@) == bytes.len()
                && super::sync_reply_delivery::mount_body_observed(chunks@, bytes@)
                && flush_completed(flushes@, written.2 as int);
            assert(build.ensures((&published.body.0, &published.body.1, published.body.5,
                Some(&published.body.2), published.recipient.0), frame));
            assert(encode.ensures((frame,), Ok(written.0)));
            assert(decode.ensures((bytes,), Ok((topic, echoed, reply))));
        }
    }
    (out.0, out.1, Ghost((true, recipient_admitted)))
}

// Accept the correlated response only from the body completed by the guarded writer.
fn read_delivered_sync_reply<'a, Body: Copy, Decode>(
    delivery: Option<(Vec<u8>, usize, usize, [u8; 4])>, frame: &'a [u8],
    chunks: &[&[u8]], limit: usize, expected_id: &str, decode: Decode,
    writes: &[MountWritePoll], flushes: &[MountFlushPoll],
) -> (out: Option<Body>)
    where Decode: FnOnce(&'a [u8]) -> Result<(&'a str, Option<&'a str>, Body), ()>,
    requires forall|bytes: &'a [u8]| decode.requires((bytes,)),
        delivery matches Some((bytes, used, flushed, prefix)) ==>
            write_prefix_authorized(writes@, used as int)
            && write_prefix_segment_bounded(writes@, used as int, bytes@.len() as int + 4)
            && write_prefix_bytes(writes@, used as int) == bytes@.len() + 4
            && crate::native_frame_segments::declared(prefix@) == bytes.len()
            && flush_completed(flushes@, flushed as int),
    ensures out matches Some(reply) ==> delivery matches Some(written)
        && exists|bytes: &'a [u8], topic: &'a str, echoed: Option<&'a str>|
            #[trigger] decode.ensures((bytes,), Ok((topic, echoed, reply)))
            && topic@ == "astrid.v1.admin.response.storage.mount.sync"@
            && (echoed matches Some(id) && id@ == expected_id@)
            && bytes@ == written.0@ && frame.len() >= 4 && frame@ == written.3@ + bytes@
            && bytes.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
            && crate::native_frame_segments::declared(frame@) == bytes.len()
            && super::sync_reply_delivery::mount_body_observed(chunks@, bytes@)
            && write_prefix_authorized(writes@, written.1 as int)
            && write_prefix_segment_bounded(writes@, written.1 as int, bytes@.len() as int + 4)
            && write_prefix_bytes(writes@, written.1 as int) == bytes@.len() + 4
            && flush_completed(flushes@, written.2 as int),
{
    let written = delivery?;
    let ghost completed = written;
    if frame.len() < 4 || frame.split_at(4).0 != written.3.as_slice() {
        return None;
    }
    assert(frame@.take(4) =~= written.3@);
    let out = crate::hosted_mount_registry::hosted_mount_profile_invalidation::restart_wire::read_flushed_restart_reply(
        (written.0, written.1, written.2), frame, limit, chunks, "astrid.v1.admin.response.storage.mount.sync", expected_id, decode,
    );
    proof {
        if let Some(reply) = &out {
            let (bytes, topic, echoed) = choose|bytes: &'a [u8], topic: &'a str, echoed: Option<&'a str>|
                #[trigger] decode.ensures((bytes,), Ok((topic, echoed, *reply)))
                && topic@ == "astrid.v1.admin.response.storage.mount.sync"@
                && (echoed matches Some(id) && id@ == expected_id@)
                && bytes@ == completed.0@ && frame.len() >= 4 && frame@.skip(4) == bytes@
                && bytes.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
                && crate::native_frame_segments::declared(frame@) == bytes.len()
                && super::sync_reply_delivery::mount_body_observed(chunks@, bytes@);
            assert(frame@ =~= completed.3@ + bytes@);
            assert(write_prefix_bytes(writes@, completed.1 as int) == bytes@.len() + 4);
            assert(decode.ensures((bytes,), Ok((topic, echoed, *reply))));
        }
    }
    out
}

/// Run the client reader only against the result returned by the guarded writer.
fn read_sync_writer_result<'a, Body: Copy, Decode, Write>(
    write: Write, frame: &'a [u8], chunks: &[&[u8]], limit: usize,
    expected_id: &str, decode: Decode, writes: &[MountWritePoll], flushes: &[MountFlushPoll],
) -> (out: (Option<Body>, Ghost<Option<(Vec<u8>, usize, usize, [u8; 4])>>))
    where Write: FnOnce() -> Option<(Vec<u8>, usize, usize, [u8; 4])>,
        Decode: FnOnce(&'a [u8]) -> Result<(&'a str, Option<&'a str>, Body), ()>,
    requires write.requires(()),
        forall|bytes: &'a [u8]| decode.requires((bytes,)),
        forall|receipt: Option<(Vec<u8>,usize,usize,[u8;4])>| #[trigger] write.ensures((), receipt)
            ==> match receipt {
                Some((bytes, used, flushed, prefix)) =>
                    write_prefix_authorized(writes@, used as int)
                    && write_prefix_segment_bounded(writes@, used as int, bytes@.len() as int + 4)
                    && write_prefix_bytes(writes@, used as int) == bytes@.len() + 4
                    && crate::native_frame_segments::declared(prefix@) == bytes.len()
                    && flush_completed(flushes@, flushed as int),
                None => true,
            },
    ensures write.ensures((), out.1@),
        match out.0 {
            Some(reply) => match out.1@ {
                Some(written) => exists|bytes: &'a [u8], topic: &'a str, echoed: Option<&'a str>|
                    #[trigger] decode.ensures((bytes,), Ok((topic, echoed, reply)))
                    && topic@ == "astrid.v1.admin.response.storage.mount.sync"@
                    && (echoed matches Some(id) && id@ == expected_id@)
                    && bytes@ == written.0@ && frame.len() >= 4 && frame@ == written.3@ + bytes@
                    && bytes.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
                    && crate::native_frame_segments::declared(frame@) == bytes.len()
                    && super::sync_reply_delivery::mount_body_observed(chunks@, bytes@)
                    && flush_completed(flushes@, written.2 as int),
                None => false,
            },
            None => true,
        },
{
    let written = write();
    assert(write.ensures((), written));
    let ghost completed = written;
    let result = read_delivered_sync_reply(
        written, frame, chunks, limit, expected_id, decode, writes, flushes,
    );
    (result, Ghost(completed))
}

/// A client success cannot name a different mount from the checked worker join.
proof fn correlate_published_sync_outcome<'request, Payload, Frame, Error, Encode, Build, Wire, Decode>(
    requested: u128, joined: Result<Result<u128, u8>, u8>, expected_id: &'request str,
    published: SyncSocketEvent<Payload>, encoded: Frame, body: Result<u128, u8>,
    bytes: &[u8], wire_bytes: Vec<u8>, topic: &str, echoed: Option<&str>, reply: Result<u128, u8>,
    encode: &Encode, build: &Build, wire: &Wire, decode: &Decode,
)
    where Encode: FnOnce((Option<&'request str>, Result<u128, u8>)) -> Result<Payload, Error>,
        Build: FnOnce(&String, &Payload, u128, Option<&Vec<u8>>, Option<u128>) -> Frame,
        Wire: FnOnce(Frame) -> Result<Vec<u8>, u8>,
        Decode: FnOnce(&[u8]) -> Result<(&str, Option<&str>, Result<u128, u8>), ()>,
    requires
        body == match joined {
            Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
            Ok(Err(error)) => Err(error),
            Err(_) => Err(2),
        },
        encode.ensures(((Some(expected_id), body),), Ok(published.body.1)),
        build.ensures((&published.body.0, &published.body.1, published.body.5,
            Some(&published.body.2), published.recipient.0), encoded),
        wire.ensures((encoded,), Ok(wire_bytes)), bytes@ == wire_bytes@,
        decode.ensures((bytes,), Ok((topic, echoed, reply))),
        forall|input: &[u8], decoded_topic: &str, decoded_id: Option<&str>, decoded: Result<u128,u8>|
            input@ == wire_bytes@ && #[trigger] decode.ensures((input,), Ok((decoded_topic, decoded_id, decoded)))
            ==> decoded == body && decoded_topic@ == published.body.0@
                && (decoded_id matches Some(id) && id@ == expected_id@),
    ensures reply == body,
        reply.is_ok() ==> reply == Ok(requested) && joined == Ok(Ok(requested)),
        topic@ == published.body.0@ && (echoed matches Some(id) && id@ == expected_id@),
{
    assert(decode.ensures((bytes,), Ok((topic, echoed, reply))));
}

}
