//! Bind explicit native mount revocation results to the correlated reply.
use vstd::prelude::*;

verus! {

// A delivery path can render success only for the requested mount ID.
// An error from retirement is carried through the receipt identity check.
fn verify_explicit_mount_reply_receipt<Reply, Render, Refuse>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    render: Render, refuse: Refuse,
) -> (reply: Reply)
    where Render: FnOnce(u128) -> Reply, Refuse: FnOnce(String) -> Reply,
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
    ensures match retired {
        Ok(id) if id == requested => render.ensures((requested,), reply),
        Ok(_) => refuse.ensures((wrong_receipt,), reply),
        Err(error) => refuse.ensures((error,), reply),
    },
{
    let checked = crate::mount_shutdown::check_retirement(
        &requested, retired,
        |receipt: &u128| -> (subject: u128) ensures subject == *receipt { *receipt },
        || -> (error: String) ensures error == wrong_receipt { wrong_receipt },
    );
    crate::mount_retirement::render_management_result(checked, render, refuse)
}

// Carry the checked management result into the same request-correlated
// envelope that production sends to the serializer.
fn correlate_explicit_mount_retirement_reply<Body, Envelope, Render, Refuse, Wrap>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    request_id: Option<u64>, render: Render, refuse: Refuse, wrap: Wrap,
) -> (envelope: Envelope)
    where Render: FnOnce(u128) -> Body, Refuse: FnOnce(String) -> Body,
        Wrap: FnOnce(Option<u64>, Body) -> Envelope,
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
        forall|body: Body| wrap.requires((request_id, body)),
    ensures exists|body: Body| #[trigger] wrap.ensures((request_id, body), envelope)
        && match retired {
            Ok(id) if id == requested => render.ensures((requested,), body),
            Ok(_) => refuse.ensures((wrong_receipt,), body),
            Err(error) => refuse.ensures((error,), body),
        },
{
    let body = verify_explicit_mount_reply_receipt(requested, retired, wrong_receipt, render, refuse);
    let envelope = wrap(request_id, body);
    proof {
        assert(exists|rendered: Body| #[trigger] wrap.ensures((request_id, rendered), envelope)
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), rendered),
                Ok(_) => refuse.ensures((wrong_receipt,), rendered),
                Err(error) => refuse.ensures((error,), rendered),
            }) by {
            assert(wrap.ensures((request_id, body), envelope));
        }
    }
    envelope
}

// The bus offer carries the event constructed from this revoke's serialized envelope.
fn publish_explicit_mount_retirement_reply<Body, Envelope, Payload, Event, Error, Render, Refuse, Wrap, Encode, Make, Offer>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    request_id: Option<u64>, render: Render, refuse: Refuse, wrap: Wrap,
    encode: Encode, make: Make, offer: Offer,
) -> (sent: bool)
    where Render: FnOnce(u128) -> Body, Refuse: FnOnce(String) -> Body,
        Wrap: FnOnce(Option<u64>, Body) -> Envelope,
        Encode: FnOnce(Envelope) -> Result<Payload, Error>,
        Make: FnOnce(Payload) -> Event, Offer: FnOnce(Event),
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
        forall|body: Body| wrap.requires((request_id, body)),
        forall|value: Envelope| encode.requires((value,)),
        forall|payload: Payload| make.requires((payload,)),
        forall|event: Event| offer.requires((event,)),
    ensures
        sent ==> exists|body: Body, envelope: Envelope, payload: Payload, event: Event|
            #[trigger] wrap.ensures((request_id, body), envelope)
            && #[trigger] encode.ensures((envelope,), Ok(payload))
            && #[trigger] make.ensures((payload,), event)
            && #[trigger] offer.ensures((event,), ())
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), body),
                Ok(_) => refuse.ensures((wrong_receipt,), body),
                Err(error) => refuse.ensures((error,), body),
            },
        !sent ==> exists|body: Body, envelope: Envelope, error: Error|
            #[trigger] wrap.ensures((request_id, body), envelope)
            && #[trigger] encode.ensures((envelope,), Err(error)),
{
    let envelope = correlate_explicit_mount_retirement_reply(
        requested, retired, wrong_receipt, request_id, render, refuse, wrap,
    );
    let publish = |payload: Payload|
        requires make.requires((payload,)), forall|event: Event| offer.requires((event,)),
        ensures exists|event: Event| #[trigger] make.ensures((payload,), event)
            && #[trigger] offer.ensures((event,), ()),
    {
        crate::hosted_broker_reply::reply_recipient::publish_reply_event(payload, make, offer);
    };
    let sent = crate::kernel_reply_serialization::publish_serialized_reply(envelope, encode, publish);
    proof {
        let body = choose|body: Body| #[trigger] wrap.ensures((request_id, body), envelope)
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), body),
                Ok(_) => refuse.ensures((wrong_receipt,), body),
                Err(error) => refuse.ensures((error,), body),
            };
        if sent {
            let payload = choose|payload: Payload| #[trigger] encode.ensures((envelope,), Ok(payload))
                && #[trigger] publish.ensures((payload,), ());
            assert(publish.ensures((payload,), ()));
            let event = choose|event: Event| #[trigger] make.ensures((payload,), event)
                && #[trigger] offer.ensures((event,), ());
            assert(exists|rendered: Body, framed: Envelope, value: Payload, offered: Event|
                #[trigger] wrap.ensures((request_id, rendered), framed)
                && #[trigger] encode.ensures((framed,), Ok(value))
                && #[trigger] make.ensures((value,), offered)
                && #[trigger] offer.ensures((offered,), ())
                && match retired {
                    Ok(id) if id == requested => render.ensures((requested,), rendered),
                    Ok(_) => refuse.ensures((wrong_receipt,), rendered),
                    Err(error) => refuse.ensures((error,), rendered),
                }) by {
                assert(wrap.ensures((request_id, body), envelope));
                assert(encode.ensures((envelope,), Ok(payload)));
                assert(make.ensures((payload,), event) && offer.ensures((event,), ()));
            }
        } else {
            let error = choose|error: Error| #[trigger] encode.ensures((envelope,), Err(error));
            assert(exists|rendered: Body, framed: Envelope, failure: Error|
                #[trigger] wrap.ensures((request_id, rendered), framed)
                && #[trigger] encode.ensures((framed,), Err(failure))) by {
                assert(wrap.ensures((request_id, body), envelope));
                assert(encode.ensures((envelope,), Err(error)));
            }
        }
    }
    sent
}

// Refine the IPC reply broadcast after the audit and private-transport
// classifiers. The final sender supplies the enqueue observation.
struct MountReplyEvent<Body, Recipient> {
    body: Body,
    recipient: Recipient,
    stamp: Option<u64>,
    sequence: u64,
}

fn broadcast_explicit_mount_reply<Body, Recipient, Bus, Guard, Receipt, Send>(
    bus: &Bus, offered: MountReplyEvent<Body, Recipient>, configured: Option<u64>,
    publisher: u64, public_transport: bool, guard: Option<Guard>,
    allocated_sequence: u64, send: Send,
) -> (result: (Option<Receipt>, Ghost<Option<MountReplyEvent<Body, Recipient>>>))
    where Send: FnOnce(&Bus, MountReplyEvent<Body, Recipient>) -> Receipt,
    requires forall|event: MountReplyEvent<Body, Recipient>| send.requires((bus, event)),
    ensures
        (configured != Some(publisher) || !public_transport || guard.is_none()) ==> result.0.is_none(),
        configured == Some(publisher) && public_transport && guard.is_some() ==> result.0.is_some(),
        match (result.0, result.1@) {
            (Some(receipt), Some(event)) => send.ensures((bus, event), receipt)
                && event.body == offered.body && event.recipient == offered.recipient
                && event.stamp == configured && event.sequence == allocated_sequence,
            (None, None) => true,
            _ => false,
        },
{
    let (stamp, admitted) = crate::kernel_reply_stamp::prepare_ipc(
        configured.as_ref(), Some(&publisher),
        |expected: &u64, actual: &u64| -> (same: bool)
            ensures same == (*expected == *actual),
        { *expected == *actual },
    );
    if !admitted || !public_transport {
        return (None, Ghost(None));
    }
    assert(configured == Some(publisher));
    let mut prepared = offered;
    prepared.stamp = stamp.copied();
    let Some((mut event, held)) = crate::bus_publication::admit(prepared, guard)
    else { return (None, Ghost(None)); };
    assert(guard.is_some());
    crate::bus_publication::stamp_sequence(&mut event.sequence, allocated_sequence);
    let ghost queued = event;
    let receipt = crate::bus_publication::broadcast(bus, event, held, send);
    (Some(receipt), Ghost(Some(queued)))
}

}
