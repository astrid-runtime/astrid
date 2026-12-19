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

// A publish attempt uses the exact serialized envelope for this revoke.
fn publish_explicit_mount_retirement_reply<Body, Envelope, Payload, Error, Render, Refuse, Wrap, Encode, Publish>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    request_id: Option<u64>, render: Render, refuse: Refuse, wrap: Wrap,
    encode: Encode, publish: Publish,
) -> (sent: bool)
    where Render: FnOnce(u128) -> Body, Refuse: FnOnce(String) -> Body,
        Wrap: FnOnce(Option<u64>, Body) -> Envelope,
        Encode: FnOnce(Envelope) -> Result<Payload, Error>, Publish: FnOnce(Payload),
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
        forall|body: Body| wrap.requires((request_id, body)),
        forall|value: Envelope| encode.requires((value,)),
        forall|payload: Payload| publish.requires((payload,)),
    ensures
        sent ==> exists|body: Body, envelope: Envelope, payload: Payload|
            #[trigger] wrap.ensures((request_id, body), envelope)
            && #[trigger] encode.ensures((envelope,), Ok(payload))
            && #[trigger] publish.ensures((payload,), ())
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
            assert(exists|rendered: Body, framed: Envelope, value: Payload|
                #[trigger] wrap.ensures((request_id, rendered), framed)
                && #[trigger] encode.ensures((framed,), Ok(value))
                && #[trigger] publish.ensures((value,), ())
                && match retired {
                    Ok(id) if id == requested => render.ensures((requested,), rendered),
                    Ok(_) => refuse.ensures((wrong_receipt,), rendered),
                    Err(error) => refuse.ensures((error,), rendered),
                }) by {
                assert(wrap.ensures((request_id, body), envelope));
                assert(encode.ensures((envelope,), Ok(payload)) && publish.ensures((payload,), ()));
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

}
