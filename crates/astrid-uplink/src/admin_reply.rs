//! Correlate decoded native admin responses before returning a result.

use vstd::prelude::*;

verus! {

pub(super) fn matches_topic(expected: &str, actual: &str) -> (matches: bool)
    ensures matches == (expected@ == actual@),
{
    expected == actual
}

pub(super) fn matches_request(expected: &str, actual: Option<&str>) -> (matches: bool)
    ensures matches == (actual matches Some(id) && id@ == expected@),
{
    match actual {
        Some(id) => expected == id,
        None => false,
    }
}

/// Admit a present payload only on the expected response topic.
pub(super) fn matching_payload<Payload>(
    expected: &str, actual: Option<&str>, payload: Option<Payload>,
) -> (admitted: Option<Payload>)
    ensures admitted == if actual matches Some(topic) && topic@ == expected@ {
        payload
    } else {
        None
    },
{
    let topic = actual?;
    if matches_topic(expected, topic) { payload } else { None }
}

/// Return the decoded body unchanged, only for its own request ID.
#[cfg(verus_keep_ghost)]
pub(super) fn select_body<Body>(expected: &str, actual: Option<&str>, body: Body)
    -> (selected: Option<Body>)
    ensures
        selected == if actual matches Some(id) && id@ == expected@ {
            Some(body)
        } else {
            None
        },
{
    if matches_request(expected, actual) { Some(body) } else { None }
}

/// Parse the exact bytes released by native frame admission.
pub(super) fn decode_frame<'a, Frame, Error, Parse>(
    bytes: &'a [u8], parse: Parse,
) -> (decoded: Result<Frame, Error>)
    where Parse: FnOnce(&'a [u8]) -> Result<Frame, Error>,
    requires parse.requires((bytes,)),
    ensures parse.ensures((bytes,), decoded),
{
    parse(bytes)
}

/// Read the topic and payload from the same parsed native object.
pub(super) fn frame_parts<'a, Frame, Payload, Topic, Body>(
    frame: &'a Frame, topic: Topic, body: Body,
) -> (parts: (Option<&'a str>, Option<&'a Payload>))
    where Topic: FnOnce(&'a Frame) -> Option<&'a str>,
        Body: FnOnce(&'a Frame) -> Option<&'a Payload>,
    requires topic.requires((frame,)), body.requires((frame,)),
    ensures topic.ensures((frame,), parts.0), body.ensures((frame,), parts.1),
{
    (topic(frame), body(frame))
}

/// Select a response payload using the topic read from that same frame.
pub(super) fn project_matching_payload<'a, Frame, Payload, Topic, Body>(
    expected: &str, frame: &'a Frame, topic: Topic, body: Body,
) -> (out: (Option<&'a str>, Option<&'a Payload>))
    where Topic: FnOnce(&'a Frame) -> Option<&'a str>,
        Body: FnOnce(&'a Frame) -> Option<&'a Payload>,
    requires topic.requires((frame,)), body.requires((frame,)),
    ensures topic.ensures((frame,), out.0),
        out.1 matches Some(payload) ==> body.ensures((frame,), Some(payload))
            && (out.0 matches Some(name) && name@ == expected@),
{
    let (actual, payload) = frame_parts(frame, topic, body);
    (actual, matching_payload(expected, actual, payload))
}

/// A compatibility wrapper contributes its value only if it has a type tag.
pub(super) fn compatibility_value<'a, Value, HasType, Inner>(
    payload: &'a Value, has_type: HasType, inner: Inner,
) -> (wrapped: Option<&'a Value>)
    where HasType: FnOnce(&'a Value) -> bool,
        Inner: FnOnce(&'a Value) -> Option<&'a Value>,
    requires has_type.requires((payload,)),
        has_type.ensures((payload,), true) ==> inner.requires((payload,)),
    ensures
        has_type.ensures((payload,), false) && wrapped.is_none()
        || has_type.ensures((payload,), true) && inner.ensures((payload,), wrapped),
{
    if has_type(payload) { inner(payload) } else { None }
}

/// Pick the original payload or the value projected from its own type wrapper.
pub(super) fn select_compatible_payload<'a, Value, HasType, Inner>(
    payload: &'a Value, has_type: HasType, inner: Inner,
) -> (selected: &'a Value)
    where HasType: FnOnce(&'a Value) -> bool,
        Inner: FnOnce(&'a Value) -> Option<&'a Value>,
    requires has_type.requires((payload,)),
        has_type.ensures((payload,), true) ==> inner.requires((payload,)),
    ensures
        has_type.ensures((payload,), false) && selected == payload
        || has_type.ensures((payload,), true)
            && (inner.ensures((payload,), Some(selected))
                || inner.ensures((payload,), None) && selected == payload),
{
    compatibility_value(payload, has_type, inner).unwrap_or(payload)
}

/// Decode the exact payload selected by the native compatibility projection.
pub(super) fn decode_payload<Value, Reply, Error, Decode>(
    payload: Value, wrapped: Option<Value>, decode: Decode,
) -> (decoded: Result<Reply, Error>)
    where Decode: FnOnce(Value) -> Result<Reply, Error>,
    requires decode.requires((wrapped.unwrap_or(payload),)),
    ensures decode.ensures((wrapped.unwrap_or(payload),), decoded),
{
    decode(wrapped.unwrap_or(payload))
}


pub(super) open spec fn selected_reply_payload<Value>(payload: Value, wrapped: Option<Value>) -> Value {
    wrapped.unwrap_or(payload)
}

/// Project the correlation and body from the same decoded payload.
pub(super) fn decode_payload_parts<Value,Reply,Error,Id,Body,Decode,Parts>(
    payload: Value, wrapped: Option<Value>, decode: Decode, parts: Parts,
) -> (out: Result<(Id,Body),Error>)
    where Decode: FnOnce(Value) -> Result<Reply,Error>,
        Parts: FnOnce(Reply) -> (Id,Body),
    requires decode.requires((selected_reply_payload(payload,wrapped),)),
        forall|reply: Reply| #[trigger] decode.ensures((selected_reply_payload(payload,wrapped),),Ok(reply))
            ==> parts.requires((reply,)),
    ensures out.is_ok() ==> exists|reply: Reply|
            #[trigger] decode.ensures((selected_reply_payload(payload,wrapped),),Ok(reply))
            && #[trigger] parts.ensures((reply,),out->Ok_0),
        out.is_err() ==> decode.ensures((selected_reply_payload(payload,wrapped),),Err(out->Err_0)),
{
    let response = decode_payload(payload,wrapped,decode)?;
    let fields = parts(response);
    proof {
        assert(exists|reply: Reply| #[trigger] decode.ensures((selected_reply_payload(payload,wrapped),),Ok(reply))
            && #[trigger] parts.ensures((reply,),fields)) by {
            assert(parts.ensures((response,),fields));
        }
    }
    let out = Ok(fields);
    assert(out.is_ok() && out->Ok_0 == fields);
    out
}

/// Decode and release a body only for the request ID in that decoded reply.
pub(super) fn decode_correlated_payload<Value, Reply, Error, Id, Body, Decode, Parts, Matches>(
    payload: Value, wrapped: Option<Value>, decode: Decode, parts: Parts, matches: Matches,
) -> (out: Result<Result<Body, Id>, Error>)
    where Decode: FnOnce(Value) -> Result<Reply, Error>,
        Parts: FnOnce(Reply) -> (Id, Body),
        Matches: FnOnce(&Id) -> bool,
    requires decode.requires((selected_reply_payload(payload, wrapped),)),
        forall|reply: Reply| #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
            ==> parts.requires((reply,)),
        forall|reply: Reply, id: Id, body: Body|
            #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
            && #[trigger] parts.ensures((reply,), (id, body))
            ==> matches.requires((&id,)),
    ensures out.is_ok() && out->Ok_0.is_ok() ==> exists|reply: Reply, id: Id|
        #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
        && #[trigger] parts.ensures((reply,), (id, out->Ok_0->Ok_0))
        && #[trigger] matches.ensures((&id,), true),
        out.is_ok() && out->Ok_0.is_err() ==> exists|reply: Reply, body: Body|
            #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
            && #[trigger] parts.ensures((reply,), (out->Ok_0->Err_0, body))
            && #[trigger] matches.ensures((&out->Ok_0->Err_0,), false),
        out.is_err() ==> decode.ensures((selected_reply_payload(payload, wrapped),), Err(out->Err_0)),
{
    let decoded = decode_payload_parts(payload, wrapped, decode, parts);
    let (id, body) = decoded?;
    if !matches(&id) {
        proof {
            assert(exists|reply: Reply, result: Body|
                #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
                && #[trigger] parts.ensures((reply,), (id, result))
                && #[trigger] matches.ensures((&id,), false)) by {
                let decoded = choose|reply: Reply|
                    #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
                    && #[trigger] parts.ensures((reply,), (id, body));
                assert(parts.ensures((decoded,), (id, body)));
                assert(matches.ensures((&id,), false));
            }
        }
        let out = Ok(Err(id));
        assert(out.is_ok() && out->Ok_0.is_err() && out->Ok_0->Err_0 == id);
        return out;
    }
    proof {
        assert(exists|reply: Reply, correlation: Id|
            #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
            && #[trigger] parts.ensures((reply,), (correlation, body))
            && #[trigger] matches.ensures((&correlation,), true)) by {
            let decoded = choose|reply: Reply|
                #[trigger] decode.ensures((selected_reply_payload(payload, wrapped),), Ok(reply))
                && #[trigger] parts.ensures((reply,), (id, body));
            assert(parts.ensures((decoded,), (id, body)));
            assert(matches.ensures((&id,), true));
        }
    }
    let out = Ok(Ok(body));
    assert(out.is_ok() && out->Ok_0.is_ok() && out->Ok_0->Ok_0 == body);
    out
}

}
