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

/// Return the decoded body unchanged, only for its own request ID.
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

/// Apply both native admin reply selectors to the same decoded frame.
pub(super) fn select_reply<Body>(
    expected_topic: &str, actual_topic: &str, expected_id: &str, actual_id: Option<&str>, body: Body,
) -> (selected: Option<Body>)
    ensures selected == if expected_topic@ == actual_topic@
        && (actual_id matches Some(id) && id@ == expected_id@) { Some(body) } else { None },
{
    if !matches_topic(expected_topic, actual_topic) { return None; }
    select_body(expected_id, actual_id, body)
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

}
