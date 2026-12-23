//! Dispatch only a request whose operation matches the exact subscribed topic.
use vstd::prelude::*;

verus! {

pub(crate) open spec fn response_topic(topic:Seq<u8>) -> bool {
    b"astrid.v1.admin.response."@.is_prefix_of(topic)
}

pub(super) fn is_response(topic:&str) -> (out:bool)
    ensures out == response_topic(vstd::utf8::encode_utf8(topic@)),
{
    let prefix = b"astrid.v1.admin.response.";
    let bytes = topic.as_bytes();
    if bytes.len() < prefix.len() { return false; }
    let (candidate,_) = bytes.split_at(prefix.len());
    if candidate != prefix.as_slice() { return false; }
    assert(candidate@ =~= prefix@);
    true
}

/// Read the topic and body from one received administrative envelope.
pub(super) fn select_envelope<'a, Event, Body: ?Sized, Read>(
    event: &'a Event, read: Read,
) -> (out: Option<(&'a str, &'a Body)>)
    where Read: FnOnce(&'a Event) -> Option<(&'a str, &'a Body)>,
    requires read.requires((event,)),
    ensures match out {
        Some((topic, body)) => !response_topic(vstd::utf8::encode_utf8(topic@))
            && read.ensures((event,), Some((topic, body))),
        None => read.ensures((event,), None) || exists|topic: &'a str, body: &'a Body|
            #[trigger] read.ensures((event,), Some((topic, body)))
            && response_topic(vstd::utf8::encode_utf8(topic@)),
    },
{
    let (topic, body) = read(event)?;
    if is_response(topic) { None } else { Some((topic, body)) }
}

/// Parse the exact body supplied by the delivered administrative envelope.
pub(super) fn decode<Body: ?Sized,Request,Error,Parse>(
    body:&Body, parse:Parse,
) -> (out:Result<Request,Error>)
    where Parse:FnOnce(&Body) -> Result<Request,Error>,
    requires parse.requires((body,)),
    ensures parse.ensures((body,),out),
{
    parse(body)
}

/// Derive the request topic from the decoded operation's canonical suffix.
pub(super) fn expected_topic(suffix:&str) -> (topic:String)
    ensures topic@ == "astrid.v1.admin."@ + suffix@,
{
    let mut topic = "astrid.v1.admin.".to_owned();
    topic.push_str(suffix);
    topic
}

/// Derive the reply topic using the same operation suffix as the request.
pub(super) fn reply_topic(suffix: &str) -> (topic: String)
    ensures topic@ == "astrid.v1.admin.response."@ + suffix@,
{
    let mut topic = "astrid.v1.admin.response.".to_owned();
    topic.push_str(suffix);
    topic
}

/// Retain the decoded request's optional correlation ID for the reply.
#[allow(clippy::manual_map)] // Verify the match directly without a library contract.
pub(super) fn capture_request_id(request_id: Option<&str>) -> (out: Option<String>)
    ensures match request_id {
        Some(id) => out matches Some(owned) && owned@ == id@,
        None => out.is_none(),
    },
{
    match request_id {
        Some(id) => Some(id.to_owned()),
        None => None,
    }
}

/// Pass the captured correlation and dispatch result into the terminal envelope.
pub(super) fn wrap_terminal_reply<Id, Body, Retirement, Reply, Wrap>(
    request_id: Option<Id>, body: Body, retirement: Option<Retirement>, wrap: Wrap,
) -> (reply: Reply)
    where Wrap: FnOnce(Option<Id>, Body, Option<Retirement>) -> Reply,
    requires wrap.requires((request_id, body, retirement)),
    ensures wrap.ensures((request_id, body, retirement), reply),
{
    wrap(request_id, body, retirement)
}

pub(super) fn select<T>(actual: &str, expected: &str, request: T) -> (out: Result<T, T>)
    ensures out == if actual@ == expected@ { Ok(request) } else { Err(request) },
{
    if actual == expected { Ok(request) } else { Err(request) }
}

pub(super) type OperationRoute<C, D, R> = Result<(C, D, R), (String, C, D, R)>;

/// Select a management request using the canonical topic of its own operation.
pub(super) fn select_operation<'a,C,D,R,Suffix>(
    actual: &str, selected: (C,D,R), suffix: Suffix,
) -> (out: OperationRoute<C,D,R>)
    where Suffix: FnOnce(&R) -> &'a str,
    requires suffix.requires((&selected.2,)),
    ensures exists|canonical: &'a str| #[trigger] suffix.ensures((&selected.2,),canonical)
        && match out {
            Ok(request) => request == selected && actual@ == "astrid.v1.admin."@ + canonical@,
            Err((expected,caller,device,request)) =>
                (caller,device,request) == selected && expected@ == "astrid.v1.admin."@ + canonical@
                && actual@ != expected@,
        },
{
    let canonical = suffix(&selected.2);
    let expected = expected_topic(canonical);
    let routed = select(actual, expected.as_str(), selected);
    let out = match routed {
        Ok(matched) => Ok(matched),
        Err((caller,device,request)) => Err((expected,caller,device,request)),
    };
    proof { assert(suffix.ensures((&selected.2,),canonical)); }
    out
}

/// Move the topic and the selected management context into one dispatch task.
pub(super) fn handoff_dispatch<K, T, C, D, R, H, Start>(
    kernel: K, topic: T, selected: (C,D,R), start: Start,
) -> (out: H)
    where Start: FnOnce(K,T,(C,D,R)) -> H,
    requires start.requires((kernel,topic,selected)),
    ensures start.ensures((kernel,topic,selected),out),
{
    start(kernel,topic,selected)
}

}
