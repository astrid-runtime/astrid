//! Relate the native restart reply's bus subject to the client frame.

use super::{RestartBusEvent,RestartReplyEvent,dequeue_restart_reply,write_dequeued_restart_reply,reply_delivery,restart_reply_for,RestartMountOperation};
use super::super::{RestartMountAdmission,RestartSession,RestartTerminalReply,first_lookup_after_captured_restart};
use crate::hosted_recovered_roots::Loaded;
use vstd::prelude::*;

verus! {

/// Feed the native serializer the object built from the exact queued reply fields.
pub(crate) fn encode_restart_wire_fields<'a,Payload,Object,Build,Serialize>(
    event: &'a RestartBusEvent<Payload>, source: u128, principal: Option<&'a str>,
    build: Build, serialize: Serialize,
) -> (out: Result<Vec<u8>,u8>)
    where Build: FnOnce(&'a str,&'a Payload,u128,Option<&'a str>,Option<u128>) -> Object,
        Serialize: FnOnce(Object) -> Result<Vec<u8>,u8>,
    requires forall|topic: &'a str,payload: &'a Payload,owner: Option<u128>|
            build.requires((topic,payload,source,principal,owner)),
        forall|object: Object| serialize.requires((object,)),
    ensures out.is_ok() ==> exists|topic: &'a str,object: Object|
        #[trigger] build.ensures((topic,&event.body.1,source,principal,event.body.2.0),object)
        && #[trigger] serialize.ensures((object,),out) && topic@ == event.body.0@,
{
    use crate::native_frame_segments::{build_wire_object,wire_fields};
    let selected = event;
    let topic = selected.body.0.as_str();
    let project = |message: &'a RestartBusEvent<Payload>| -> (out: Result<Object,u8>)
        requires message == event,
        ensures out matches Ok(object)
            && build.ensures((topic,&event.body.1,source,principal,event.body.2.0),object),
    {
        let fields = wire_fields(topic,&message.body.1,source,principal,message.body.2.0);
        Ok(build_wire_object(fields,build))
    };
    let result = crate::native_frame_segments::encode_wire_frame(event,project,serialize);
    proof {
        if result.is_ok() {
            let object = choose|value: Object|
                #[trigger] project.ensures((event,),Ok(value))
                && #[trigger] serialize.ensures((value,),result);
            assert(exists|name: &'a str,value: Object|
                #[trigger] build.ensures((name,&event.body.1,source,principal,event.body.2.0),value)
                && #[trigger] serialize.ensures((value,),result) && name@ == event.body.0@) by {
                assert(build.ensures((topic,&event.body.1,source,principal,event.body.2.0),object));
                assert(serialize.ensures((object,),result));
            }
        }
    }
    result
}

/// Only the exact bus event released by the native queue can complete a frame.
pub(crate) fn dequeue_and_write_restart_reply<Payload,Bus,Guard,Receipt,Send,Observe,Match,Encode>(
    bus: &Bus, event: RestartReplyEvent<Payload>, route: (Option<u64>,u64,bool,Option<Guard>,u64),
    send: Send, observe: Observe, matches: Match, expected_topic: &str, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, selection_uid: Option<&[u8;32]>, dequeue_uid: Option<&[u8;32]>,
    current_uid: Option<&[u8;32]>, require_uid: bool,
    queue: &mut crate::native_delivery_queue::DeliveryQueue<RestartBusEvent<Payload>>,
    registered_writer: crate::native_delivery_queue::Writer<'_>,
    handshake_writer: crate::native_delivery_queue::Writer<'_>,
    ahead: usize, payload_len: Option<usize>, slots: usize, budget: usize, schedule: &[bool],
    arrivals: Vec<(RestartBusEvent<Payload>,usize,bool)>, encode: Encode,
    writes: &[reply_delivery::MountWritePoll], flushes: &[reply_delivery::MountFlushPoll],
) -> (out: Option<(Vec<u8>,usize,usize)>)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
        Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
        Encode: FnOnce(&RestartBusEvent<Payload>) -> Option<Vec<u8>>,
    requires old(queue).contents().len() == ahead,
        forall|queued: RestartBusEvent<Payload>| send.requires((bus,queued)),
        forall|queued: &RestartBusEvent<Payload>| encode.requires((queued,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt|
            #[trigger] send.ensures((bus,queued),*receipt) ==> observe.requires((receipt,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt,observed: RestartBusEvent<Payload>|
            #[trigger] send.ensures((bus,queued),*receipt)
                 && #[trigger] observe.ensures((receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
    ensures final(queue).terminal() ==> out.is_none(),
        out matches Some((bytes,used,flushed)) ==>
        route.0 == Some(route.1) && route.2 && route.3.is_some()
        && !final(queue).terminal() && registered_writer.matches(&handshake_writer) && handshake_writer.owner == socket_owner
        && reply_delivery::write_prefix_authorized(writes@,used as int)
        && reply_delivery::write_prefix_segment_bounded(writes@,used as int,bytes@.len() as int + 4)
        && reply_delivery::write_prefix_bytes(writes@,used as int) == bytes@.len() + 4
        && reply_delivery::flush_completed(flushes@,flushed as int)
        && exists|frame: RestartBusEvent<Payload>,receipt: Receipt|
            #[trigger] send.ensures((bus,frame),receipt)
            && #[trigger] observe.ensures((&receipt,),Some(frame))
            && #[trigger] encode.ensures((&frame,),Some(bytes))
            && matches.ensures((&frame,),true)
            && frame.body == event && frame.body.0@ == expected_topic@
            && frame.stamp == route.0 && frame.sequence == route.4
            && frame.body.2.0 == Some(socket_owner)
            && match captured_uid {
                Some(uid) => (current_uid matches Some(current) && current@ == uid@)
                    && (frame.body.2.1 matches Some(target) ==> target@ == uid@),
                None => !require_uid && frame.body.2.1.is_none(),
            },
{
    let dequeued = dequeue_restart_reply(
        bus,event,route,send,observe,matches,expected_topic,socket_owner,captured_uid,selection_uid,
        dequeue_uid,require_uid,queue,registered_writer,handshake_writer,ahead,payload_len,slots,budget,schedule,arrivals,
    )?;
    let ghost frame = dequeued;
    let output = write_dequeued_restart_reply(
        dequeued,socket_owner,captured_uid,current_uid,require_uid,encode,writes,flushes,
    )?;
    proof {
        let receipt = choose|receipt: Receipt| #[trigger] send.ensures((bus,frame),receipt)
            && #[trigger] observe.ensures((&receipt,),Some(frame))
            && matches.ensures((&frame,),true);
        assert(encode.ensures((&frame,),Some(output.0)));
    }
    Some(output)
}

fn project_restart_payload<'a: 'b,'b,Body: 'b>(
    frame: &'b (&'a str,(Option<&'a str>,Body)), expected: &str,
) -> (out: Option<&'b (Option<&'a str>,Body)>)
    ensures out matches Some(payload) ==> *payload == frame.1 && frame.0@ == expected@,
{
    let read_topic = |parsed: &'b (&'a str,(Option<&'a str>,Body))| -> (out: Option<&'b str>)
        ensures out matches Some(name) && name@ == parsed.0@,
    { Some(parsed.0) };
    let read_payload = |parsed: &'b (&'a str,(Option<&'a str>,Body))| -> (out: Option<&'b (Option<&'a str>,Body)>)
        ensures out matches Some(payload) && *payload == parsed.1,
    { Some(&parsed.1) };
    let (topic,payload) = crate::native_admin_reply::project_matching_payload(
        expected,frame,read_topic,read_payload,
    );
    assert(read_topic.ensures((frame,),topic));
    payload
}

/// Read exactly the completed frame body before decoding and correlating it.
pub(crate) fn read_flushed_restart_reply<'a,Body: Copy,Decode>(
    written: (Vec<u8>,usize,usize), frame: &'a [u8], limit: usize, chunks: &[&[u8]],
    expected_topic: &str, expected_id: &str, decode: Decode,
) -> (out: Option<Body>)
    where Decode: FnOnce(&'a [u8]) -> Result<(&'a str,Option<&'a str>,Body),()>,
    requires forall|body: &'a [u8]| decode.requires((body,)),
    ensures out matches Some(reply) ==> exists|body: &'a [u8],topic: &'a str,id: Option<&'a str>|
        #[trigger] decode.ensures((body,),Ok((topic,id,reply)))
        && topic@ == expected_topic@ && (id matches Some(value) && value@ == expected_id@)
        && frame.len() >= 4 && frame@.skip(4) == body@ && body@ == written.0@
        && body.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
        && crate::native_frame_segments::declared(frame@) == body.len()
        && reply_delivery::mount_body_observed(chunks@,body@),
{
    use crate::native_frame_segments::{Incoming,incoming};
    let budget = crate::native_frame_segments::raw_native_body_limit(limit);
    let Incoming::Complete { body, consumed } = incoming(frame,budget) else { return None; };
    if consumed != frame.len() || body != written.0.as_slice() { return None; }
    assert(body@ =~= written.0@);
    let declared = crate::native_frame_segments::bounded_body_length(frame,budget).ok()?;
    assert(declared == crate::native_frame_segments::declared(frame@));
    let body = reply_delivery::complete_mount_reply_read(body,declared,chunks)?;
    let parsed = crate::native_admin_reply::decode_frame(body,decode).ok()?;
    let (topic,id,reply) = parsed;
    // The decoder contract supplies the topic and bare typed payload.
    let native_frame = (topic,(id,reply));
    let payload = project_restart_payload(&native_frame,expected_topic)?;
    assert(*payload == (id,reply));
    let payload = crate::native_admin_reply::select_compatible_payload(
        payload,
        |_: &(Option<&'a str>,Body)| -> (tagged: bool)
            ensures !tagged,
        { false },
        |_: &(Option<&'a str>,Body)| -> Option<&(Option<&'a str>,Body)>
            requires false,
        { None },
    );
    assert(*payload == (id,reply));
    let project = |response: (Option<&'a str>,Body)| -> (fields: (Option<&'a str>,Body))
        ensures fields == response,
    { response };
    let parse = |payload: (Option<&'a str>,Body)| -> (out: Result<(Option<&'a str>,Body),()>)
        ensures out == Ok(payload),
    { Ok(payload) };
    let matches = |echoed: &Option<&'a str>| -> (accepted: bool)
        ensures accepted == (echoed matches Some(value) && value@ == expected_id@),
    { crate::native_admin_reply::matches_request(expected_id,*echoed) };
    let selected = crate::native_admin_reply::decode_correlated_payload(
        *payload,None,parse,project,matches,
    ).ok()?.ok()?;
    proof {
        let (response, echoed) = choose|response: (Option<&'a str>,Body), echoed: Option<&'a str>|
            #[trigger] parse.ensures(((id,reply),),Ok(response))
            && #[trigger] project.ensures((response,),(echoed,selected))
            && #[trigger] matches.ensures((&echoed,),true);
        assert(response == (id,reply) && (echoed,selected) == response);
        assert(id matches Some(value) && value@ == expected_id@);
    }
    proof {
        assert(exists|observed: &'a [u8],route: &'a str,correlation: Option<&'a str>|
            #[trigger] decode.ensures((observed,),Ok((route,correlation,selected)))
            && route@ == expected_topic@ && (correlation matches Some(value) && value@ == expected_id@)
            && frame.len() >= 4 && frame@.skip(4) == observed@ && observed@ == written.0@
            && observed.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
            && crate::native_frame_segments::declared(frame@) == observed.len()
            && reply_delivery::mount_body_observed(chunks@,observed@)) by {
            assert(decode.ensures((body,),Ok((topic,id,reply))));
        }
    }
    Some(selected)
}

/// Decode only the bytes that the selected restart event actually completed.
pub(crate) fn write_and_read_restart_reply<'a,Payload,Bus,Guard,Receipt,Send,Observe,Match,Encode,Body,Decode>(
    bus: &Bus, event: RestartReplyEvent<Payload>, route: (Option<u64>,u64,bool,Option<Guard>,u64),
    send: Send, observe: Observe, matches: Match, expected_topic: &str, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, selection_uid: Option<&[u8;32]>, dequeue_uid: Option<&[u8;32]>,
    current_uid: Option<&[u8;32]>, require_uid: bool,
    queue: &mut crate::native_delivery_queue::DeliveryQueue<RestartBusEvent<Payload>>,
    registered_writer: crate::native_delivery_queue::Writer<'_>,
    handshake_writer: crate::native_delivery_queue::Writer<'_>,
    ahead: usize, payload_len: Option<usize>, slots: usize, budget: usize, schedule: &[bool],
    arrivals: Vec<(RestartBusEvent<Payload>,usize,bool)>, encode: Encode,
    writes: &[reply_delivery::MountWritePoll], flushes: &[reply_delivery::MountFlushPoll],
    client_frame: &'a [u8], limit: usize, chunks: &[&[u8]], expected_id: &str, decode: Decode,
) -> (out: Option<Body>)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
        Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
        Encode: FnOnce(&RestartBusEvent<Payload>) -> Option<Vec<u8>>,
        Decode: FnOnce(&'a [u8]) -> Result<(&'a str,Option<&'a str>,Body),()>,
        Body: Copy,
    requires old(queue).contents().len() == ahead,
        forall|queued: RestartBusEvent<Payload>| send.requires((bus,queued)),
        forall|queued: &RestartBusEvent<Payload>| encode.requires((queued,)),
        forall|body: &'a [u8]| decode.requires((body,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt|
            #[trigger] send.ensures((bus,queued),*receipt) ==> observe.requires((receipt,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt,observed: RestartBusEvent<Payload>|
            #[trigger] send.ensures((bus,queued),*receipt)
                 && #[trigger] observe.ensures((receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
    ensures final(queue).terminal() ==> out.is_none(),
        out matches Some(reply) ==> route.0 == Some(route.1) && route.2 && route.3.is_some()
        && registered_writer.matches(&handshake_writer) && handshake_writer.owner == socket_owner
        && exists|frame: RestartBusEvent<Payload>,receipt: Receipt,bytes: Vec<u8>,
                  used: usize,flushed: usize,body: &'a [u8],topic: &'a str,id: Option<&'a str>|
            #[trigger] send.ensures((bus,frame),receipt)
            && #[trigger] observe.ensures((&receipt,),Some(frame))
            && #[trigger] encode.ensures((&frame,),Some(bytes))
            && #[trigger] decode.ensures((body,),Ok((topic,id,reply)))
            && frame.body == event && frame.body.0@ == expected_topic@
            && frame.stamp == route.0 && frame.sequence == route.4
            && frame.body.2.0 == Some(socket_owner)
            && topic@ == expected_topic@ && (id matches Some(value) && value@ == expected_id@)
            && client_frame.len() >= 4 && client_frame@.skip(4) == body@ && body@ == bytes@
            && body.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
            && crate::native_frame_segments::declared(client_frame@) == body.len()
            && reply_delivery::mount_body_observed(chunks@,body@)
            && #[trigger] reply_delivery::write_prefix_authorized(writes@,used as int)
            && reply_delivery::write_prefix_bytes(writes@,used as int) == bytes@.len() + 4
            && #[trigger] reply_delivery::flush_completed(flushes@,flushed as int),
{
    let written = dequeue_and_write_restart_reply(
        bus,event,route,send,observe,matches,expected_topic,socket_owner,captured_uid,selection_uid,
        dequeue_uid,current_uid,require_uid,queue,registered_writer,handshake_writer,ahead,payload_len,slots,budget,schedule,arrivals,encode,writes,flushes,
    )?;
    let ghost completion = written;
    let reply = read_flushed_restart_reply(written,client_frame,limit,chunks,expected_topic,expected_id,decode)?;
    proof {
        let (frame,receipt) = choose|frame: RestartBusEvent<Payload>,receipt: Receipt|
            #[trigger] send.ensures((bus,frame),receipt) && #[trigger] observe.ensures((&receipt,),Some(frame))
            && #[trigger] encode.ensures((&frame,),Some(completion.0))
            && frame.body == event && frame.body.0@ == expected_topic@
            && frame.stamp == route.0 && frame.sequence == route.4
            && frame.body.2.0 == Some(socket_owner);
        let (body,topic,id) = choose|body: &'a [u8],topic:&'a str,id:Option<&'a str>|
            #[trigger] decode.ensures((body,),Ok((topic,id,reply)))
            && topic@ == expected_topic@ && (id matches Some(value) && value@ == expected_id@)
            && client_frame.len() >= 4 && client_frame@.skip(4) == body@ && body@ == completion.0@
            && body.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
            && crate::native_frame_segments::declared(client_frame@) == body.len()
            && reply_delivery::mount_body_observed(chunks@,body@);
        assert(decode.ensures((body,),Ok((topic,id,reply))));
        assert(send.ensures((bus,frame),receipt));
    }
    Some(reply)
}


// Match the terminal refusal to the wire event before any transport operation.
pub(crate) fn deliver_selected_restart_refusal<'a,Payload,Error,Serialize,Bus,Guard,Receipt,Send,Observe,Match,Encode,Measure,Decode>(
    bus: &Bus, reply: RestartTerminalReply, route: (Option<u64>,u64,bool,Option<Guard>,u64),
    Ghost(decoded): Ghost<Result<(RestartMountOperation,u128,Option<&str>),u8>>, Ghost(denied): Ghost<u8>,
    serialize: Serialize, send: Send, observe: Observe, matches: Match, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, selection_uid: Option<&[u8;32]>, dequeue_uid: Option<&[u8;32]>,
    current_uid: Option<&[u8;32]>, require_uid: bool,
    queue: &mut crate::native_delivery_queue::DeliveryQueue<RestartBusEvent<Payload>>,
    registered_writer: crate::native_delivery_queue::Writer<'_>,
    handshake_writer: crate::native_delivery_queue::Writer<'_>,
    ahead: usize, measure: Measure, slots: usize, budget: usize, schedule: &[bool],
    arrivals: Vec<(RestartBusEvent<Payload>,usize,bool)>, encode: Encode,
    writes: &[reply_delivery::MountWritePoll], flushes: &[reply_delivery::MountFlushPoll],
    client_frame: &'a [u8], limit: usize, chunks: &[&[u8]], expected_id: &str, decode: Decode,
) -> (out: Option<u8>)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
        Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
        Encode: FnOnce(&RestartBusEvent<Payload>) -> Option<Vec<u8>>,
        Serialize: FnOnce((Option<String>,Result<u64,u8>,Option<()>)) -> Result<Payload,Error>,
        Measure: FnOnce(&Payload) -> Result<Vec<u8>,u8>,
        Decode: FnOnce(&'a [u8]) -> Result<(&'a str,Option<&'a str>,u8),()>,
    requires restart_reply_for(decoded,denied,reply),
        decoded matches Ok((_,_,Some(id))) && id@ == expected_id@,
        serialize.requires((reply.1,)), old(queue).contents().len() == ahead,
        forall|queued: RestartBusEvent<Payload>| send.requires((bus,queued)),
        forall|queued: &RestartBusEvent<Payload>| encode.requires((queued,)),
        forall|payload: &Payload| measure.requires((payload,)),
        forall|body: &'a [u8]| decode.requires((body,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt|
            #[trigger] send.ensures((bus,queued),*receipt) ==> observe.requires((receipt,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt,observed: RestartBusEvent<Payload>|
            #[trigger] send.ensures((bus,queued),*receipt)
                 && #[trigger] observe.ensures((receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
        forall|event: &RestartBusEvent<Payload>,bytes: Vec<u8>,body: &'a [u8],topic: &'a str,id: Option<&'a str>,reason: u8|
            #[trigger] serialize.ensures((reply.1,),Ok(event.body.1))
            && #[trigger] encode.ensures((event,),Some(bytes))
            && #[trigger] decode.ensures((body,),Ok((topic,id,reason)))
            && body@ == bytes@ ==> reason == denied,
    ensures final(queue).terminal() ==> out.is_none(),
        out matches Some(reason) ==> reason == denied
            && client_frame@.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT + 4
            && client_frame.len() >= 4
            && client_frame@.len() == 4 + crate::native_frame_segments::declared(client_frame@)
            && registered_writer.matches(&handshake_writer) && handshake_writer.owner == socket_owner
            && reply.2.0 == Some(socket_owner) && route.0 == Some(route.1) && route.2 && route.3.is_some(),
{
    let (topic,envelope,recipient) = reply;
    let payload = serialize(envelope).ok()?;
    let payload_len = crate::native_delivery_queue::measure_payload(&payload,measure);
    let (mut owner,mut uid) = (None,None);
    crate::hosted_broker_reply::reply_recipient::stamp_reply_recipient(&mut owner,&mut uid,recipient);
    let expected_topic = topic.as_str();
    let event = (expected_topic.to_owned(),payload,(owner,uid));
    let ghost serialized = event;
    let reason = write_and_read_restart_reply(
        bus,event,route,send,observe,matches,expected_topic,socket_owner,captured_uid,selection_uid,
        dequeue_uid,current_uid,require_uid,queue,registered_writer,handshake_writer,ahead,payload_len,slots,budget,schedule,arrivals,
        encode,writes,flushes,client_frame,limit,chunks,expected_id,decode,
    )?;
    proof {
        let (frame,bytes,body,topic,id) = choose|frame: RestartBusEvent<Payload>,bytes: Vec<u8>,
            body: &'a [u8],topic: &'a str,id: Option<&'a str>|
            #[trigger] encode.ensures((&frame,),Some(bytes))
            && #[trigger] decode.ensures((body,),Ok((topic,id,reason)))
            && frame.body == serialized && frame.body.2.0 == Some(socket_owner)
            && client_frame.len() >= 4 && client_frame@.skip(4) == body@ && body@ == bytes@
            && body.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
            && crate::native_frame_segments::declared(client_frame@) == body.len();
        assert(client_frame@.len() == body@.len() + 4);
        assert(serialize.ensures((envelope,),Ok(frame.body.1)));
        assert(reason == denied);
    }
    Some(reason)
}


// The fresh registry and native client use the exact lease from confirmed retirement.
pub(crate) fn deliver_first_lookup_after_restart<'a,T,Select,Wait,H,Capture,Root,Read,Payload,Error,Serialize,Bus,Guard,Receipt,Send,Observe,Match,Object,Build,WireSerialize,Measure,Decode>(
    next: Option<T>, transport: &mut Option<(u64,u64)>, lease: &u64,
    select: Select, wait: Wait, old_id: u128, endpoint_matches: bool,
    callbacks: &crate::runtime_work_state::State, connections: &crate::runtime_work_state::State,
    callback_matches: bool, connection_matches: bool, refused: u8, replaced: u8,
    entries: std::collections::BTreeMap<u128,u64>, registry: u64, guard: u64,
    system: u64, recovery: Result<&Loaded<u64>,u8>,
    custody: u64, home: u64, inspection: Result<(),u8>, listener: Result<u64,u8>,
    claimed: bool, configured: Result<(),u8>, no_listener: u8,
    capture: Capture, root: Root, read: Read,
    actual_topic: &str, expected_topic: &str, requested: u128, wrong_route: u8,
    session: RestartSession<'_>, sequence: u64, subscribed: bool, admission: &RestartMountAdmission<'_>,
    bus: &Bus, route: (Option<u64>,u64,bool,Option<Guard>,u64),
    serialize: Serialize, send: Send, observe: Observe, matches: Match, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, selection_uid: Option<&[u8;32]>, dequeue_uid: Option<&[u8;32]>,
    current_uid: Option<&[u8;32]>, require_uid: bool,
    queue: &mut crate::native_delivery_queue::DeliveryQueue<RestartBusEvent<Payload>>,
    registered_writer: crate::native_delivery_queue::Writer<'_>,
    handshake_writer: crate::native_delivery_queue::Writer<'_>,
    ahead: usize, measure: Measure, slots: usize, budget: usize, schedule: &[bool],
    arrivals: Vec<(RestartBusEvent<Payload>,usize,bool)>, source: u128,
    build: Build, wire_serialize: WireSerialize,
    writes: &[reply_delivery::MountWritePoll], flushes: &[reply_delivery::MountFlushPoll],
    client_frame: &'a [u8], limit: usize, chunks: &[&[u8]], expected_id: &str, decode: Decode,
) -> (out: Result<Option<(u8,Option<(crate::RootState,(u64,u64))>)>,u8>)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
        Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
        Build: FnOnce(&str,&Payload,u128,Option<&str>,Option<u128>) -> Object,
        WireSerialize: FnOnce(Object) -> Result<Vec<u8>,u8>,
        Serialize: FnOnce((Option<String>,Result<u64,u8>,Option<()>)) -> Result<Payload,Error>,
        Measure: FnOnce(&Payload) -> Result<Vec<u8>,u8>,
        Decode: FnOnce(&'a [u8]) -> Result<(&'a str,Option<&'a str>,u8),()>,
        Select: FnOnce(&u64) -> u64, Wait: FnOnce(u64) -> Result<(),()>,
        Capture: FnOnce(u64) -> Result<H,u8>, Root: FnOnce(&H) -> Option<crate::RootState>,
        Read: FnOnce(&H,&[u8]) -> Result<Option<Vec<u8>>,u8>,
    requires admission.directory_views_valid(), old(queue).contents().len() == ahead,
        vstd::std_specs::hash::obeys_key_model::<u64>(), vstd::laws_eq::obeys_concrete_eq::<u64>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        recovery matches Ok(store) ==> vstd::std_specs::btree::btree_map_inv(&store.roots),
        recovery matches Ok(store) ==> (forall|owner:u64| #[trigger] store.roots@.contains_key(owner)
            ==> store.history@.contains_key(owner) && store.roots@[owner] == store.history@[owner].0),
        vstd::std_specs::btree::btree_map_inv(&entries),
        select.requires((lease,)),
        forall|channel: u64| #[trigger] select.ensures((lease,),channel) ==> wait.requires((channel,)),
        forall|channel: u64,observation: Result<(),()>|
            #[trigger] wait.ensures((channel,),observation) && observation.is_err()
            ==> (*old(transport) matches Some((_,sender)) && channel == sender),
        capture.requires((system,)),
        forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> root.requires((h,)),
        forall|h:&H,k:&[u8]| k@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((h,k)),
        forall|envelope: (Option<String>,Result<u64,u8>,Option<()>)| serialize.requires((envelope,)),
        forall|queued: RestartBusEvent<Payload>| send.requires((bus,queued)),
        forall|topic: &str,payload: &Payload,owner: Option<u128>| build.requires((topic,payload,source,Some(session.4),owner)),
        forall|object: Object| wire_serialize.requires((object,)),
        forall|payload: &Payload| measure.requires((payload,)),
        forall|body: &'a [u8]| decode.requires((body,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt|
            #[trigger] send.ensures((bus,queued),*receipt) ==> observe.requires((receipt,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt,observed: RestartBusEvent<Payload>|
            #[trigger] send.ensures((bus,queued),*receipt)
                 && #[trigger] observe.ensures((receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
        forall|envelope: (Option<String>,Result<u64,u8>,Option<()>),payload: &Payload,object: Object,name: &str,owner: Option<u128>,bytes: Vec<u8>,body: &'a [u8],topic: &'a str,id: Option<&'a str>,reason: u8|
            #[trigger] serialize.ensures((envelope,),Ok(*payload))
            && #[trigger] build.ensures((name,payload,source,Some(session.4),owner),object)
            && #[trigger] wire_serialize.ensures((object,),Ok(bytes))
            && #[trigger] decode.ensures((body,),Ok((topic,id,reason)))
            && body@ == bytes@ && envelope.1 == Err(admission.denied) ==> reason == admission.denied,
    ensures *final(transport) == if next.is_none() {None} else {*old(transport)},
        (next.is_some() || old(transport).is_none() || !endpoint_matches
            || !callback_matches || !connection_matches || callbacks.parts() != (true,0usize)
            || connections.parts() != (true,0usize)) ==> out == Err(refused),
        final(queue).terminal() ==> !(out matches Ok(Some(_))),
        out matches Ok(Some((reason,watermark))) ==> reason == admission.denied && subscribed
            && client_frame@.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT + 4
            && client_frame.len() >= 4
            && client_frame@.len() == 4 + crate::native_frame_segments::declared(client_frame@)
            && next.is_none() && endpoint_matches && callback_matches && connection_matches
            && callbacks.parts() == (true,0usize) && connections.parts() == (true,0usize)
            && registry == guard && entries@.get(old_id) == Some(*lease)
            && listener.is_ok() && inspection.is_ok() && claimed && configured.is_ok()
            && (recovery matches Ok(store) && store.roots@.contains_key(system)
                && crate::hosted_mount_registry::startup_watermark::recovered_watermark_at(
                    system,store,watermark,capture,root,read))
            && admission.permits(session) && admission.publication.ready()
            && registered_writer.matches(&handshake_writer) && handshake_writer.owner == socket_owner
            && handshake_writer.principal@ == session.4@
            && handshake_writer.registration == session.3
            && (match handshake_writer.fingerprint {
                Some(key) => session.2 matches Some(expected) && key@ == expected@,
                None => session.2.is_none() && session.3.is_none(),
            })
            && (match session.1 {
                Some(uid) => captured_uid matches Some(captured) && captured@ == uid@,
                None => captured_uid.is_none(),
            })
            && session.5 == Some(socket_owner)
            && (admission.decoded_mount matches Ok((op,id,Some(request_id)))
                && id == old_id && request_id@ == expected_id@ && actual_topic@ == "astrid.v1.admin."@ + op.suffix()),
{
    let (retired_registry,retired_id) = crate::hosted_mount_listener::confirm_registry_after_joined_exit(
        next,transport,lease,select,wait,old_id,endpoint_matches,callbacks,connections,
        callback_matches,connection_matches,refused,replaced,entries,registry,guard,
    )?;
    assert(!retired_registry@.contains_key(retired_id));
    let (watermark,row,reply) = first_lookup_after_captured_restart(
        system,recovery,custody,home,inspection,listener,claimed,configured,no_listener,
        capture,root,read,&retired_id,actual_topic,expected_topic,requested,wrong_route,session,sequence,subscribed,admission,
    )?;
    assert(row.is_none());
    let Some(id) = reply.1.0.as_ref() else { return Ok(None); };
    if id.as_str() != expected_id { return Ok(None); }
    use crate::native_delivery_queue::{Writer,bind_writer};
    let Some(owner) = session.5 else { return Ok(None); };
    let requester = Writer {
        owner, principal: session.4, fingerprint: session.2, registration: session.3,
    };
    if bind_writer(handshake_writer,requester,()).is_none() { return Ok(None); }
    if !crate::native_transport_identity::same_captured_uid(session.1.as_ref(),captured_uid) {
        return Ok(None);
    }
    let principal = Some(session.4);
    let encode = |event: &RestartBusEvent<Payload>| -> (out: Option<Vec<u8>>)
        ensures out.is_some() ==> exists|topic: &str,object: Object|
            #[trigger] build.ensures((topic,&event.body.1,source,principal,event.body.2.0),object)
            && #[trigger] wire_serialize.ensures((object,),Ok(out->Some_0)) && topic@ == event.body.0@,
    {
        let result = encode_restart_wire_fields(event,source,principal,build,wire_serialize);
        match result {
            Ok(bytes) => {
                proof {
                    let (topic,object) = choose|topic: &str,object: Object|
                        #[trigger] build.ensures((topic,&event.body.1,source,principal,event.body.2.0),object)
                        && #[trigger] wire_serialize.ensures((object,),Ok(bytes)) && topic@ == event.body.0@;
                    assert(exists|name: &str,value: Object|
                        #[trigger] build.ensures((name,&event.body.1,source,principal,event.body.2.0),value)
                        && #[trigger] wire_serialize.ensures((value,),Ok(bytes)) && name@ == event.body.0@) by {
                        assert(build.ensures((topic,&event.body.1,source,principal,event.body.2.0),object));
                        assert(wire_serialize.ensures((object,),Ok(bytes)));
                    }
                }
                let out = Some(bytes);
                assert(out.is_some() && out->Some_0 == bytes);
                out
            },
            Err(_) => None,
        }
    };
    let reason = deliver_selected_restart_refusal(
        bus,reply,route,Ghost(admission.decoded_mount),Ghost(admission.denied),
        serialize,send,observe,matches,socket_owner,captured_uid,selection_uid,dequeue_uid,
        current_uid,require_uid,queue,registered_writer,handshake_writer,ahead,measure,slots,budget,schedule,arrivals,encode,
        writes,flushes,client_frame,limit,chunks,expected_id,decode,
    );
    Ok(match reason { Some(value) => Some((value,watermark)), None => None })
}

}
