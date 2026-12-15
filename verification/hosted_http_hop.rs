//! Exercise the actual admitted-hop constructor and request handoff.
use crate::http_hop;
use vstd::prelude::*;

verus! {

fn matching(method:u8,url:u64, permitted_method:u8,permitted_url:u64, denial:u8) -> (out:Result<(u8,u64),u8>)
    ensures out == if method == permitted_method && url == permitted_url { Ok((method,url)) } else { Err(denial) },
{
    let check = |m:u8,u:u64| -> (r:Result<(),u8>)
        ensures r == if m == permitted_method && u == permitted_url {Ok(())} else {Err(denial)},
    { if m == permitted_method && u == permitted_url {Ok(())} else {Err(denial)} };
    let (hop,_) = http_hop::admit(method,url,check)?;
    let request = |m:u8,u:u64,_:()| -> (r:(u8,u64)) ensures r == (m,u), { (m,u) };
    hop.request(Ok(()),request)
}

fn admitted_audited_request(method: u8, url: u64, entry: Option<u128>, unavailable: u8)
    -> (out: Result<(u8, u64, u128), u8>)
    ensures out == match entry { Some(id) => Ok((method, url, id)), None => Err(unavailable) },
{
    let (hop, _) = http_hop::admit(method, url,
        |_: u8, _: u64| -> (result: Result<(), u8>) ensures result == Ok(()), { Ok(()) })?;
    let audit = http_hop::require_audit_entry(entry, unavailable);
    hop.request(audit, |m: u8, u: u64, id: u128| -> (out: (u8, u64, u128))
        ensures out == (m, u, id), { (m, u, id) })
}

/// A lookup starts for the exact name on which the exemption was decided.
fn named_dns_lookup<'a>(approved:Option<&[u8]>, queried:&'a [u8])
    -> (out:(&'a [u8],bool))
    ensures out.0@ == queried@,
        out.1 == match approved {
            Some(host) => http_hop::same_dns_name(host@,queried@),
            None => false,
        },
{
    http_hop::begin_dns_lookup(queried,
        |name:&[u8]| -> (exempt:bool)
            ensures exempt == match approved {
                Some(host) => http_hop::same_dns_name(host@,name@),
                None => false,
            },
        { http_hop::dns_exemption(approved,name) },
        |name:&'a [u8]| -> (selected:&'a [u8]) ensures selected@ == name@, { name })
}

/// The resolver supplies every selected address to the connector in the
/// original order, or distinguishes which kind of empty answer it observed.
fn dns_handoff(addresses:Vec<u128>, dropped:bool)
    -> (out:Result<Vec<u128>,u8>)
    ensures if addresses@.len() != 0 {
        out matches Ok(iterated) && iterated@ == addresses@
    } else { out == Err(if dropped { 1u8 } else { 2u8 }) },
{
    match http_hop::resolved_addresses(addresses,dropped) {
        Ok(selected) => Ok(selected),
        Err(http_hop::DnsRefusal::Blocked) => Err(1),
        Err(http_hop::DnsRefusal::Empty) => Err(2),
    }
}

/// Observe two ordered candidates, retaining only those the policy admits.
fn filter_dns_pair(first:u128, first_safe:bool, second:u128, second_safe:bool)
    -> (out:Result<Vec<u128>,u8>)
    ensures if first_safe || second_safe {
        out matches Ok(selected) && selected@ == (
            (if first_safe { seq![first] } else { Seq::<u128>::empty() })
            + (if second_safe { seq![second] } else { Seq::<u128>::empty() })
        )
    } else { out == Err(1u8) },
{
    let mut selected = Vec::new();
    let kept_first = http_hop::retain_address(&mut selected,first,false,
        |_:u128| -> (blocked:bool) ensures blocked == !first_safe, { !first_safe });
    let kept_second = http_hop::retain_address(&mut selected,second,false,
        |_:u128| -> (blocked:bool) ensures blocked == !second_safe, { !second_safe });
    dns_handoff(selected,!kept_first || !kept_second)
}

/// The production IPv4 policy determines whether the exact socket is retained.
fn ipv4_dns_candidate(socket:([u8;4],u16), bypass:bool)
    -> (out:Result<Vec<([u8;4],u16)>,http_hop::DnsRefusal>)
    ensures if bypass || !crate::ipv4_policy::blocked_prefix(socket.0@[0],socket.0@[1]) {
        out matches Ok(addresses) && addresses@ == seq![socket]
    } else { out == Err(http_hop::DnsRefusal::Blocked) },
{
    let mut addresses = Vec::new();
    let retained = http_hop::retain_address(&mut addresses,socket,bypass,
        |selected:([u8;4],u16)| -> (blocked:bool)
            ensures blocked == crate::ipv4_policy::blocked_prefix(selected.0@[0],selected.0@[1]),
        { crate::ipv4_policy::blocked(selected.0) });
    http_hop::resolved_addresses(addresses,!retained)
}

/// The normalized IPv6 policy, including embedded IPv4, controls retention.
fn ipv6_dns_candidate(socket:([u16;8],u16), bypass:bool)
    -> (out:Result<Vec<([u16;8],u16)>,http_hop::DnsRefusal>)
    ensures if bypass || !crate::ipv6_policy::blocked_segments(socket.0@) {
        out matches Ok(addresses) && addresses@ == seq![socket]
    } else { out == Err(http_hop::DnsRefusal::Blocked) },
{
    let mut addresses = Vec::new();
    let retained = http_hop::retain_address(&mut addresses,socket,bypass,
        |selected:([u16;8],u16)| -> (blocked:bool)
            ensures blocked == crate::ipv6_policy::blocked_segments(selected.0@),
        { crate::ipv6_policy::blocked(selected.0) });
    http_hop::resolved_addresses(addresses,!retained)
}

/// Under the active airlock, a blocked address may be retained only for the
/// matching approved name. Either route preserves the exact socket address.
fn dns_lookup_with_exemption(
    approved:Option<&[u8]>, queried:&[u8], socket:([u8;4],u16),
) -> (out:Result<Vec<([u8;4],u16)>,http_hop::DnsRefusal>)
    ensures ({
        let exempt = match approved {
            Some(host) => http_hop::same_dns_name(host@,queried@),
            None => false,
        };
        if exempt || !crate::ipv4_policy::blocked_prefix(socket.0@[0],socket.0@[1]) {
            out matches Ok(addresses) && addresses@ == seq![socket]
        } else { out == Err(http_hop::DnsRefusal::Blocked) }
    }),
{
    let (_,exempt) = named_dns_lookup(approved,queried);
    ipv4_dns_candidate(socket,exempt)
}

/// The matching-name exception also composes with normalized IPv6 policy,
/// including addresses that carry an embedded IPv4 endpoint.
fn ipv6_lookup_with_exemption(
    approved:Option<&[u8]>, queried:&[u8], socket:([u16;8],u16),
) -> (out:Result<Vec<([u16;8],u16)>,http_hop::DnsRefusal>)
    ensures ({
        let exempt = match approved {
            Some(host) => http_hop::same_dns_name(host@,queried@),
            None => false,
        };
        if exempt || !crate::ipv6_policy::blocked_segments(socket.0@) {
            out matches Ok(addresses) && addresses@ == seq![socket]
        } else { out == Err(http_hop::DnsRefusal::Blocked) }
    }),
{
    let (_,exempt) = named_dns_lookup(approved,queried);
    ipv6_dns_candidate(socket,exempt)
}

/// An observed socket and its same-name exemption reach the filter together.
fn observed_dns_handoff(socket:u128, exempt:bool, blocked:bool)
    -> (out:Result<Vec<u128>,http_hop::DnsRefusal>)
    ensures if exempt || !blocked {
        out matches Ok(addresses) && addresses@ == seq![socket]
    } else { out == Err(http_hop::DnsRefusal::Blocked) },
{
    http_hop::finish_dns_lookup(socket,exempt,
        |candidate:u128, bypass:bool| -> (chosen:(Vec<u128>,bool))
            ensures chosen.0@ == if bypass || !blocked { seq![candidate] } else { Seq::<u128>::empty() },
                chosen.1 == (!bypass && blocked),
        {
            let mut selected = Vec::new();
            let kept = http_hop::retain_address(&mut selected,candidate,bypass,
                |_:u128| -> (blocked_result:bool) ensures blocked_result == blocked, { blocked });
            (selected,!kept)
        })
}

/// Cancellation and lost authority cannot produce a usable header response.
fn live_header_result(observed:Option<Option<Result<u64,u8>>>, closed:u8)
    -> (out:Result<u64,u8>)
    ensures out matches Ok(response) ==> observed == Some(Some(Ok(response))),
        observed.is_none() || observed == Some(None) ==> out == Err(closed),
        forall|error:u8| observed == Some(Some(Err(error))) ==> out == Err(error),
{
    http_hop::send_outcome(observed,closed)
}

/// Either registered device can close the header gate at the poll boundary.
fn guarded_header_result(
    caller_retired:bool, responder_retired:bool, send:Option<Result<u64,u8>>, closed:u8,
) -> (out:Result<u64,u8>)
    ensures out == if caller_retired || responder_retired {
        Err(closed)
    } else {
        match send { Some(result) => result, None => Err(closed) }
    },
{
    let caller = crate::device_session_phase::poll_live(caller_retired,
        || -> (result:Option<Option<Result<u64,u8>>>)
            ensures result == if responder_retired { None } else { Some(send) },
        {
            crate::device_session_phase::poll_live(responder_retired,
                || -> (result:Option<Result<u64,u8>>) ensures result == send, { send })
        });
    let observed = match caller { Some(result) => result, None => None };
    http_hop::send_outcome(observed,closed)
}

/// The buffered path cannot release even a complete body after either
/// device's observed retirement, or without completion of its cancellable read.
fn buffered_receipt(
    body:Vec<u8>, caller_retired:bool, responder_retired:bool,
    transport:Option<Result<(),u8>>, closed:u8,
) -> (out:Result<Vec<u8>,u8>)
    ensures if caller_retired || responder_retired {
        out == Err(closed)
    } else {
        match transport {
            Some(Ok(())) => out matches Ok(bytes) && bytes@ == body@,
            Some(Err(error)) => out == Err(error),
            None => out == Err(closed),
        }
    },
{
    let caller = crate::device_session_phase::poll_live(caller_retired,
        || -> (result:Option<Option<Result<(),u8>>>)
            ensures result == if responder_retired { None } else { Some(transport) },
        {
            crate::device_session_phase::poll_live(responder_retired,
                || -> (result:Option<Result<(),u8>>) ensures result == transport, { transport })
        });
    let observed = match caller { Some(result) => result, None => None };
    crate::http_body::finish(body,observed,closed)
}

/// Only an observed read can reach the later stream-publication gate.
fn stream_poll_observation(reader_retired:bool, opening:Option<Option<u64>>)
    -> (out:Option<crate::http_body::PendingRead<u64>>)
    ensures out == if reader_retired { None } else {
        Some(match opening {
            None => crate::http_body::PendingRead::OpeningRetired,
            Some(None) => crate::http_body::PendingRead::Cancelled,
            Some(Some(chunk)) => crate::http_body::PendingRead::Observed(chunk),
        })
    },
{
    let result = crate::device_session_phase::poll_live(reader_retired,
        || -> (result:Option<Option<u64>>) ensures result == opening, { opening })?;
    Some(crate::http_body::pending_read(result))
}

fn pinned_metadata(reader: &str, creator: &str, expected: Option<&[u8; 32]>, owner: &[u8; 32],
    opening: bool, reading: bool, status: u16) -> (result: Option<u16>)
    ensures result == if reader@ == creator@ && opening && reading &&
        (match expected { Some(uid) => uid@ == owner@, None => true }) { Some(status) } else { None },
{
    let bound = crate::http_body::same_owner(reader, creator, expected, owner);
    crate::http_body::disclose(bound, opening, reading, status,
        |selected: u16| -> (v: u16) ensures v == selected, { selected })
}

fn stream_release(owner:bool, opening:bool, reader:bool, payload:u64) -> (r:Option<u64>)
    ensures r == if owner && opening && reader { Some(payload) } else { None },
{
    crate::http_body::disclose(owner,opening,reader,payload,|selected:u64| -> (v:u64) ensures v == selected, {selected})
}

fn stream_result(received: Option<Vec<u8>>, receipt: u64) -> (out: (Vec<u8>, Option<u64>))
    ensures match received {
        Some(bytes) => out.0@ == bytes@ && out.1.is_none(),
        None => out.0@.len() == 0 && out.1 == Some(receipt),
    },
{
    crate::http_body::stream_result(received,
        |bytes: Vec<u8>| -> (r: Vec<u8>) ensures r@ == bytes@, { bytes },
        || -> (r: Option<u64>) ensures r == Some(receipt), { Some(receipt) })
}

fn read_receipt(read: Option<Result<Option<Vec<u8>>, u8>>, timeout: u8, receipt: u64)
    -> (out: (Result<Vec<u8>, u8>, Option<u64>))
    ensures match read {
        Some(Ok(Some(body))) => out.0 matches Ok(bytes) && bytes@ == body@ && out.1.is_none(),
        Some(Ok(None)) => out.0 matches Ok(bytes) && bytes@.len() == 0 && out.1 == Some(receipt),
        Some(Err(reason)) => out == (Err(reason), Some(receipt)),
        None => out == (Err(timeout), None),
    },
{
    crate::http_body::read_outcome(read, timeout,
        |received: Option<Vec<u8>>| -> (r: (Vec<u8>, Option<u64>))
            ensures match received {
                Some(body) => r.0@ == body@ && r.1.is_none(),
                None => r.0@.len() == 0 && r.1 == Some(receipt),
            }, { stream_result(received, receipt) },
        |error: u8| -> (r: (u8, Option<u64>)) ensures r == (error, Some(receipt)), { (error, Some(receipt)) })
}

type ReadObservation = crate::http_body::Observation<u64, Option<Result<Option<Vec<u8>>,u8>>>;

/// A successful disclosure requires the directory binding, both live admissions,
/// and a match between the observed and selected response identities.
fn guarded_read(
    alias: &[u8], owner: &[u8;32], forward: Option<&[u8;32]>, reverse: Option<&[u8]>,
    reader: &str, creator: &str, expected: Option<&[u8;32]>, opening: bool, reading: bool,
    source: u64, selected: u64, receipt: u64, read:Option<Result<Option<Vec<u8>>,u8>>,
) -> (out: Option<(Result<Vec<u8>,u8>,Option<u64>)>)
    ensures ({
        let allowed = (forward matches Some(f) && f@ == owner@)
            && (reverse matches Some(r) && r@ == alias@) && reader@ == creator@
            && (match expected { Some(uid) => uid@ == owner@, None => true })
            && opening && reading && source == selected;
        if allowed {
            out matches Some(v) && match read {
                Some(Ok(Some(data))) => v.0 matches Ok(bytes) && bytes@ == data@ && v.1.is_none(),
                Some(Ok(None)) => v.0 matches Ok(bytes) && bytes@.len() == 0 && v.1 == Some(receipt),
                Some(Err(error)) => v == (Err(error),Some(receipt)),
                None => v == (Err(0u8),None),
            }
        } else { out.is_none() }
    }),
{
    let same_owner = crate::http_body::same_owner(reader,creator,expected,owner);
    let observed = crate::http_body::Observation::new(source,read);
    let bound = crate::principal_binding::with_pair(alias,owner,forward,reverse,observed,
        |o: ReadObservation|
            -> (v: ReadObservation) ensures v == o, {o});
    let Ok(observation) = bound else { return None };
    let admitted = crate::http_body::disclose(same_owner,opening,reading,observation,
        |o: ReadObservation|
            -> (v: ReadObservation) ensures v == o, {o});
    let o = admitted?;
    let read = o.release_for(&selected, |a:&u64,b:&u64| -> (v:bool) ensures v == (*a == *b), { a == b })?;
    Some(read_receipt(read,0,receipt))
}

/// End-to-end read selection through polling and the second publication check.
/// Cancellation returns the legacy empty result with a failed audit completion.
fn stream_read_publication(
    alias:&[u8], owner:&[u8;32], forward:Option<&[u8;32]>, reverse:Option<&[u8]>,
    reader:&str, creator:&str, expected:Option<&[u8;32]>, opening:bool, reading:bool,
    source:u64, selected:u64, outcome:Option<Option<Option<Result<Option<Vec<u8>>,u8>>>>,
    receipt:u64, closed:u8,
) -> (out:(Result<Vec<u8>,u8>,Option<(u64,bool)>))
    ensures ({
        let allowed = (forward matches Some(f) && f@ == owner@)
            && (reverse matches Some(r) && r@ == alias@) && reader@ == creator@
            && (match expected { Some(uid) => uid@ == owner@, None => true })
            && opening && reading && source == selected;
        match outcome {
            None => out == (Err(closed),Some((receipt,false))),
            Some(None) => out.0 matches Ok(bytes) && bytes@.len()==0 && out.1==Some((receipt,false)),
            Some(Some(read)) => if !allowed {
                out == (Err(closed),Some((receipt,false)))
            } else {
                match read {
                    Some(Ok(Some(data))) => out.0 matches Ok(bytes) && bytes@==data@ && out.1.is_none(),
                    Some(Ok(None)) => out.0 matches Ok(bytes) && bytes@.len()==0 && out.1==Some((receipt,true)),
                    Some(Err(error)) => out == (Err(error),Some((receipt,false))),
                    None => out == (Err(0u8),None),
                }
            },
        }
    }),
{
    match crate::http_body::pending_read(outcome) {
        crate::http_body::PendingRead::OpeningRetired => (Err(closed),Some((receipt,false))),
        crate::http_body::PendingRead::Cancelled => (Ok(Vec::new()),Some((receipt,false))),
        crate::http_body::PendingRead::Observed(read) => {
            match guarded_read(alias,owner,forward,reverse,reader,creator,expected,
                opening,reading,source,selected,receipt,read) {
                Some((result,completion)) => {
                    let success = result.is_ok();
                    (result,match completion { Some(id) => Some((id,success)), None => None })
                },
                None => (Err(closed),Some((receipt,false))),
            }
        },
    }
}

/// The actual completion selector consumes the pending receipt once and
/// preserves the terminal state requested by the stream path.
fn finish_stream_audit(receipt:Option<u64>, complete:bool, failure:Option<u8>)
    -> (out:(Option<(u64,bool,Option<u8>)>,Option<(u64,bool,Option<u8>)>))
    ensures out.0 == match receipt { Some(id) => Some((id,complete,failure)), None => None },
        out.1.is_none(),
{
    let mut pending = receipt;
    let prepare = |id:u64, ended:bool, error:Option<u8>| -> (record:(u64,bool,Option<u8>))
        ensures record == (id,ended,error), { (id,ended,error) };
    let first = crate::http_body::finish_exchange(&mut pending,complete,failure,prepare);
    let repeated = crate::http_body::finish_exchange(&mut pending,complete,failure,prepare);
    (first,repeated)
}

}
