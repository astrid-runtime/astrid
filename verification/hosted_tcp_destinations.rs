//! An authorized port and all IP classifications constrain the complete dial list.
use crate::tcp_destinations::{connect,Refusal};
use vstd::prelude::*;

verus! {
/// The exact hostname must pass principal policy and acquire the operation guard.
fn dns_caller_admission_uses_requested_host(
    host:&str, permitted:&str, begin:Result<u64,u8>,
) -> (out:Result<u64,Option<u8>>)
    ensures out == if host@ == permitted@ {
        match begin { Ok(guard) => Ok(guard), Err(error) => Err(Some(error)) }
    } else { Err(None) },
{
    crate::tcp_destinations::admit_lookup(host,
        |subject:&str| -> (allowed:bool) ensures allowed == (subject@ == permitted@),
        { subject == permitted },
        || -> (out:Result<u64,u8>) ensures out == begin, { begin },
    )
}

/// A manifest denial or cancelled check stops the subsequent audited lookup.
fn dns_manifest_decision_precedes_write_ahead<'a>(
    host:&'a str, observed:Option<Result<(),u8>>, admission:Result<(),Option<u8>>,
) -> (out:Result<&'a str,Option<u8>>)
    ensures out == match observed {
        Some(Ok(())) => match admission { Ok(()) => Ok(host), Err(error) => Err(error) },
        Some(Err(reason)) => Err(Some(reason)),
        None => Err(None),
    },
{
    crate::tcp_destinations::manifest_lookup(observed)?;
    crate::tcp_destinations::audited_lookup(host,
        |_:&'a str| -> (out:Result<(),Option<u8>>) ensures out == admission, { admission },
        |name:&'a str| -> (out:Result<&'a str,Option<u8>>) ensures out == Ok(name), { Ok(name) },
    )
}

/// The DNS completion audit observes the same name and success or failure returned to the caller.
fn dns_completion_audit_preserves_result(
    host:&str, result:Result<u16,u8>,
) -> (out:(Result<u16,u8>,(bool,Option<u8>)))
    ensures out.0 == result,
        out.1 == (host@ == "example.test"@,match result {Ok(_) => None,Err(error) => Some(error)}),
{
    crate::tcp_destinations::report_lookup(host,result,
        |observed:&str, observed_result:&Result<u16,u8>| -> (receipt:(bool,Option<u8>))
            ensures receipt == (observed@ == "example.test"@,
                match *observed_result {Ok(_) => None,Err(error) => Some(error)}),
        {
            (observed == "example.test",match *observed_result {Ok(_) => None,Err(error) => Some(error)})
        },
    )
}

/// The audit admission and resolver see the same requested hostname.
fn admitted_dns_lookup_preserves_hostname<'a>(
    host:&'a str, expected:&'a str, admission:Result<(),u8>,
) -> (out:Result<&'a str,u8>)
    ensures out == match admission {
        Err(error) => Err(error),
        Ok(()) if host@ == expected@ => Ok(host),
        Ok(()) => Err(1u8),
    },
{
    crate::tcp_destinations::audited_lookup(host,
        |name:&'a str| -> (out:Result<(),u8>)
            ensures out == if name@ == host@ { admission } else { Err(2u8) },
        { if name == host { admission } else { Err(2u8) } },
        |name:&'a str| -> (out:Result<&'a str,u8>)
            ensures out == if name@ == expected@ { Ok(name) } else { Err(1u8) },
        { if name == expected { Ok(name) } else { Err(1u8) } },
    )
}

spec fn dns_observed_completion(
    resolved:Result<u16,u8>, worker_live:bool, retained_binding:bool, cancelled:bool,
) -> Result<u16,u8> {
    if !worker_live || !retained_binding {
        Err(1)
    } else {
        match resolved {
            Ok(_) if cancelled => Err(1),
            _ => resolved,
        }
    }
}

/// Compose admission, native worker dispatch, guest publication and completion audit.
fn dns_lookup_composes_admission_and_completion(
    host:&str, permitted:&str, guard:Result<u64,u8>,
    manifest:Option<Result<(),u8>>, admission:Result<(),u8>, resolved:Result<u16,u8>,
    worker_live:bool, retained_binding:bool, cancelled:bool,
) -> (out:(Result<u16,u8>,Option<(bool,Result<u16,u8>)>))
    ensures out == if host@ != permitted@ { (Err(1u8),None) } else {
        match guard {
            Err(error) => (Err(error),None),
            Ok(_) => match manifest {
                None => (Err(2u8),None),
                Some(Err(error)) => (Err(error),None),
                Some(Ok(())) => match admission {
                    Err(error) => (Err(error),None),
                    Ok(()) => {
                        let completed = dns_observed_completion(
                            resolved,worker_live,retained_binding,cancelled);
                        (completed,Some((true,completed)))
                    },
                },
            },
        }
    },
{
    use crate::tcp_destinations::{admit_lookup,manifest_lookup,audited_lookup,report_lookup};
    let acquired = match admit_lookup(host,
        |name:&str| -> (allowed:bool) ensures allowed == (name@ == permitted@), { name == permitted },
        || -> (out:Result<u64,u8>) ensures out == guard, { guard },
    ) {
        Ok(acquired) => acquired,
        Err(Some(error)) => return (Err(error),None),
        Err(None) => return (Err(1),None),
    };
    match manifest_lookup(manifest) {
        Ok(()) => {},
        Err(Some(error)) => return (Err(error),None),
        Err(None) => return (Err(2),None),
    }
    let dispatched = audited_lookup(host,
        |_:&str| -> (out:Result<(),u8>) ensures out == admission, { admission },
        |name:&str| -> (out:Result<Result<u16,u8>,u8>)
            ensures out == if name@ == host@ {
                Ok(dns_observed_completion(resolved,worker_live,retained_binding,cancelled))
            } else { Err(3u8) },
        {
            if name != host { return Err(3); }
            let (_,native) = dns_worker_resolves_admitted_hostname(
                (acquired,0),name,worker_live,resolved);
            let observed = match native {
                Some((_,result)) => Some(result),
                None => None,
            };
            Ok(dns_publication_requires_live_binding(observed,retained_binding,cancelled))
        },
    );
    match dispatched {
        Ok(result) => {
            let (guest,recorded) = report_lookup(host,result,
                |observed:&str,outcome:&Result<u16,u8>| -> (entry:(bool,Result<u16,u8>))
                    ensures entry == (observed@ == host@,*outcome),
                { (observed == host,*outcome) },
            );
            (guest,Some(recorded))
        },
        Err(error) => (Err(error),None),
    }
}

/// Final DNS publication uses the observed result only while the binding is live.
fn dns_publication_requires_live_binding(
    observed:Option<Result<u16,u8>>, retained_binding:bool, cancelled:bool,
) -> (out:Result<u16,u8>)
    ensures out == if retained_binding {
        match observed {
            Some(Err(error)) => Err(error),
            Some(Ok(value)) if !cancelled => Ok(value),
            _ => Err(1u8),
        }
    } else { Err(1u8) },
{
    crate::tcp_destinations::complete_bound_lookup(observed,1u8,
        |result:Option<Result<u16,u8>>| -> (bound:Option<Result<u16,u8>>)
            ensures bound == if retained_binding {
                Some(match result {
                    Some(Err(error)) => Err(error),
                    Some(Ok(value)) if !cancelled => Ok(value),
                    _ => Err(1u8),
                })
            } else { None },
        {
            if retained_binding { Some(crate::tcp_destinations::complete(result,cancelled,1u8)) }
            else { None }
        },
    )
}

/// For native IPv4, the shared block policy controls whether disclosure occurs.
fn native_ipv4_dns_disclosure(
    endpoint:([u8;4],u16), bypass:bool,
) -> (out:Option<([u8;4],u16)>)
    ensures out == if bypass || !crate::ipv4_policy::blocked_prefix(endpoint.0@[0],endpoint.0@[1]) {
        Some(endpoint)
    } else { None },
{
    crate::tcp_destinations::disclose_answer(&endpoint,
        |answer:&([u8;4],u16)| -> (allowed:bool)
            ensures allowed == (bypass || !crate::ipv4_policy::blocked_prefix(answer.0@[0],answer.0@[1])),
        {
            crate::http_hop::allow_address(bypass,answer.0,
                |address:[u8;4]| -> (blocked:bool)
                    ensures blocked == crate::ipv4_policy::blocked_prefix(address@[0],address@[1]),
                { crate::ipv4_policy::blocked(address) })
        },
        |answer:&([u8;4],u16)| -> (display:([u8;4],u16))
            ensures display == *answer, { *answer },
    )
}

/// Every IPv6 form classified as blocked is refused before display when the airlock is active.
fn normalized_ipv6_dns_disclosure(
    endpoint:([u16;8],u16), bypass:bool,
) -> (out:Option<([u16;8],u16)>)
    ensures out == if bypass || !crate::ipv6_policy::blocked_segments(endpoint.0@) {
        Some(endpoint)
    } else { None },
{
    crate::tcp_destinations::disclose_answer(&endpoint,
        |answer:&([u16;8],u16)| -> (allowed:bool)
            ensures allowed == (bypass || !crate::ipv6_policy::blocked_segments(answer.0@)),
        {
            crate::http_hop::allow_address(bypass,answer.0,
                |address:[u16;8]| -> (blocked:bool)
                    ensures blocked == crate::ipv6_policy::blocked_segments(address@),
                { crate::ipv6_policy::blocked(address) })
        },
        |answer:&([u16;8],u16)| -> (display:([u16;8],u16))
            ensures display == *answer, { *answer },
    )
}

/// Policy and display observe the same answer, including its port.
fn dns_disclosure_preserves_the_allowed_endpoint(
    endpoint:(u64,u16), allowed:u64,
) -> (out:Option<(u64,u16)>)
    ensures out == if endpoint.0 == allowed { Some(endpoint) } else { None },
{
    crate::tcp_destinations::disclose_answer(&endpoint,
        |answer:&(u64,u16)| -> (allowed_answer:bool) ensures allowed_answer == (answer.0 == allowed),
        { answer.0 == allowed },
        |answer:&(u64,u16)| -> (display:(u64,u16)) ensures display == *answer, { *answer },
    )
}

// The guest receives the child minted from the watcher inserted by this call.
fn publish_tcp_readiness<W, P: Copy, C, E, B: crate::net_reservation::ReadinessTable<W,P,C,E>>(
    table: &mut B, watcher: W,
) -> (outcome: Result<C, E>)
    ensures outcome matches Ok(child) ==> exists|parent: P| final(table).readiness_events()
        == #[trigger] old(table).readiness_events().push(crate::net_reservation::ReadinessEvent::Insert(watcher, Ok(parent)))
            .push(crate::net_reservation::ReadinessEvent::Subscribe(parent, Ok(child))),
{
    crate::net_reservation::register_readiness(table, watcher)
}

// The same readiness guard runs before accepting and before reserving the
// accepted connection. Either denied observation prevents the reservation.
fn readiness_accept_requires_both_admissions(
    before: (bool, bool, bool), after: (bool, bool, bool),
) -> (reserve: bool)
    ensures reserve == (before.0 && before.1 && !before.2
        && after.0 && after.1 && !after.2),
{
    use crate::net_reservation::admit_readiness;
    admit_readiness(before.0, before.1, || -> (retired: bool) ensures retired == before.2 { before.2 })
        && admit_readiness(after.0, after.1, || -> (retired: bool) ensures retired == after.2 { after.2 })
}

/// The readiness publisher receives the exact slot resolved and admitted.
fn subscribe_selected_listener(table:u64,requested:u32,live:bool,admitted:bool)
    -> (out:Result<(u64,u32,u32),u8>)
    ensures out==if !live {Err(1u8)} else if !admitted {Err(2u8)}
        else {Ok((table,requested,requested))},
{
    crate::net_reservation::subscribe_listener(
        table,requested,
        |_:&u64,rep:u32| -> (r:Result<u32,u8>) ensures r==if live {Ok(rep)} else {Err(1u8)},
        {if live {Ok(rep)} else {Err(1u8)}},
        |_:&u64,rep:&u32| -> (r:Result<u32,u8>) ensures r==if admitted {Ok(*rep)} else {Err(2u8)},
        {if admitted {Ok(*rep)} else {Err(2u8)}},
        |table:u64,rep:u32,guard:&u32| -> (r:Result<(u64,u32,u32),u8>)
            ensures r==Ok((table,rep,*guard)),
        {Ok((table,rep,*guard))},
    )
}

/// The watcher may enter its readiness effect only under its actual published scope.
fn watcher_readiness_admission(
    published:u64,owner:u64,published_generation:Option<u64>,generation:Option<u64>,
    device_current:bool,owner_retired:bool,
) -> (allowed:bool)
    ensures allowed==(published==owner && published_generation==generation && device_current && !owner_retired),
{
    let (matched,device)=crate::io_dispatch::poll_caller_admission(
        &published,&owner,published_generation,generation,
        |a:&u64,b:&u64| -> (same:bool) ensures same==(*a==*b), {*a==*b},
        || -> (current:bool) ensures current==device_current, {device_current},
    );
    crate::net_reservation::admit_readiness(matched,device,
        || -> (retired:bool) ensures retired==owner_retired, {owner_retired})
}

/// A watcher starts a fresh accept only with its own live pair and current admission.
fn watcher_accept_target(listener:Option<u32>,pending:Option<u32>,cancelled:bool,
    admitted:bool,reserved:bool) -> (out:Option<(u32,u32)>)
    ensures out==if !cancelled && admitted && !reserved && listener.is_some() && pending.is_some() {
        Some((listener.unwrap(),pending.unwrap()))
    } else {None},
{
    let pair=crate::net_reservation::live_watcher(
        || -> (out:Option<u32>) ensures out==listener, {listener},
        || -> (out:Option<u32>) ensures out==pending, {pending},
    )?;
    if cancelled {return None;}
    match crate::net_reservation::readiness_start(admitted,reserved) {
        crate::net_reservation::ReadinessStart::Accept=>Some(pair),
        _=>None,
    }
}

fn readiness_preserves_the_accepted_pair<S, P, E, Close>(
    accepted: Result<(S, P), E>, cancelled: bool, allowed: bool, close: Close,
) -> (outcome: crate::net_reservation::ReadinessAccept<S, P>)
    where Close: FnOnce(S),
    requires (cancelled || !allowed) ==> (accepted matches Ok((stream, _)) ==> close.requires((stream,))),
    ensures match accepted {
        Err(_) => outcome == crate::net_reservation::ReadinessAccept::Stop { peer: None },
        Ok((stream, peer)) => if cancelled || !allowed {
            outcome == crate::net_reservation::ReadinessAccept::Stop { peer: Some(peer) }
                && close.ensures((stream,), ())
        } else {
            outcome == crate::net_reservation::ReadinessAccept::Stream(stream, peer)
        },
    },
{
    crate::net_reservation::finish_readiness_accept(
        accepted, cancelled, || -> (observed: bool) ensures observed == allowed { allowed }, close,
    )
}

// Refine one terminal observation of the native atomic update. Contention
// can change the count before this observation, so no earlier load is used.
fn readiness_reservation_audits_the_selected_peer<S, P, Charge, Audit>(
    accepted: (S, P), count: usize, limit: usize, charge: Charge, audit: Audit,
) -> (transition: (usize, Option<(S, P)>))
    where Charge: FnOnce(), Audit: FnOnce(&P, bool),
    requires count < limit ==> charge.requires(()),
        (count >= limit || charge.ensures((), ())) ==> audit.requires((&accepted.1, count < limit)),
    ensures
        transition.0 as int == count as int + if count < limit { 1int } else { 0int },
        transition.1 == if count < limit { Some(accepted) } else { None },
        count < limit ==> charge.ensures((), ()),
        audit.ensures((&accepted.1, count < limit), ()),
{
    let (next, update) = match crate::net_reservation::reserve(count, limit) {
        Some(next) => (next, Ok(count)),
        None => (count, Err(count)),
    };
    let reserved = crate::net_reservation::reserve_readiness(
        accepted, update, charge,
        |selected: &(S, P), allowed: bool|
            requires *selected == accepted, allowed == (count < limit), audit.requires((&selected.1, allowed)),
            ensures audit.ensures((&accepted.1, count < limit), ()),
        { audit(&selected.1, allowed) },
    );
    (next, reserved)
}

// A pending reservation can release its original socket and both charges only once.
fn dropping_pending_tcp_releases_its_quota<S>(
    slot: &mut Option<S>, global: usize, local: usize,
) -> (released: Option<(S, (Option<usize>, Option<usize>))>)
    requires old(slot).is_some() ==> global > 0 && local > 0,
    ensures final(slot).is_none(),
        released == match *old(slot) {
            None => None,
            Some(socket) => Some((socket, (Some((global - 1) as usize), Some((local - 1) as usize)))),
        },
{
    use crate::net_reservation::{release_count, take_pending_for_release};
    take_pending_for_release(slot,
        || -> (counts: (Option<usize>, Option<usize>))
            ensures counts == (
                if global > 0 { Some((global - 1) as usize) } else { None },
                if local > 0 { Some((local - 1) as usize) } else { None },
            )
        { (release_count(global), release_count(local)) },
    )
}

fn denied_ready_socket_never_reaches_stream_publication<S, D, E, H, B, Refuse>(
    table: &mut B, accepted: S, error: E, refuse: Refuse,
) -> (outcome: Result<(H, D), E>)
    where B: crate::net_reservation::StreamTable<S,H,E>, Refuse: FnOnce(S),
    requires refuse.requires((accepted,)),
    ensures outcome == Err(error), refuse.ensures((accepted,), ()),
        final(table).events() == old(table).events(),
{
    use crate::net_reservation::{authorize_tcp_delivery, register, StreamCharge};
    let (socket, admission) = authorize_tcp_delivery(accepted, Err(error), refuse)?;
    match register(table, socket, StreamCharge::Reserved) {
        Ok(handle) => Ok((handle, admission)),
        Err(crate::net_reservation::RegisterError::Table(error)) => Err(error),
        Err(crate::net_reservation::RegisterError::Quota) => { assert(false); unreachable!() },
    }
}

// A successful recheck transfers the original socket into the production
// registration sequence while preserving the admission through the call.
fn admitted_tcp_delivery_preserves_socket_and_charge<S, D, E, H, B, Refuse>(
    table: &mut B, accepted: S, admission: D, reserved: bool, refuse: Refuse,
) -> (result: (Result<H, crate::net_reservation::RegisterError<E>>, D))
    where B: crate::net_reservation::StreamTable<S,H,E>, Refuse: FnOnce(S),
    ensures ({
        use crate::net_reservation::{Event, RegisterError};
        let before = old(table).events();
        let charged = before.push(if reserved { Event::Claim } else { Event::Reserve(true) });
        result.1 == admission &&
        final(table).events() == match result.0 {
            Ok(handle) => charged.push(Event::Publish(accepted, Ok(handle))),
            Err(RegisterError::Table(error)) => charged.push(Event::Publish(accepted, Err(error))).push(Event::Release),
            Err(RegisterError::Quota) => before.push(Event::Reserve(false)),
        } && (result.0 matches Err(RegisterError::Quota) ==> !reserved)
    }),
{
    use crate::net_reservation::{authorize_tcp_delivery, register, StreamCharge};
    let Ok((socket, held)) = authorize_tcp_delivery(accepted, Ok::<D, E>(admission), refuse) else {
        assert(false);
        unreachable!()
    };
    let charge = if reserved { StreamCharge::Reserved } else { StreamCharge::Fresh };
    let result = register(table, socket, charge);
    (result, held)
}

// A write-ahead denial supplies no resolver inputs. A successful audit
// retains the endpoint and checks all observed answers for that same port.
fn audited_tcp_resolution_retains_endpoint<'a,Resolve>(
    host: &'a str, port:u16, audit:Result<(),u8>, answers:&'a [(bool,u16,u128)], resolve:Resolve,
) -> (out:Result<(&'a str,u16,Result<&'a [(bool,u16,u128)],Refusal>),u8>)
    where Resolve: FnOnce(&'a str,u16) -> &'a [(bool,u16,u128)],
    requires audit.is_ok() ==> resolve.requires((host,port)),
        resolve.ensures((host,port),answers),
        forall|other: &'a [(bool,u16,u128)]|
            resolve.ensures((host,port),other) ==> other == answers,
    ensures match audit {
        Err(error) => out == Err(error),
        Ok(()) => out matches Ok((name,selected_port,result)) && name == host && selected_port == port
            && (result matches Err(Refusal::Empty)) == (answers.len() == 0)
            && (result matches Ok(selected) ==> selected == answers
                && forall|i:int| 0 <= i < selected.len() ==> (#[trigger] selected@[i]).0 && selected@[i].1 == port),
    },
{
    let (name,selected_port) = crate::tcp_destinations::audited_endpoint(host,port,audit)?;
    let observed = resolve(name,selected_port);
    assert(observed == answers);
    Ok((name,selected_port,dial(observed,selected_port)))
}

// Connect hands off only the admitted list. Confirming the observed peer
// returns precisely the connected socket and requires membership in that list.
fn admitted_tcp_peer_retains_socket<S>(
    answers:&[(bool,u16,u128)], port:u16, peer:(bool,u16,u128), socket:S,
) -> (out:Option<S>)
    ensures out.is_some() ==> out == Some(socket) && peer.0 && peer.1 == port
        && exists|i:int| 0 <= i < answers.len() && #[trigger] answers@[i] == peer,
{
    let Ok(selected) = dial(answers,port) else { return None; };
    let same = |a:&(bool,u16,u128), b:&(bool,u16,u128)| -> (equal:bool)
        ensures equal == (*a == *b),
    { a.0 == b.0 && a.1 == b.1 && a.2 == b.2 };
    let out = crate::tcp_destinations::confirm_peer(selected, &peer, socket, same,
        Ghost(|a:&(bool,u16,u128), b:&(bool,u16,u128)| *a == *b));
    proof {
        if out.is_some() {
            let i = choose|i:int| 0 <= i < selected.len() && #[trigger] selected@[i] == peer;
            assert(selected@[i].0 && selected@[i].1 == port);
        }
    }
    out
}

// An unconfirmed socket leaves the table untouched. A confirmed socket
// takes fresh quota and publishes under the handle returned by the table.
fn publish_confirmed_outbound_tcp<S,H,E,B:crate::net_reservation::StreamTable<S,H,E>>(
    table:&mut B, answers:&[(bool,u16,u128)], port:u16, peer:(bool,u16,u128), socket:S,
) -> (out:Option<Result<H,crate::net_reservation::RegisterError<E>>>)
    ensures ({
        use crate::net_reservation::{Event, RegisterError};
        let before = old(table).events();
        let charged = before.push(Event::Reserve(true));
        final(table).events() == match out {
            None => before,
            Some(Ok(handle)) => charged.push(Event::Publish(socket,Ok(handle))),
            Some(Err(RegisterError::Table(error))) =>
                charged.push(Event::Publish(socket,Err(error))).push(Event::Release),
            Some(Err(RegisterError::Quota)) => before.push(Event::Reserve(false)),
        }
        && (out.is_some() ==> peer.0 && peer.1 == port
            && exists|i:int| 0 <= i < answers.len() && #[trigger] answers@[i] == peer)
    }),
{
    use crate::net_reservation::{register, StreamCharge};
    let confirmed = admitted_tcp_peer_retains_socket(answers,port,peer,socket)?;
    Some(register(table,confirmed,StreamCharge::Fresh))
}

// One observation at publication admits only a completed, non-cancelled
// result. An observed timeout keeps its error and cannot reserve quota.
fn finish_outbound_tcp<S,H,B:crate::net_reservation::StreamTable<S,H,u8>>(
    table:&mut B, observed:Option<Result<S,u8>>, cancelled:bool, closed:u8,
) -> (out:Result<Result<H,crate::net_reservation::RegisterError<u8>>,u8>)
    ensures ({
        use crate::net_reservation::{Event, RegisterError};
        let before = old(table).events();
        let charged = before.push(Event::Reserve(true));
        match observed {
            Some(Ok(socket)) if !cancelled => out matches Ok(publication)
                && final(table).events() == match publication {
                    Ok(handle) => charged.push(Event::Publish(socket,Ok(handle))),
                    Err(RegisterError::Table(error)) =>
                        charged.push(Event::Publish(socket,Err(error))).push(Event::Release),
                    Err(RegisterError::Quota) => before.push(Event::Reserve(false)),
                },
            Some(Err(error)) => out == Err(error) && final(table).events() == before,
            _ => out == Err(closed) && final(table).events() == before,
        }
    }),
{
    use crate::net_reservation::{register, StreamCharge};
    let socket = crate::tcp_destinations::complete(observed,cancelled,closed)?;
    Ok(register(table,socket,StreamCharge::Fresh))
}

// A result observed at the cutoff cannot start any quota or table effect.
fn expired_tcp_completion_has_no_effect<S,H,B:crate::net_reservation::StreamTable<S,H,u8>>(
    table:&mut B, observed:Result<S,u8>, timeout:u8, closed:u8,
) -> (out:Result<Result<H,crate::net_reservation::RegisterError<u8>>,u8>)
    ensures out == Err(timeout), final(table).events() == old(table).events(),
{
    let selected = crate::tcp_destinations::timed_completion(observed,true).unwrap_or(Err(timeout));
    finish_outbound_tcp(table,Some(selected),false,closed)
}

// The native projection supplies one optional display value per address.
fn disclose_dns_observation(
    answers:&[(bool,u128)],
) -> (out:Vec<u128>)
    ensures out@ == crate::tcp_destinations::disclosure(answers@,
        |answer:&(bool,u128)| if answer.0 { Some(answer.1) } else { None }),
{
    crate::tcp_destinations::disclose(answers,
        |answer:&(bool,u128)| -> (text:Option<u128>)
            ensures text == if answer.0 { Some(answer.1) } else { None },
        { if answer.0 { Some(answer.1) } else { None } },
        Ghost(|answer:&(bool,u128)| if answer.0 { Some(answer.1) } else { None }))
}

fn finish_dns_observation(
    observed:Option<Result<&[(bool,u128)],u8>>, cancelled:bool, closed:u8,
) -> (out:Result<Vec<u128>,u8>)
    ensures match observed {
        Some(Err(error)) => out == Err(error),
        Some(Ok(answers)) if !cancelled => out matches Ok(output)
            && output@ == crate::tcp_destinations::disclosure(answers@,
                |answer:&(bool,u128)| if answer.0 { Some(answer.1) } else { None }),
        _ => out == Err(closed),
    },
{
    crate::tcp_destinations::format_dns_observation(
        observed.unwrap_or(Err(closed)),cancelled,closed,
        |answers:&[(bool,u128)]| -> (out:Vec<u128>)
            ensures out@ == crate::tcp_destinations::disclosure(answers@,
                |answer:&(bool,u128)| if answer.0 { Some(answer.1) } else { None }),
        { disclose_dns_observation(answers) },
    )
}

fn dns_poll_uses_bound_input<I,T,Effect>(bound:bool, live_device:bool, cancelled:bool, input:I, effect:Effect)
    -> (out:Option<T>)
    where Effect:FnOnce(I)->T,
    requires bound && live_device && !cancelled ==> effect.requires((input,)),
    ensures if !bound || !live_device || cancelled { out.is_none() }
        else { out matches Some(value) && effect.ensures((input,),value) },
{
    crate::tcp_destinations::poll_bound_dns(input,
        |observed:I| -> (selected:Option<T>)
            requires bound && live_device && !cancelled ==> effect.requires((observed,)),
            ensures if !bound || !live_device || cancelled { selected.is_none() }
                else { selected matches Some(value) && effect.ensures((observed,),value) },
        {
            if !live_device || !bound { None }
            else { crate::tcp_destinations::dns_bound_effect(!cancelled,observed,effect) }
        },
    )
}

fn dns_worker_start_respects_principal_retirement<I,T,Effect>(
    instance_closed:bool,
    entries:&std::collections::HashMap<u64,crate::principal_invocation_state::PrincipalInvocation>,
    key:u64, device_live:bool, bound:bool, cancelled:bool, input:I, effect:Effect,
) -> (out:Option<T>)
    where Effect:FnOnce(I)->T,
    requires vstd::std_specs::hash::hash_map_inv(entries),
        device_live && bound && !cancelled && !instance_closed && !crate::principal_invocation_state::binding(entries@,key).0
            ==> effect.requires((input,)),
    ensures if !device_live || !bound || cancelled || instance_closed || crate::principal_invocation_state::binding(entries@,key).0 {
        out.is_none()
    } else {
        out matches Some(value) && effect.ensures((input,),value)
    },
{
    let observed = if device_live {
        Some(if bound {
            Some(!cancelled && crate::principal_invocation_state::may_start_locked(
                instance_closed,entries,&key))
        } else { None })
    } else { None };
    let live = crate::tcp_destinations::dns_worker_may_start(observed);
    crate::tcp_destinations::dns_bound_effect(live,input,effect)
}

/// Refusal skips resolution. An admitted worker resolves the exact supplied hostname.
fn dns_worker_resolves_admitted_hostname<'a>(
    work:(u64,u64), hostname:&'a str, live:bool, resolved:Result<u16,u8>,
) -> (out:((u64,u64),Option<(&'a str,Result<u16,u8>)>))
    ensures out == (work,if live { Some((hostname,resolved)) } else { None }),
{
    crate::tcp_destinations::run_admitted_dns_work(work,hostname,
        |_:&(u64,u64)| -> (admitted:bool) ensures admitted == live, { live },
        |name:&'a str| -> (value:(&'a str,Result<u16,u8>))
            ensures value == (name,resolved), { (name,resolved) },
    )
}

// The UDP effect decision has no table, resolver, or socket input.
fn publish_udp_ready_sentinel<P:Copy,C,E,B:crate::net_reservation::ReadinessTable<(),P,C,E>>(
    table:&mut B,
) -> (out:Result<C,E>)
    ensures ({
        use crate::net_reservation::ReadinessEvent;
        let before = old(table).readiness_events();
        let after = final(table).readiness_events();
        ||| out matches Err(error) && after == before.push(ReadinessEvent::Insert((),Err(error)))
        ||| exists|parent:P| after == #[trigger] before.push(ReadinessEvent::Insert((),Ok(parent)))
            .push(ReadinessEvent::Subscribe(parent,out))
            + if out.is_err() { seq![ReadinessEvent::Discard(parent)] } else { Seq::empty() }
    }),
{
    crate::net_reservation::register_readiness(table,())
}

fn dispose_udp_only_selects_the_supplied_entry(rep:u32, owned:bool) -> (selected:Option<u32>)
    ensures selected == (if owned { Some(rep) } else { None }),
{
    crate::tcp_destinations::dispose_udp(rep, owned, |entry:u32| -> (out:u32)
        ensures out == entry,
    { entry })
}

fn unavailable_udp_returns_only_the_denial<T,E>(denial:E) -> (out:Result<T,E>)
    ensures out == Err(denial),
{
    crate::tcp_destinations::deny_udp(denial)
}

fn inert_tcp_stream_preserves_publication<H,E,Insert>(kind:bool, insert:Insert)
    -> (out:Result<H,E>)
    where Insert:FnOnce(bool)->Result<H,E>,
    requires insert.requires((kind,)),
    ensures insert.ensures((kind,),out),
{
    crate::tcp_destinations::publish_inert_stream(kind,insert)
}

fn inert_tcp_stream_cannot_return_data<T,E>(closed:E) -> (out:Result<T,E>)
    ensures out == Err(closed),
{
    crate::tcp_destinations::closed_stream(closed)
}

fn dial(answers:&[(bool,u16,u128)], port:u16) -> (out:Result<&[(bool,u16,u128)],Refusal>)
    ensures
        (out matches Err(Refusal::Empty)) == (answers.len() == 0),
        (out matches Err(Refusal::Denied)) == (exists|i:int| 0 <= i < answers.len()
            && (!(#[trigger] answers@[i]).0 || answers@[i].1 != port)),
        out matches Ok(selected) ==> selected == answers && selected.len() > 0
            && forall|i:int| 0 <= i < selected.len() ==> (#[trigger] selected@[i]).0 && selected@[i].1 == port,
{
    let check = |a:&(bool,u16,u128),p:u16| -> (allow:bool)
        ensures allow == (a.0 && a.1 == p), { a.0 && a.1 == p };
    let out = connect(answers,port,check,
        |selected:&[(bool,u16,u128)]| -> (r:&[(bool,u16,u128)]) ensures r == selected, { selected });
    proof {
        match out {
            Ok(_) => {
                assert forall|i:int| 0 <= i < answers.len() implies
                    (#[trigger] answers@[i]).0 && answers@[i].1 == port by {
                    assert(check.ensures((&answers@[i],port),true));
                }
            }
            Err(Refusal::Denied) => {
                let i = choose|i:int| 0 <= i < answers.len() && #[trigger] check.ensures((&answers@[i],port),false);
                assert(!answers@[i].0 || answers@[i].1 != port);
            }
            _ => {}
        }
    }
    out
}
}

verus! {
fn accepted_listener(request: crate::tcp_bind_target::Address, port: u16,
    actual: crate::tcp_bind_target::Address, assigned: u16) -> (out: Option<(crate::tcp_bind_target::Address,u16)>)
    ensures ({
        let loopback = match request {
            crate::tcp_bind_target::Address::V4(bits) => 0x7f000000 <= bits <= 0x7fffffff,
            crate::tcp_bind_target::Address::V6(bits) => bits == 1,
        };
        out == if loopback && actual == request && assigned != 0 && (port == 0 || assigned == port) {
            Some((actual,assigned))
        } else { None }
    }),
{
    let target = crate::tcp_bind_target::Target::admit(request, port)?;
    let (ip, requested_port) = target.endpoint();
    assert(ip == request && requested_port == port);
    target.confirm((actual,assigned), |observed:&(crate::tcp_bind_target::Address,u16)|
        -> (r:(crate::tcp_bind_target::Address,u16)) ensures r == *observed, { *observed }).ok()
}
}

verus! {
// A contender that observes a committed change must use the new occupancy.
fn successive_reservations(count: usize, limit: usize) -> (second: Option<usize>)
    ensures if count as int + 2 <= limit as int {
        second matches Some(n) && n as int == count as int + 2
    } else { second.is_none() },
{
    let first = crate::net_reservation::reserve(count, limit)?;
    crate::net_reservation::reserve(first, limit)
}
}

verus! {
// The second accept cannot receive the first accept's reserved socket, even
// when the stream budget is already exhausted at the first observation.
fn successive_accepts<T>(slot: &mut Option<T>, count: usize, limit: usize)
    -> (out: (crate::net_reservation::TcpAcceptAdmission<T>, crate::net_reservation::TcpAcceptAdmission<T>))
    ensures
        final(slot).is_none(),
        match *old(slot) {
            Some(value) => out.0 matches crate::net_reservation::TcpAcceptAdmission::Reserved(v) && v == value,
            None => if count < limit { out.0 is Fresh } else { out.0 is Full },
        },
        if count < limit { out.1 is Fresh } else { out.1 is Full },
{
    let first = crate::net_reservation::admit(slot, limit, || -> (n: usize) ensures n == count, { count });
    let second = crate::net_reservation::admit(slot, limit, || -> (n: usize) ensures n == count, { count });
    (first, second)
}
}

verus! {
// Delivering a readiness reservation at capacity cannot take a fresh quota
// unit. A failed insertion must release the charge and return the table error.
fn publish_reserved<S,H,E,B:crate::net_reservation::StreamTable<S,H,E>>(
    table: &mut B, slot: &mut Option<S>, limit: usize,
) -> (out: Result<H,crate::net_reservation::RegisterError<E>>)
    requires old(slot).is_some(),
    ensures final(slot).is_none(),
        match out {
            Ok(h) => final(table).events() == old(table).events()
                .push(crate::net_reservation::Event::Claim)
                .push(crate::net_reservation::Event::Publish(old(slot).unwrap(),Ok(h))),
            Err(crate::net_reservation::RegisterError::Table(e)) => final(table).events() == old(table).events()
                .push(crate::net_reservation::Event::Claim)
                .push(crate::net_reservation::Event::Publish(old(slot).unwrap(),Err(e)))
                .push(crate::net_reservation::Event::Release),
            Err(crate::net_reservation::RegisterError::Quota) => false,
        },
{
    use crate::net_reservation::{admit,register,TcpAcceptAdmission,StreamCharge};
    match admit(slot,limit,|| -> (n:usize) ensures n == limit, { limit }) {
        TcpAcceptAdmission::Reserved(s) => register(table,s,StreamCharge::Reserved),
        _ => { assert(false); Err(crate::net_reservation::RegisterError::Quota) },
    }
}
}
