"""Mutations requiring the hosted TCP trace to reject weakened guarantees."""

from pathlib import Path

from .common import replace_once


def audit_and_peer_defects():
    yield (
        "DNS polling may substitute the task context at the authority adapter",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "ensures poll.ensures((input,),out),",
            "ensures exists|other:I| #[trigger] poll.ensures((other,),out),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS worker may start without a live binding",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "ensures out == (observed == Some(Some(true))),",
            "ensures observed == Some(Some(true)) ==> out,"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS audit completion may ignore a lost guest binding",
        Path("verification/hosted_tcp_destinations.rs"),
        lambda source: replace_once(source,
            "Ok(dns_publication_requires_live_binding(observed,retained_binding,cancelled))",
            "Ok(dns_publication_requires_live_binding(observed,true,cancelled))"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS worker may resolve a different hostname",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "&& resolve.ensures((input,),result))),",
            "&& (exists|other:Input| #[trigger] resolve.ensures((other,),result)))),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "cancelled DNS result may reach the formatter",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "Ok(_) if cancelled => out == Err(closed),",
            "Ok(_) if cancelled => true,"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS worker may relinquish its original admission during resolution",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "ensures out.0 == work,\n",
            "ensures"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS publication may return a result after losing the caller binding",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "ensures (bound.ensures((observed,),None) && out == Err(closed)) ||",
            "ensures bound.ensures((observed,),None) ||"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS lookup can reach completion after a write-ahead refusal",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "ensures (out matches Err(error) && audit.ensures((host,),Err(error))) ||\n"
            "        (audit.ensures((host,),Ok(())) && resolve.ensures((host,),out)),",
            "ensures (exists|error:E| #[trigger] audit.ensures((host,),Err(error))) ||\n"
            "        (audit.ensures((host,),Ok(())) && resolve.ensures((host,),out)),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS caller admission may accept a hostname denied by principal policy",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "Ok(guard) => policy.ensures((host,),true) && begin.ensures((),Ok(guard)),",
            "Ok(guard) => begin.ensures((),Ok(guard)),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS manifest cancellation may allow resolution",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "ensures out == match observed {\n        Some(Ok(())) => Ok(()),",
            "ensures observed.is_some() ==> out == match observed {\n        Some(Ok(())) => Ok(()),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS completion audit can report a different resolver result",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "ensures out.0 == result, report.ensures((host,&result),out.1),",
            "ensures out.0 == result,"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS audit admission may pass a different hostname to the resolver",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "(audit.ensures((host,),Ok(())) && resolve.ensures((host,),out)),",
            "(audit.ensures((host,),Ok(())) && (exists|other:&str| #[trigger] resolve.ensures((other,),out))),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "address disclosure may ignore a block decision when the airlock is enabled",
        Path("crates/astrid-capsule/src/engine/wasm/host/http/hop.rs"),
        lambda source: replace_once(source,
            "ensures if bypass { allowed } else { blocked.ensures((address,),!allowed) },",
            "ensures bypass ==> allowed,"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "IPv6 disclosure may ignore the shared normalized block policy",
        Path("crates/astrid-core/src/net/ipv6_policy.rs"),
        lambda source: replace_once(source,
            "ensures out == blocked_segments(segments@),",
            "ensures out ==> blocked_segments(segments@),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "native IPv4 disclosure may ignore the shared block policy",
        Path("crates/astrid-core/src/net/ipv4_policy.rs"),
        lambda source: replace_once(source,
            "ensures out == blocked_prefix(octets@[0],octets@[1]),",
            "ensures out ==> blocked_prefix(octets@[0],octets@[1]),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "DNS disclosure can format an endpoint other than the admitted answer",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda s: replace_once(
            s,
            "Some(display) => check.ensures((address,),true) && format.ensures((address,),display),",
            "Some(_) => check.ensures((address,),true),",
        ),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "outbound TCP audit may replace the DNS endpoint",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    ensures out == match audit { Ok(()) => Ok((host,port)), Err(error) => Err(error) },",
            "    ensures out.is_ok() == audit.is_ok(),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )
    yield (
        "outbound TCP may publish a socket whose peer is outside the admitted list",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    ensures out == if exists|i:int| 0 <= i < answers.len() && #[trigger] same(&answers@[i],peer) {\n"
            "        Some(socket)\n"
            "    } else { None },",
            "    ensures out.is_some() ==> out == Some(socket),"),
        Path("verification/hosted_tcp_destinations.rs"),
    )

    trace = Path("verification/hosted_tcp_destinations.rs")
    yield (
        "outbound TCP publication claims quota without a fresh reservation",
        trace,
        lambda source: replace_once(source,
            "Some(register(table,confirmed,StreamCharge::Fresh))",
            "Some(register(table,confirmed,StreamCharge::Reserved))"),
        trace,
    )

    yield (
        "outbound TCP completion may disregard cancellation",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    ensures out == match observed {\n"
            "        Some(Err(error)) => Err(error),\n"
            "        Some(Ok(socket)) if !cancelled => Ok(socket),\n"
            "        _ => Err(closed),\n"
            "    },",
            "    ensures observed matches Some(Err(error)) ==> out == Err(error),"),
        trace,
    )

    yield (
        "outbound TCP deadline may retain an expired completion",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    ensures out == if expired { None } else { Some(observed) },",
            "    ensures !expired ==> out == Some(observed),"),
        trace,
    )

    yield (
        "DNS address disclosure may lose the exact selected sequence",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    ensures out@ == disclosure(answers@,project),",
            "    ensures out@.len() <= answers@.len(),"),
        trace,
    )

    yield (
        "DNS completion may disclose after observed cancellation",
        trace,
        lambda source: replace_once(source,
            "        observed.unwrap_or(Err(closed)),cancelled,closed,",
            "        observed.unwrap_or(Err(closed)),false,closed,"),
        trace,
    )

    yield (
        "DNS polling may lose the admitted input or operation",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "        out matches Some(value) && effect.ensures((input,),value)",
            "        out.is_some()"),
        trace,
    )

    yield (
        "DNS worker start may ignore principal retirement",
        Path("crates/astrid-capsule/src/engine/wasm/principal_tracker/state.rs"),
        lambda source: replace_once(source,
            "    ensures allowed == (!closed && !binding(entries@,*key).0),",
            "    ensures closed ==> !allowed,"),
        trace,
    )

    yield (
        "unavailable UDP decision may lose its typed denial",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "pub(super) fn deny_udp<T,E>(denial:E) -> (out:Result<T,E>)\n    ensures out == Err(denial),",
            "pub(super) fn deny_udp<T,E>(denial:E) -> (out:Result<T,E>)\n    ensures out.is_err(),"),
        trace,
    )

    yield (
        "UDP disposal calls deletion for a borrowed handle",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    if owned { Some(delete(rep)) } else { None }",
            "    Some(delete(rep))"),
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
    )

    yield (
        "UDP disposal may select a different representation",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    ensures if owned { out matches Some(value) && delete.ensures((rep,),value) } else { out.is_none() },",
            "    ensures true,"),
        trace,
    )

    yield (
        "inert TCP publication may lose the exact insertion result",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"),
        lambda source: replace_once(source,
            "    ensures insert.ensures((stream,),out),",
            "    ensures true,"),
        trace,
    )


def bind_and_dial_defects():
    inbound = Path("crates/astrid-capsule/src/engine/wasm/host/net/bind_target.rs")
    quota = inbound.with_name("reservation.rs")
    yield ("denied TCP delivery may skip closing its accepted socket", quota,
           lambda s: replace_once(s, "delivery == Err(error) && refuse.ensures((accepted,), ())", "delivery == Err(error)"),
           Path("verification/hosted_tcp_destinations.rs"))
    yield ("pending TCP release may retain its reservation", quota,
           lambda s: replace_once(s, "    ensures final(slot).is_none(),\n        match *old(slot)", "    ensures true,\n        match *old(slot)"),
           Path("verification/hosted_tcp_destinations.rs"))
    yield (
        "TCP readiness reservation loses the audited connection",
        quota,
        lambda s: replace_once(s, "        audit.ensures((&accepted, update.is_ok()), ()),", "        true,"),
        Path("verification/hosted_tcp_destinations.rs"),
    )

    yield (
        "TCP readiness may discard a different peer",
        quota,
        lambda s: replace_once(s, "=> observed == Some(peer)",
                               "=> true"),
        Path("verification/hosted_tcp_destinations.rs"),
    )

    yield (
        "TCP readiness may reserve after a denied device observation",
        quota,
        lambda s: replace_once(s, "        (!caller_matches || !device_admitted) ==> !allowed,",
                               "        true,"),
        Path("verification/hosted_tcp_destinations.rs"),
    )

    yield (
        "readiness allocation loses the exact inserted watcher",
        quota,
        lambda s: replace_once(
            s, "        ||| exists|parent: P| after",
            "        ||| outcome.is_ok()\n        ||| exists|parent: P| after",
        ),
        Path("verification/hosted_tcp_destinations.rs"),
    )

    inbound_trace = Path("verification/hosted_tcp_destinations.rs")
    for name, source, original, changed in [
        ("loses the published observation", inbound, "Ok(observed)\n            } else { Err(observed) },", "out\n            } else { Err(observed) },"),
        ("loses nonloopback refusal", inbound, "else { out.is_none() },", "else { true },"),
        ("accepts a zero assigned port", inbound_trace, "target.confirm((actual,assigned),", "target.confirm((actual,if assigned == 0 { 1 } else { assigned }),"),
        ("uses an unrelated fixed port", inbound_trace, "Target::admit(request, port)", "Target::admit(request, 0)"),
        ("changes the admitted address", inbound, "t.requested() == (address, port)", "t.requested().1 == port"),
        ("forgets the OS operand", inbound, "out == self.requested()", "out.1 == self.requested().1"),
        ("permits a mismatched endpoint", inbound, "} else { Err(observed) },", "} else { out },"),
        ("allows a missing table rollback", quota, "Err(RegisterError::Table(e)) => charged.push(Event::Publish(socket,Err(e))).push(Event::Release)", "Err(RegisterError::Table(e)) => final(table).events()"),
        ("loses published handle identity", quota, "Ok(handle) => charged.push(Event::Publish(socket,Ok(handle)))", "Ok(handle) => final(table).events()"),
        ("allows quota refusal for a claimed socket", quota, "==> charge is Fresh", "==> true"),
        ("forgets the accepted socket", quota, "*old(slot) == Some(value)", "old(slot).is_some()"),
        ("retains a spent accept slot", quota, "final(slot).is_none(),\n        match admission", "true,\n        match admission"),
        ("allows fresh accept at capacity", quota, "&& n < limit", "&& n <= limit"),
        ("loses the reserved unit", quota, "n as int == count as int + 1", "n > count"),
        ("loses full-capacity refusal", quota, "else { next.is_none() }", "else { true }"),
    ]:
        yield (
            f"inbound TCP {name}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b), inbound_trace,
        )
    tcp = Path("crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs")
    tcp_trace = Path("verification/hosted_tcp_destinations.rs")
    for name, original, changed in [
        ("loses empty-answer refusal", "(out matches Err(Refusal::Empty)) == (answers.len() == 0)", "answers.len() == 0 ==> (out matches Err(Refusal::Empty))"),
        ("loses the rejected address", "&& #[trigger] check.ensures((&answers@[i],port),false)", "&& (#[trigger] check.ensures((&answers@[i],port),false) || port == 0)"),
        ("loses a successful address check", "==> #[trigger] check.ensures((&answers@[i],port),true)", "==> (#[trigger] check.ensures((&answers@[i],port),true) || port == 0)"),
        ("loses the exact dial list", "out matches Ok(r) ==> dial.ensures((answers,),r)", "out matches Ok(r) ==> true"),
    ]:
        yield (
            f"TCP dial {name}", tcp,
            lambda s, a=original, b=changed: replace_once(s, a, b), tcp_trace,
        )
