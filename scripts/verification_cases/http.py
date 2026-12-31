"""HTTP redirect, request body, and stream-slot proof checks."""
from pathlib import Path

from .common import replace_once


def defects():
    admission = Path("crates/astrid-kernel/src/audit_sink/admission_state.rs")
    batch_commit = Path("crates/astrid-audit/src/log/batch_commit.rs")
    yield (
        "audit fallback can substitute the selected chain head", batch_commit,
        lambda s: replace_once(s, "let (entry,head) = entries[completed];", "let (entry,head) = entries[0];"),
        batch_commit,
    )
    yield (
        "atomic audit route ignores the batch limit", batch_commit,
        lambda s: replace_once(s, "    count <= limit && supports()", "    count > limit || supports()"),
        batch_commit,
    )
    yield (
        "atomic HTTP audit storage acknowledgement loses the apply result", batch_commit,
        lambda s: replace_once(s, "        out.push(applied);", "        out.push(true);"),
        batch_commit,
    )
    guest_audit = Path("verification/hosted_guest_audit.rs")
    yield (
        "HTTP audit settlement accepts an incomplete storage acknowledgement", guest_audit,
        lambda s: replace_once(
            s, "if !crate::audit_batch_commit::complete(acknowledgements,entries.len()) {",
            "if acknowledgements.len() != entries.len() {",
        ),
        guest_audit,
    )
    yield (
        "HTTP audit batch settlement can discard submitted slots", admission,
        lambda s: replace_once(
            s, "ensures out.0@ == slots@,", "ensures out.0@.len() == slots@.len(),",
        ),
        Path("verification/hosted_guest_audit.rs"),
    )
    yield (
        "HTTP completion can retain a failed append observer", admission,
        lambda s: replace_once(
            s, "ensures taken == *old(observer), final(observer).is_none(),",
            "ensures taken == *old(observer),",
        ),
        Path("verification/hosted_guest_audit.rs"),
    )
    yield (
        "HTTP completion waiter ignores a closed audit lane", admission,
        lambda s: replace_once(s, "    if closed || queued >= capacity {", "    if queued >= capacity {"),
        admission,
    )
    yield (
        "HTTP audit admission may substitute a different entry ID",
        Path("verification/hosted_http_hop.rs"),
        lambda text: replace_once(text,
            "http_hop::require_audit_entry(entry, unavailable);",
            "http_hop::require_audit_entry(Some(0), unavailable);"),
    )
    yield (
        "HTTP restart response may ignore the original principal UID",
        Path("crates/astrid-audit/src/entry/http_binding.rs"),
        lambda text: replace_once(text,
            "    reference == Some(request) && sequence == reply_sequence\n        && same_run && same_uid && same_actor",
            "    reference == Some(request) && sequence == reply_sequence\n        && same_run && same_actor"),
    )
    yield (
        "audit prune may admit an unanswered HTTP request",
        Path("crates/astrid-audit/src/entry/http_binding.rs"),
        lambda text: replace_once(text, "    pending == 0", "    true"),
    )
    yield (
        "HTTP pending index may retain an already completed request",
        Path("crates/astrid-audit/src/entry/http_binding.rs"),
        lambda text: replace_once(text, "else if linked_response { false }", "else if linked_response { true }"),
    )
    yield (
        "HTTP completion may acknowledge a failed append",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(text, "    if !durable { return false; }\n", ""),
    )
    yield (
        "HTTP response may discard its captured principal UID",
        Path("crates/astrid-audit/src/entry/http_binding.rs"),
        lambda text: replace_once(text, "    receipt\n", "    None\n"),
    )
    yield (
        "HTTP response may replace the original run and capsule identity",
        Path("crates/astrid-audit/src/entry/http_binding.rs"),
        lambda text: replace_once(text, "        Some(original) => original,", "        Some(_) => fallback,"),
    )
    yield from event_frame_poll()
    yield from bearer_lifetime()
    reservation = Path("crates/astrid-kernel/src/pair_token/reservation_plan.rs")
    yield (
        "pair reservation may reuse its source address as its destination",
        reservation,
        lambda text: replace_once(text, "let destination = to.key(hash);", "let destination = from.key(hash);"),
    )
    transcript = Path("crates/astrid-core/src/session_token/registered_bearer.rs")
    yield (
        "paired bearer may discard the durable principal UID",
        transcript,
        lambda text: replace_once(text, "let bound = registration_transcript(claims, owner);", "let bound = registration_transcript(claims, claims);"),
    )
    yield (
        "pair consumption may target the redeemable location",
        reservation,
        lambda text: replace_once(text, "reservation: ReservationState::Reserved.key(hash),",
                                  "reservation: ReservationState::Redeemable.key(hash),"),
    )
    yield (
        "pair activation may substitute the reserved key for its journal key",
        reservation,
        lambda text: replace_once(text, "let activation = activation_key(hash);",
                                  "let activation = ReservationState::Reserved.key(hash);"),
    )
    yield (
        "pair activation retirement may delete the reserved token address",
        reservation,
        lambda text: replace_once(text, "journal: activation_key(hash), expected",
                                  "journal: ReservationState::Reserved.key(hash), expected"),
    )
    self_device = Path("crates/astrid-kernel/src/kernel_router/admin/self_device_revocation.rs")
    yield (
        "self-revocation may acknowledge a different registration generation",
        self_device,
        lambda text: replace_once(text, "(Some(admitted), Some(retired)) => admitted == retired,", "(Some(_), Some(_)) => true,"),
    )
    ack = Path("crates/astrid-gateway/src/auth/revocation_ack/selection.rs")
    yield (
        "HTTP self-revocation may release a different request's completion",
        ack,
        lambda text: replace_once(text, "if same_request(expected, &ticket) { Some(empty()) } else { None }",
                                  "Some(empty())"),
    )
    lifetime = Path("crates/astrid-gateway/src/auth/lifetime.rs")
    yield (
        "HTTP release scope may lose its original handoff",
        lifetime,
        lambda text: replace_once(text, "    handoff.take()", "    None"),
    )
    yield (
        "HTTP handoff may discard an authorized output",
        lifetime,
        lambda text: replace_once(text, "if allowed { Some(handoff()) } else { None }", "None"),
    )
    yield (
        "gateway registration admission may bypass the observed lookup",
        lifetime,
        lambda text: replace_once(text, "active.ensures((principal,key,id), allowed)", "true"),
        Path("verification/hosted_event_frame.rs"),
    )
    yield (
        "gateway principal admission may bypass the signed owner lookup",
        lifetime,
        lambda text: replace_once(text, "bound.ensures((principal,uid),allowed)", "true"),
        Path("verification/hosted_event_frame.rs"),
    )
    caller_uid = Path("crates/astrid-kernel/src/kernel_router/caller_uid.rs")
    yield (
        "management admission may bypass the gateway owner observation",
        caller_uid,
        lambda text: replace_once(text, "observe.ensures((caller,uid),accepted)", "true"),
        Path("verification/hosted_event_frame.rs"),
    )
    yield (
        "environment admission may substitute its captured target",
        caller_uid,
        lambda text: replace_once(text, "owner matches Some(selected) ==> selected == uid", "true"),
        Path("verification/hosted_event_frame.rs"),
    )
    yield (
        "pairing issuance may discard the captured owner constraint",
        caller_uid,
        lambda text: replace_once(text, "lookup.ensures((caller,expected),owner)", "true"),
        Path("verification/hosted_event_frame.rs"),
    )
    event_frame = Path("verification/hosted_event_frame.rs")
    yield (
        "pair profile access may ignore the observed reverse binding",
        event_frame,
        lambda text: replace_once(
            text,
            "alias: requested, uid: &uid, forward, reverse,",
            "alias: requested, uid: &uid, forward, reverse: Some(requested),",
        ),
        event_frame,
    )
    yield (
        "pair profile access may discard a stale caller binding",
        event_frame,
        lambda text: replace_once(text, "caller, &target, requested,", "None, &target, requested,"),
        event_frame,
    )
    yield (
        "pair profile effect may ignore the live caller policy",
        Path("crates/astrid-kernel/src/kernel_router/admin/pair_profile_effect.rs"),
        lambda text: replace_once(text, " && live.ensures((target,), Ok(()))", ""),
        event_frame,
    )
    yield (
        "paired device removal may discard its admitted registration",
        Path("crates/astrid-core/src/profile/device_registration.rs"),
        lambda text: replace_once(
            text,
            "row == old(rows)@[i] && generation.ensures((&row,),expected)",
            "row == old(rows)@[i]",
        ),
        Path("verification/hosted_device_profile.rs"),
    )
    yield (
        "environment refresh may forget which ticket was settled",
        Path("crates/astrid-kernel/src/kernel_router/admin/handlers/env_handlers/refresh_ticket.rs"),
        lambda text: replace_once(text, " && clear.ensures((key, ticket), result)", ""),
        event_frame,
    )
    yield (
        "runtime activation may release environment after losing its owner",
        Path("crates/astrid-capsule/src/engine/env_owner.rs"),
        lambda text: replace_once(text, "live.ensures((self.owner(),), out.is_some())", "true"),
        event_frame,
    )
    yield (
        "replacement route handoff may lose its retired generation",
        Path("crates/astrid-kernel/src/capsule_restart/route_handoff.rs"),
        lambda text: replace_once(text, "out.0 == previous,", "true,"),
        event_frame,
    )
    yield (
        "replacement route handoff may lose its ready generation",
        Path("crates/astrid-kernel/src/capsule_restart/route_handoff.rs"),
        lambda text: replace_once(text, "out.1 == replacement,", "true,"),
        event_frame,
    )
    for phase, contract in (
        ("retirement", "            retire.ensures((&previous,), r)"),
        ("cancellation", "&& cancel.ensures((&previous, r), c)"),
        ("viewer resumption", "&& resume.ensures((&replacement, c), v)"),
        ("publication", "&& publish.ensures((&replacement, v), out.2)"),
    ):
        yield (
            f"replacement route handoff may forget {phase}",
            Path("crates/astrid-kernel/src/capsule_restart/route_handoff.rs"),
            lambda text, contract=contract: replace_once(
                text, contract, "&& true" if contract.startswith("&&") else "            true",
            ),
            event_frame,
        )
    handoff = Path("crates/astrid-kernel/src/capsule_restart/route_handoff.rs")
    yield (
        "replacement route handoff may publish before resuming views",
        handoff,
        lambda text: replace_once(
            text,
            "    let resumed = resume(&replacement, cancelled);\n"
            "    let ghost resume_result = resumed;\n"
            "    let published = publish(&replacement, resumed);",
            "    let published_before_resume = publish(&replacement, cancelled);\n"
            "    let published = resume(&replacement, published_before_resume);\n"
            "    let ghost resume_result = published;",
        ),
        handoff,
    )
    drain = Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs")
    yield (
        "restart publishes while a viewer remains undrained",
        drain,
        lambda s: replace_once(s, "if remaining_viewers.is_empty() {", "if true {"),
        drain,
    )
    yield (
        "restart accepts a different generation after draining",
        drain,
        lambda s: replace_once(s, "if *observed == self.generation", "if true"),
        drain,
    )
    yield (
        "restart ignores a newly attached viewer",
        drain,
        lambda s: replace_once(s, "        if !done {\n            pending.push(viewer);", "        if done {\n            pending.push(viewer);"),
        drain,
    )
    yield (
        "restart registry writer may receive another generation",
        drain,
        lambda s: replace_once(
            s, "out matches Some(value) ==> publish.ensures((&self.binding().0, reserved), value)", "true",
        ),
        event_frame,
    )
    yield from recovered_bearer_epoch()
    yield from principal_fence_record()
    yield from principal_fence_reply()
    yield from principal_fence_identity()
    yield from principal_fence_table()
    yield from owned_device_fence_address()
    yield from gateway_startup()
    page = Path("crates/astrid-gateway/src/routes/audit/page.rs")
    history = Path("verification/hosted_audit_page.rs")
    yield (
        "historical or streamed audit may classify a foreign output as self",
        Path("crates/astrid-gateway/src/routes/events/disclosure.rs"),
        lambda s: replace_once(s, "required == !(actor matches Some(principal) && principal@ == caller@)", "true"),
        history,
    )
    for name, old, new in [
        ("may stop before the requested size", "full == (page.len() >= limit)", "full <== (page.len() >= limit)"),
        ("may overrun the requested size", "full == (page.len() >= limit)", "full ==> (page.len() >= limit)"),
        ("may reinterpret the requested size", "resolved == match request", "false ==> resolved == match request"),
        ("may discard a requested row", "ensures included == (", "ensures included ==> ("),
        ("may ignore request bounds", "ensures included == (", "ensures included <== ("),
        ("may widen a principal scope", "scope == if firehose { requested } else { Some(subscriber) }", "firehose ==> scope == requested"),
        ("may ignore the requested principal", "scope == if firehose { requested } else { Some(subscriber) }", "!firehose ==> scope == Some(subscriber)"),
        ("may widen a bound self-only query after a grant", "!initial_firehose ==> bound == Ok(Some(subscriber))", "true"),
        ("may substitute a parsed firehose target", "initial_firehose ==> parse.ensures((), bound)", "true"),
        ("may omit an unrestricted record", "filter.is_none() ==> added", "true"),
        ("may admit a different actor", "added <==> (field matches Some(value) && value@ == p@)", "(field matches Some(value) && value@ == p@) ==> added"),
        ("may drop a matching record", "added <==> (field matches Some(value) && value@ == p@)", "added ==> (field matches Some(value) && value@ == p@)"),
        ("may replace previously admitted records", "final(page)@ == if added { old(page)@.push(record) } else { old(page)@ }", "final(page).len() == old(page).len() + (if added { 1int } else { 0int })"),
    ]:
        yield (
            f"historical audit page {name}", page,
            lambda s, a=old, b=new: replace_once(s, a, b), history,
        )

    buffer = Path("crates/astrid-gateway/src/routes/audit/buffer.rs")
    scan = Path("verification/hosted_audit_buffer.rs")
    for name, old, new in [
        ("may leak a missing-anchor page", "out.is_none() == (self.boundary is Seeking)", "out.is_none() ==> (self.boundary is Seeking)"),
        ("may lose its observed timestamp", "final(self).previous_ts == Some(timestamp)", "true"),
        ("may skip within a timestamp run", "final(self).position as int == if", "final(self).position as int <= if"),
        ("admits a wider scope", "result.is_err() == !narrows(old(self).scope, filter)", "result.is_err() ==> !narrows(old(self).scope, filter)"),
        ("forgets the observed scope", "result.is_ok() ==> final(self).scope == filter", "true"),
        ("substitutes the outgoing boundary", "final(self).last == Some((at, filter))", "final(self).last.is_some()"),
        ("loses the earlier visible boundary", "!added ==> final(self).last == old(self).last", "true"),
        ("drops the continuation signal", "final(self).continuation == (old(self).continuation || (after && !added))", "final(self).continuation ==> (old(self).continuation || (after && !added))"),
        ("substitutes returned rows", "result.0 == self.rows", "result.0.len() == self.rows.len()"),
        ("drops the emitted boundary", "result.1 == if self.rows.len()", "true || result.1 == if self.rows.len()"),
    ]:
        yield (
            f"historical audit buffer {name}", buffer,
            lambda s, a=old, b=new: replace_once(s, a, b), scan,
        )

    for name, old, new in [
        ("may fabricate a non-renderable row", "rendered.is_none() ==> out.is_none()", "true"),
        ("may substitute a rendered row", "out == if selected { Some(row) } else { None }", "out.is_some() == selected"),
    ]:
        yield (
            f"historical audit query {name}", page,
            lambda s, a=old, b=new: replace_once(s, a, b), scan,
        )

    visit = Path("crates/astrid-gateway/src/routes/audit/visit.rs")
    for label, old, new in [
        ("loses starting authority", "states[0] == initial", "true"),
        ("may refuse without a rejecting step", "None => apply.ensures((s, items[i]), Step::Refused)", "None => true"),
        ("may substitute an early result", "Some(end) => apply.ensures((s, items[i]), Step::Stop(end))", "Some(end) => true"),
        ("may substitute the exhausted page", "out == Some(s)", "out.is_some()"),
    ]:
        yield (
            f"historical audit traversal {label}", visit,
            lambda s, a=old, b=new: replace_once(s, a, b), scan,
        )

    yield (
        "historical audit traversal may select a different storage order", visit,
        lambda s: replace_once(s, "completed(items@.reverse(), initial, apply, states, out)",
                               "completed(items@.reverse(), initial, apply, states, out) || completed(items@, initial, apply, states, out)"),
        scan,
    )

    position = Path("crates/astrid-gateway/src/routes/audit/position.rs")
    cursor = Path("verification/hosted_audit_cursor.rs")
    for name, old, new in [
        ("may ignore its initial boundary", "ensures b == match anchor", "ensures false ==> b == match anchor"),
        ("may include the anchor itself", "after == match *old(self)", "after <== match *old(self)"),
        ("may forget an observed anchor", "*final(self) == match *old(self)", "false ==> *final(self) == match *old(self)"),
        ("may accept a missing anchor", "missing == (*self is Seeking)", "missing ==> (*self is Seeking)"),
        ("may lose the timestamp run", "ensures next as int == if", "ensures next as int <= if"),
    ]:
        yield (
            f"historical audit cursor {name}", position,
            lambda s, a=old, b=new: replace_once(s, a, b), cursor,
        )

    trace = Path("verification/hosted_audit_disclosure.rs")
    profile = Path("verification/hosted_device_profile.rs")
    for label, source, old, new in [
        ("can select an unrelated credential", profile, "eligible(rows@,key,expected,i) && *record == rows@[i]", "eligible(rows@,key,expected,i)"),
        ("can drop a live registration", profile, "result.is_some() == (enabled && keypair && exists|i:int| eligible(rows@,key,expected,i))", "result.is_some() ==> (enabled && keypair && exists|i:int| eligible(rows@,key,expected,i))"),
        ("can authorize another capability", trace, 'policy(subscriber, record, "audit:read_all")', 'policy(subscriber, record, "self:agent:list")'),
        ("can misbind the subscriber", trace, 'policy(subscriber, record, "audit:read_all")', 'policy(fingerprint, record, "audit:read_all")'),
    ]:
        yield (
            f"registered audit {label}", source,
            lambda s, a=old, b=new: replace_once(s, a, b), trace,
        )

    source = Path("crates/astrid-gateway/src/routes/events/disclosure.rs")
    trace = Path("verification/hosted_audit_disclosure.rs")
    for label, old in [
        ("can substitute another record", "out == if firehose || !required { Some((record, required)) } else { None }"),
        ("can omit a firehose entry", "out == if authenticated && (firehose || !requires_firehose) {\n        Some((record, requires_firehose))\n    } else {\n        None\n    }"),
        ("can disclose another owner's entry", "required == !(actor matches Some(principal) && principal@ == caller@)"),
    ]:
        yield (
            f"audit SSE selector {label}", source,
            lambda s, a=old: replace_once(s, a, "true"),
            source if label == "can disclose another owner's entry" else trace,
        )

    hop = Path("crates/astrid-capsule/src/engine/wasm/host/http/hop.rs")
    hop_trace = Path("verification/hosted_http_hop.rs")
    for name, original, changed in [
        ("loses the admitted operation", "hop.target() == (method,url)", "hop.target().1 == url"),
        ("loses the admitted URL", "hop.target() == (method,url)", "hop.target().0 == method"),
        ("loses the rejection", "Err(e) => check.ensures((method,url),Err(e))", "Err(e) => true"),
        ("loses the request handoff", "out matches Ok(r) && build.ensures((self.target().0,self.target().1,exchange),r)", "out.is_ok()"),
        ("loses audit refusal", "Err(error) => out == Err(error),", "Err(_) => true,"),
    ]:
        yield (
            f"HTTP hop {name}", hop,
            lambda s, a=original, b=changed: replace_once(s, a, b), hop_trace,
        )
    yield (
        "HTTP resolver loses the exact ordered answer list", hop,
        lambda s: replace_once(s, "out matches Ok(selected) && selected@ == addresses@", "out.is_ok()"),
        hop_trace,
    )
    yield (
        "HTTP resolver can retain an address the policy refused", hop,
        lambda s: replace_once(
            s, "if permitted {\n        selected.push(address);", "if !permitted {\n        selected.push(address);",
        ),
        hop,
    )
    yield (
        "HTTP resolver retention loses the native block decision", hop,
        lambda s: replace_once(
            s, "if bypass { retained } else { blocked.ensures((address,),!retained) },", "bypass ==> retained,",
        ),
        hop_trace,
    )
    yield (
        "HTTP DNS exemption can ignore a hostname mismatch", hop,
        lambda s: replace_once(
            s, "            return false;\n        }\n        i += 1;",
            "            return true;\n        }\n        i += 1;",
        ),
        hop,
    )
    yield (
        "HTTP connector loses the lookup name binding", hop,
        lambda s: replace_once(
            s, "ensures lookup.ensures((name,),out.0), check.ensures((name,),out.1),",
            "ensures check.ensures((name,),out.1),",
        ),
        hop_trace,
    )
    yield (
        "HTTP DNS IPv6 connector ignores the selected exemption", hop_trace,
        lambda s: replace_once(
            s, "    ipv6_dns_candidate(socket,exempt)", "    ipv6_dns_candidate(socket,true)",
        ),
        hop_trace,
    )
    yield (
        "HTTP DNS answer handoff loses the filter observation", hop,
        lambda s: replace_once(
            s, "out matches Ok(addresses) && addresses@ == selected@", "out.is_ok()",
        ),
        hop_trace,
    )
    yield (
        "HTTP send can release headers after cancellation", hop,
        lambda s: replace_once(
            s, "ensures out == match observed {\n        Some(Some(result)) => result,\n        _ => Err(closed),",
            "ensures match observed {\n        Some(Some(result)) => out == result,\n        _ => true,",
        ),
        hop_trace,
    )
    yield (
        "HTTP header gate ignores responder retirement", hop_trace,
        lambda s: replace_once(
            s, "poll_live(responder_retired,\n                || -> (result:Option<Result<u64,u8>>)",
            "poll_live(false,\n                || -> (result:Option<Result<u64,u8>>)",
        ),
        hop_trace,
    )
    yield (
        "HTTP buffered body ignores device retirement", hop_trace,
        lambda s: replace_once(
            s, "crate::http_body::finish(body,observed,closed)",
            "crate::http_body::finish(body,Some(transport),closed)",
        ),
        hop_trace,
    )
    yield (
        "HTTP stream publication records a cancelled read as successful EOF", hop_trace,
        lambda s: replace_once(
            s,
            "PendingRead::Cancelled => (Ok(Vec::new()),Some((receipt,false)))",
            "PendingRead::Cancelled => (Ok(Vec::new()),Some((receipt,true)))",
        ),
        hop_trace,
    )
    body = Path("crates/astrid-capsule/src/engine/wasm/host/http/body.rs")
    yield (
        "HTTP stream treats a retired opening as cancelled", body,
        lambda s: replace_once(
            s, "        None => PendingRead::OpeningRetired,\n        Some(None) => PendingRead::Cancelled,\n        Some(Some(observation)) => PendingRead::Observed(observation),\n    }\n}",
            "        None => PendingRead::Cancelled,\n        Some(None) => PendingRead::Cancelled,\n        Some(Some(observation)) => PendingRead::Observed(observation),\n    }\n}",
        ),
        body,
    )
    yield (
        "HTTP stream publication loses the qualified read identity", hop_trace,
        lambda s: replace_once(s, "o.release_for(&selected,", "o.release_for(&source,"),
        hop_trace,
    )
    yield (
        "HTTP completion loses its selected audit record", body,
        lambda s: replace_once(s, "prepare.ensures((exchange,complete,outcome),record)", "true"),
        hop_trace,
    )
    for name, original, changed in [
        ("loses its captured origin", "read.parts() == (source, outcome)", "read.parts().1 == outcome"),
        ("loses the captured payload", "read.parts() == (source, outcome)", "read.parts().0 == source"),
        ("permits mismatched publication", "&& out == (if matched { Some(self.parts().1) } else { None })",
         "&& (matched ==> out == Some(self.parts().1))"),
    ]:
        yield (
            f"HTTP read observation {name}", body,
            lambda s, a=original, b=changed: replace_once(s, a, b), hop_trace,
        )
    for name, original, changed in [
        ("loses selected chunk", "data.ensures((bytes,), result.0) && result.1.is_none()", "result.1.is_none()"),
        ("allows a completion with a chunk", "data.ensures((bytes,), result.0) && result.1.is_none()", "data.ensures((bytes,), result.0)"),
        ("loses EOF result", "result.0@.len() == 0 && end.ensures((), result.1)", "end.ensures((), result.1)"),
        ("loses transport error mapping", "out.0 matches Err(reason) && failure.ensures((error,), (reason, out.1))", "out.0.is_err()"),
        ("loses successful handoff", "out.0 matches Ok(bytes) && success.ensures((received,), (bytes, out.1))", "out.0.is_ok()"),
        ("allows a timeout receipt", "out.0 == Err(timeout) && out.1.is_none()", "out.0 == Err(timeout)"),
        ("loses EOF receipt", "result.0@.len() == 0 && end.ensures((), result.1)", "result.0@.len() == 0"),
    ]:
        yield (
            f"stream read publication {name}", body,
            lambda s, a=original, b=changed: replace_once(s, a, b), hop_trace,
        )
    for name, original, changed in [
        ("loses cancellation refusal", "_ => result == Err(closed)", "_ => true"),
        ("loses received bytes", "&& bytes@ == body@", ""),
        ("loses transport failure", "result == Err(error)", "true"),
    ]:
        yield (
            f"buffered HTTP response {name}", body,
            lambda s, a=original, b=changed: replace_once(s, a, b), hop_trace,
        )
    for name, original, changed in [
        ("loses alias mismatch refusal", "ensures matches == (reader@", "ensures reader@ == creator@ ==> matches == (reader@"),
        ("loses pinned UID comparison", "ensures matches == (reader@", "ensures expected.is_none() ==> matches == (reader@"),
    ]:
        yield (
            f"stream owner {name}", body,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            hop_trace,
        )
    for name, original, changed in [
        ("loses the owner binding", "if owner && opening && reading { Some(effect(handle)) }",
         "if opening && reading { Some(effect(handle)) }"),
        ("ignores opening retirement", "if owner && opening && reading { Some(effect(handle)) }",
         "if owner && reading { Some(effect(handle)) }"),
        ("ignores reader retirement", "if owner && opening && reading { Some(effect(handle)) }",
         "if owner && opening { Some(effect(handle)) }"),
        ("loses the selected disclosure", "&& effect.ensures((handle,),v)", ""),
    ]:
        yield (
            f"streaming HTTP response {name}", body,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            hop_trace if name == "loses the selected disclosure" else body,
        )
    slots = Path("crates/astrid-capsule/src/engine/wasm/host/http/slots.rs")
    slot_trace = Path("verification/hosted_http_slots.rs")
    yield (
        "HTTP early close may retain the pending audit exchange", body,
        lambda source: replace_once(source,
            "ensures removed == *old(pending), final(pending).is_none(),",
            "ensures removed == *old(pending),"),
        slot_trace,
    )
    for name, original, changed in [
        ("loses the returned handle", "result == Ok(rep) && final(streams)@", "result.is_ok() && final(streams)@"),
        ("loses the occupied response", "result == Err(Refusal::Occupied) && final(streams)@ == before",
         "result == Err(Refusal::Occupied)"),
        ("loses the released response", "removed == if before.contains_key(key) { Some(before[key]) } else { None }",
         "removed.is_some() == before.contains_key(key)"),
        ("loses the destructor update", "final(streams)@ == if deleted {before.remove(key)} else {before}",
         "true"),
    ]:
        yield (
            f"HTTP stream slot {name}", slots,
            lambda s, a=original, b=changed: replace_once(s, a, b), slot_trace,
        )


def event_frame_poll():
    gate = Path("crates/astrid-gateway/src/auth/frame_poll.rs")
    for label, contract in [
        ("skip the initial lifetime check", "check.ensures((caller,), out.is_some())"),
        ("lose the authenticated caller", "out matches Some(poll) ==> poll.subject() == caller"),
        ("skip the final lifetime check", "check.ensures((self.subject(),), out.is_some())"),
        ("substitute the released frame", "out matches Some(sent) ==> sent == frame"),
    ]:
        yield (
            f"event stream may {label}", gate,
            lambda text, old=contract: replace_once(text, old, "true"), gate,
        )

    yield (
        "deferred HTTP frame may skip the original caller lifetime check",
        gate,
        lambda text: replace_once(
            text, "if live(caller) { BodyStep::Frame(frame) } else { BodyStep::Denied }",
            "BodyStep::Frame(frame)",
        ),
        gate,
    )
    yield (
        "HTTP profile contention may retry an already retried frame",
        gate,
        lambda text: replace_once(
            text, "    contended && first_attempt && retained\n", "    contended && retained\n",
        ),
        gate,
    )


def bearer_lifetime():
    policy = Path("crates/astrid-gateway/src/auth/lifetime.rs")
    consumer = Path("verification/hosted_event_frame.rs")
    for label, old, new in [
        ("admit an expired bearer", "now >= self.expires ==> !allowed", "true"),
        ("ignore an observed principal fence", "                    !allowed", "                    true"),
        ("ignore the device decision", "device_rejects.ensures((self.principal, key, self.issued), !allowed)", "true"),
    ]:
        yield (
            f"event stream may {label}", policy,
            lambda text, a=old, b=new: replace_once(text, a, b), consumer,
        )
    poll = Path("crates/astrid-gateway/src/auth/frame_poll.rs")
    for label, old, new in [
        ("replace the observed frame", "out == if live { BodyStep::Frame(frame) } else { BodyStep::Denied }",
         "(out is Frame) == live"),
        ("treat a refusal as a clean EOF", "if !admitted { out is Denied }", "if !admitted { true }"),
        ("drop a pending poll", "BodyStep::Pending => out is Pending", "BodyStep::Pending => true"),
        ("resurrect an exhausted source", "BodyStep::Closed => out is Closed", "BodyStep::Closed => true"),
    ]:
        yield (
            f"event stream may {label}", poll,
            lambda text, a=old, b=new: replace_once(text, a, b), consumer,
        )


def recovered_bearer_epoch():
    epoch = Path("crates/astrid-storage/src/gateway_fences/epoch.rs")
    consumer = Path("verification/hosted_event_frame.rs")
    for name, clause, weaker in [
        ("misreport an unchanged fence", "ensures out == match current", "ensures out is Keep || out == match current"),
        ("write an unrelated epoch", "ensures out == match current", "ensures out is Compare || out == match current"),
        ("encode a different fence", "out@ == vstd::bytes::spec_u64_to_le_bytes(epoch)", "out.len() == 8"),
        ("accept malformed bytes", "else { None },", "else { out },"),
        ("decode an unrelated epoch", "Some(vstd::bytes::spec_u64_from_le_bytes(bytes@))", "out"),
    ]:
        yield (
            f"recovered bearer epoch may {name}", epoch,
            lambda text, a=clause, b=weaker: replace_once(text, a, b),
            Path("crates/astrid-storage/src/gateway_fences/record.rs") if name == "encode a different fence" else consumer,
        )

def principal_fence_record():
    record = Path("crates/astrid-storage/src/gateway_fences/record.rs")
    consumer = Path("verification/hosted_event_frame.rs")
    for name, before, after in [
        ("scan a different namespace", "ensures fetch.ensures((REVOCATION_NAMESPACE, visit), out)", "ensures true"),
        ("accept a foreign row", "ensures out == if namespace@ == REVOCATION_NAMESPACE@ && value.len() == 8", "ensures namespace@ == REVOCATION_NAMESPACE@ ==> out == if value.len() == 8"),
        ("substitute a readback", "get.ensures((self.namespace, self.key), out)", "true"),
        ("replace a different prior value", "#[trigger] cas.ensures((self.namespace, self.key, expected, bytes), out)", "(#[trigger] cas.ensures((self.namespace, self.key, expected, bytes), out) || true)"),
        ("write a different fallback epoch", "exists|bytes: Vec<u8>| bytes@ == vstd::bytes::spec_u64_to_le_bytes(u64::MAX)", "exists|bytes: Vec<u8>| bytes.len() == 8"),
        ("substitute the fallback target", "#[trigger] set.ensures((self.namespace, self.key, bytes), out)", "(#[trigger] set.ensures((self.namespace, self.key, bytes), out) || true)"),
    ]:
        yield (
            f"principal fence record may {name}", record,
            lambda s, a=before, b=after: replace_once(s, a, b), consumer,
        )


def principal_fence_reply():
    record = Path("crates/astrid-storage/src/gateway_fences/record.rs")
    consumer = Path("verification/hosted_event_frame.rs")
    for label, old, new in [
        ("acknowledge a CAS conflict", "ensures out == match result {\n        Ok(true)", "ensures result == Ok(false) || out == match result {\n        Ok(true)"),
        ("omit the tombstone after an error", "ensures out == match result {\n        Ok(true)", "ensures result.is_err() || out == match result {\n        Ok(true)"),
        ("acknowledge a failed tombstone", "ensures out == match result { Ok(())", "ensures result.is_err() || out == match result { Ok(())"),
        ("misreport a successful tombstone", "ensures out == match result { Ok(())", "ensures result.is_ok() || out == match result { Ok(())"),
    ]:
        yield (
            f"principal fence writer may {label}", record,
            lambda text, a=old, b=new: replace_once(text, a, b), consumer,
        )


def principal_fence_identity():
    key = Path("crates/astrid-storage/src/gateway_fences/principal_key.rs")
    record = Path("crates/astrid-storage/src/gateway_fences/record.rs")
    consumer = Path("verification/hosted_event_frame.rs")
    for label, source, old, new in [
        ("write a different alias", key, "ensures key@ == PREFIX@ + alias@", "ensures key@.len() == PREFIX@.len() + alias@.len()"),
        ("discard a valid key", key, "out.is_some() == (key.is_ascii()", "out.is_some() ==> (key.is_ascii()"),
        ("recover another owner", key, "Some(alias) ==> key@ == PREFIX@ + alias@", "Some(alias) ==> alias@.len() == key@.len() - PREFIX@.len()"),
        ("use another namespace", record, "record.namespace == REVOCATION_NAMESPACE", "true"),
        ("use another storage key", record, "ensures record.key == key", "ensures true"),
    ]:
        yield (
            f"principal fence may {label}", source,
            lambda text, a=old, b=new: replace_once(text, a, b), consumer,
        )


def principal_fence_table():
    table = Path("crates/astrid-storage/src/gateway_fences/fences.rs")
    consumer = Path("verification/hosted_event_frame.rs")
    yield (
        "recovered fence table may replace a newer live epoch", table,
        lambda text: replace_once(text, "Some(prior) if prior >= epoch => prior", "Some(_) => epoch"),
        table,
    )
    for label, old, new in [
        ("modify a neighboring row", "final(rows)@ == old(rows)@.insert(principal, epoch)", "final(rows)@.contains_key(principal)"),
        ("keep a stale serving table", "#[trigger] final(live)@.get(key) == merged(old(live)@.get(key), recovered@.get(key))", "#[trigger] final(live)@.get(key) == final(live)@.get(key)"),
        ("look up another principal", "ensures epoch == if live@.contains_key(*principal)", "ensures epoch.is_none() || epoch == if live@.contains_key(*principal)"),
    ]:
        yield (
            f"recovered fence table may {label}", table,
            lambda text, a=old, b=new: replace_once(text, a, b), consumer,
        )


def owned_device_fence_address():
    address = Path("crates/astrid-storage/src/gateway_fences/device_address.rs")
    for label, exact, weakened in [
        ("omit the owner", "    address.push_str(principal);", "    address.push_str(fingerprint);"),
        ("omit the boundary", '    address.push_str("/");', '    address.push_str("");'),
    ]:
        yield (
            f"owned device fence may {label}", address,
            lambda text, a=exact, b=weakened: replace_once(text, a, b), address,
        )


def gateway_startup():
    gate = Path("crates/astrid-gateway/src/startup.rs")
    consumer = Path("verification/hosted_event_frame.rs")
    for label, clause, weakened in [
        ("hydrate another state", "hydrate.ensures((state,),out.1)", "true"),
        ("lose its pending state", "out.0.subject() == state", "true"),
        ("substitute the ready state", "ready.subject() == self.subject()", "true"),
        ("admit a failed hydration", "Err(error) => out == Err(error)", "Err(_) => true"),
        ("release a different gateway", "out.0 == self.subject()", "true"),
        ("lose the registered observers", "capture.ensures((state,),out.0.observers())", "true"),
        ("substitute different observers after hydration", "ready.observers() == self.observers()", "true"),
        ("ignore the observer start callback", "start.ensures((self.subject(), self.observers()),out.1)", "true"),
    ]:
        yield (
            f"gateway startup may {label}", gate,
            lambda text, a=clause, b=weakened: replace_once(text, a, b), consumer,
        )
