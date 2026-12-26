"""Implementation mutations for publishing an explicit mount revoke reply."""

from pathlib import Path

from .common import replace_once


def defects():
    yield (
        "native reply projection drops the parsed payload",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda text: replace_once(text, "    (topic(frame), body(frame))", "    (topic(frame), None)"),
    )
    yield (
        "native admin frame decoder substitutes an empty byte slice",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda text: replace_once(text, "    parse(bytes)", "    parse(&[])"),
    )
    yield (
        "mount reply delivery skips the observed body read",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    let Some(body) = complete_mount_reply_read(body, encoded.len(), read_chunks)\n"
            "    else { return Ok(None); };",
            "",
        ),
    )
    yield (
        "mount reply accepts uncorrelated received header bytes",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text, "    if received_prefix != prefix.as_slice() { return Ok(None); }", "",
        ),
    )
    yield (
        "mount reply read trace accepts different bytes of the same length",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text, "        if expected != chunk { return None; }", "",
        ),
    )
    yield (
        "native client accounts for a short read as the entire offered suffix",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda text: replace_once(
            text, "    delivered.checked_add(count)", "    Some(length)",
        ),
    )
    yield (
        "native reader releases a body before its declared read completes",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda text: replace_once(
            text,
            "    if delivered == declared_length && body.len() == declared_length { Some(body) } else { None }",
            "    if body.len() == declared_length { Some(body) } else { None }",
        ),
    )
    yield (
        "native admin decoder ignores the selected compatibility payload",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda text: replace_once(
            text, "    decode(wrapped.unwrap_or(payload))", "    decode(payload)",
        ),
    )
    yield (
        "native write preparation substitutes an empty body",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda text: replace_once(text, "    Some((body_prefix(body)?, body))", "    Some((body_prefix(body)?, &[]))"),
    )
    yield (
        "native wire object builder drops the projected principal",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda text: replace_once(
            text,
            "    build(fields.topic, fields.payload, fields.source, fields.principal, fields.owner)",
            "    build(fields.topic, fields.payload, fields.source, None, fields.owner)",
        ),
    )
    yield (
        "native wire field projection drops the captured owner",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda text: replace_once(
            text,
            "    WireFields { topic, payload, source, principal, owner }",
            "    WireFields { topic, payload, source, principal, owner: None }",
        ),
    )
    yield (
        "native wire encoding has a reachable projected frame",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda text: replace_once(text, "    let encoded = encode(frame);", "    assert(false);\n    let encoded = encode(frame);"),
    )
    yield (
        "native mount replies enter chat payload reconciliation",
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
        lambda text: replace_once(
            text,
            '        || accepts_rule(b"agent.v1.stream.delta", topic, false)',
            '        || accepts_rule(b"agent.v1.stream.delta", topic, false)\n'
            '        || requires_mount_reply_publisher(topic)',
        ),
    )
    yield (
        "native writer loses the rejected queue disposition",
        Path("crates/astrid-uplink/src/native/delivery_queue.rs"),
        lambda text: replace_once(
            text,
            "            Selection::Rejected => Selection::Rejected,",
            "            Selection::Rejected => Selection::Empty,",
        ),
    )
    yield (
        "native queue admits a reply after both owner checks refuse it",
        Path("crates/astrid-uplink/src/native/recipient.rs"),
        lambda text: replace_once(
            text,
            "        Some(owner) => allows(event, owner),\n        None => false,",
            "        Some(owner) => allows(event, owner),\n        None => true,",
        ),
    )
    yield (
        "native mount observer admits a protected reply without checking its provenance",
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
        lambda text: replace_once(
            text, "    !requires_mount_reply_publisher(topic) || provenance(event)", "    true",
        ),
    )
    yield (
        "mount reply publication skips the checked broadcast",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        let (receipt, Ghost(queued)) = broadcast_explicit_mount_reply(\n"
            "            bus, event, configured, publisher, public_transport, guard, allocated_sequence, send,\n"
            "        );",
            "        let (receipt, Ghost(queued)) = (None::<Receipt>, Ghost(None::<MountReplyEvent<Payload, Recipient>>));",
        ),
    )
    yield (
        "mount reply enqueues with the offered sequence instead of the bus allocation",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    crate::bus_publication::stamp_sequence(&mut event.sequence, allocated_sequence);",
            "",
        ),
    )
    yield (
        "the bus admits an IPC reply with a mismatched publisher",
        Path("crates/astrid-events/src/bus/kernel_reply/selection.rs"),
        lambda text: replace_once(
            text,
            "    (stamp, presented.is_none() || stamp.is_some())",
            "    (stamp, true)",
        ),
    )
    yield (
        "kernel reply constructs an event but skips the bus offer",
        Path("crates/astrid-kernel/src/kernel_router/response/recipient.rs"),
        lambda text: replace_once(text, "    offer(event);", "    let _ = event;"),
    )
    yield (
        "explicit revoke reports publication without serializing its correlated envelope",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    let sent = crate::kernel_reply_serialization::publish_serialized_reply(envelope, encode, publish);",
            "    let sent = true;",
        ),
    )
    yield (
        "kernel reply reports publication after serialization failed",
        Path("crates/astrid-kernel/src/kernel_router/response/serialization.rs"),
        lambda text: replace_once(text, "            false", "            true"),
    )
    yield (
        "explicit mount revoke substitutes the requested ID for the retired allocation",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        callbacks, connections, accepted, close, id, selected.1, selected.1,",
            "        callbacks, connections, accepted, close, requested, selected.1, selected.1,",
        ),
        Path("verification/hosted_mount_revoke_reply.rs"),
    )
    yield (
        "native revoke confuses a failed removal with retained registration",
        Path("verification/hosted_runtime_work.rs"),
        lambda text: replace_once(
            text,
            "            || -> (error: String) ensures error == expected_error.0 { removal_error.0 },\n"
            "            || -> (error: String) ensures error == expected_error.1 { removal_error.1 },",
            "            || -> (error: String) ensures error == expected_error.1 { removal_error.1 },\n"
            "            || -> (error: String) ensures error == expected_error.0 { removal_error.0 },",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "native revoke confirms removal on a different registry",
        Path("verification/hosted_runtime_work.rs"),
        lambda text: replace_once(
            text,
            "            table, guard, receipt_id, selected,",
            "            &0u64, guard, receipt_id, selected,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "explicit mount revoke replaces a foreign registry guard",
        Path("verification/hosted_runtime_work.rs"),
        lambda text: replace_once(
            text,
            "            acknowledged_mount_registry_cleanup_with_refusals(selected,current,replaced,cleanup,removed,absent,removal_error,registry_guard)",
            "            acknowledged_mount_registry_cleanup_with_refusals(selected,current,replaced,cleanup,removed,absent,removal_error,(lease,lease,String::new()))",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "explicit mount revoke accepts endpoint absence from another lease",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "            { actual == expected },",
            "            { true },",
        ),
        Path("verification/hosted_mount_revoke_reply.rs"),
    )
    yield (
        "explicit mount revoke ignores the native endpoint observation",
        Path("verification/hosted_mount_listener.rs"),
        lambda text: replace_once(
            text,
            "        callbacks, connections, true, true, endpoint_matches,",
            "        callbacks, connections, true, true, true,",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "explicit mount revoke acknowledges a failed native retirement",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    let terminal = correlate_explicit_mount_retirement_reply(\n        requested, retired, wrong_receipt, request_id,",
            "    let terminal = correlate_explicit_mount_retirement_reply(\n        requested, Ok(requested), wrong_receipt, request_id,",
        ),
        Path("verification/hosted_mount_revoke_reply.rs"),
    )
    yield (
        "native revoke bus offers a substituted sequence",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "            bus, event, configured, publisher, public_transport, guard, sequence, send_and_notify,",
            "            bus, event, configured, publisher, public_transport, guard, sequence ^ 1, send_and_notify,",
        ),
        Path("verification/hosted_mount_revoke_reply.rs"),
    )
    yield (
        "native revoke notifies the observer with a different sequence",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "            let receipt = send(publisher_bus, &stamped);",
            "            let receipt = send(publisher_bus, &stamped);\n"
            "            let mut stamped = stamped;\n"
            "            stamped.sequence ^= 1;",
        ),
    )
    yield (
        "native revoke observer substitutes the presented publisher stamp",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "                configured.as_ref(), observed.stamp.as_ref(),",
            "                configured.as_ref(), configured.as_ref(),",
        ),
    )
    yield (
        "native revoke observer skips an available registry",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        crate::native_topic_policy::route_to_live_registry(selected, registry, route)",
            "        crate::native_topic_policy::route_to_live_registry(selected, None, route)",
        ),
    )
    yield (
        "native revoke broadcast loses the live observer registry",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "                        route_observed_mount_revoke(observed, configured, registry, route)",
            "                        route_observed_mount_revoke(observed, configured, None, route)",
        ),
    )
    yield (
        "native revoke dequeue substitutes the observed owner for the connection owner",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    super::hosted_mount_sync_worker::enqueue_selected_mount_reply(",
            "    let owner = routed.recipient.0.unwrap_or(owner);\n"
            "    super::hosted_mount_sync_worker::enqueue_selected_mount_reply(",
        ),
    )
    yield (
        "native revoke writer uses a different source identity in the wire frame",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "            &event.body.0, payload, event.body.5, Some(&event.body.2), event.recipient.0,",
            "            &event.body.0, payload, event.body.5 ^ 1, Some(&event.body.2), event.recipient.0,",
        ),
    )
    yield (
        "native revoke client reader uses a different request ID",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            '        "astrid.v1.admin.response.storage.mount.revoke", expected_id, decode, writes, flushes,',
            '        "astrid.v1.admin.response.storage.mount.revoke", "other-request", decode, writes, flushes,',
        ),
    )
    yield (
        "native revoke client delivery discards the guarded writer receipt",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    { written };\n    let (reply, Ghost(delivered)) = read_written_mount_revoke(",
            "    { None };\n    let (reply, Ghost(delivered)) = read_written_mount_revoke(",
        ),
    )
    yield (
        "native revoke delivery routes through a different registry",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    let Some(routed) = route_observed_mount_revoke(&observed, configured, Some(live), route)",
            "    let Some(routed) = route_observed_mount_revoke(&observed, configured, None, route)",
        ),
    )
    yield (
        "native revoke client delivery changes the decoded mount ID",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    (reply, Ghost(true))",
            "    (reply.map(|result| result.map(|id| id ^ 1)), Ghost(true))",
        ),
    )
    yield (
        "native restart checks a different mount than the acknowledged revoke",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        &live, &acknowledged, lookup, authorize,",
            "        &live, &(acknowledged ^ 1), lookup, authorize,",
        ),
    )
    yield (
        "post-restart publications use a different retired mount than the revoke reply",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        &mut live, acknowledged, retired_sequence, frontier, admissions,",
            "        &mut live, acknowledged ^ 1, retired_sequence, frontier, admissions,",
        ),
    )
    yield (
        "revoked mount restart ignores failure to read its recovered watermark",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        root, committed_row, arena,\n    )?;",
            "        root, committed_row, arena,\n    ).unwrap_or(recovered_floor);",
        ),
    )
    yield (
        "first replacement publication does not use the installed recovered floor",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        namespace, sequence: installed_floor,",
            "        namespace, sequence: retired_sequence,",
        ),
    )
    yield (
        "later replacement publication accepts a repeated sequence",
        Path("verification/hosted_mount_ordered_replacements.rs"),
        lambda text: replace_once(
            text,
            "        if sequence <= frontier { return (index, frontier); }",
            "        if sequence < frontier { return (index, frontier); }",
        ),
    )
    yield (
        "first replacement reservation loses its committed floor when publication is skipped",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    let frontier = if reserved.is_some() {",
            "    let frontier = if first.is_some() {",
        ),
    )
    yield (
        "replacement boot floor comes from the retired sequence instead of recovered history",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "install_cold_mount_table(retained_floor)",
            "install_cold_mount_table(retired_sequence)",
        ),
    )
    yield (
        "native revoke serializer receives an envelope without its request ID",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    let sent = crate::kernel_reply_serialization::publish_serialized_reply(terminal, encode, offer);",
            "    let sent = crate::kernel_reply_serialization::publish_serialized_reply((None, terminal.1, None), encode, offer);",
        ),
        Path("verification/hosted_mount_revoke_reply.rs"),
    )
    yield (
        "explicit mount revoke discards request correlation after native cleanup",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    let terminal = correlate_explicit_mount_retirement_reply(\n        requested, retired, wrong_receipt, request_id,",
            "    let terminal = correlate_explicit_mount_retirement_reply(\n        requested, retired, wrong_receipt, None,",
        ),
        Path("verification/hosted_mount_revoke_reply.rs"),
    )
    yield (
        "explicit mount revoke removes the request correlation before serialization",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "    let envelope = crate::admin_request_route::wrap_terminal_reply(request_id, body, None, wrap);",
            "    let envelope = crate::admin_request_route::wrap_terminal_reply(None, body, None, wrap);",
        ),
    )
    yield (
        "explicit mount revoke renders the original result without checking receipt identity",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        checked, |id: u128| -> (out: u128) ensures out == id, { id }, render, refuse,",
            "        Ok(requested), |id: u128| -> (out: u128) ensures out == id, { id }, render, refuse,",
        ),
    )
    yield (
        "explicit mount revoke accepts a receipt for another request",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda text: replace_once(
            text,
            "        &requested, retired,",
            "        &requested, Ok(requested),",
        ),
    )
    yield (
        "native admin projects a payload before matching its topic",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda text: replace_once(
            text,
            "    if matches_topic(expected, topic) { payload } else { None }",
            "    if !matches_topic(expected, topic) { payload } else { None }",
        ),
    )
    yield (
        "native admin compatibility reads the inner value without a type tag",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda text: replace_once(
            text,
            "    if has_type(payload) { inner(payload) } else { None }",
            "    if !has_type(payload) { inner(payload) } else { None }",
        ),
    )
