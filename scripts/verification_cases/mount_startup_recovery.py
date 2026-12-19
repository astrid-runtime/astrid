"""Implementation mutations for the recovered mount watermark at startup."""

from pathlib import Path

from .common import replace_once


def defects():
    yield (
        "mount resource cleanup skips removing the selected endpoint",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    let unlinked = unlink(endpoint);",
            "    let unlinked = Ok(());",
        ),
    )
    yield (
        "mount resource cleanup removes the endpoint as the resource directory",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    let result = directory(root);",
            "    let result = directory(endpoint);",
        ),
    )
    yield (
        "explicit revoke reports publication without serializing its correlated envelope",
        Path("verification/hosted_mount_retirement_receipts.rs"),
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
        "explicit mount revoke removes the request correlation before serialization",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let envelope = wrap(request_id, body);",
            "    let envelope = wrap(None, body);",
        ),
    )
    yield (
        "explicit mount revoke renders the original result without checking receipt identity",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    crate::mount_retirement::render_management_result(checked, render, refuse)",
            "    crate::mount_retirement::render_management_result(Ok(requested), render, refuse)",
        ),
    )
    yield (
        "explicit mount revoke accepts a receipt for another request",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "        &requested, retired,",
            "        &requested, Ok(requested),",
        ),
    )
    yield (
        "explicit revoke replaces its observed requester change error",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let Some(admitted) = authorized else { return Err(changed); };",
            "    let Some(admitted) = authorized else { return Err(String::new()); };",
        ),
    )
    yield (
        "explicit revoke substitutes an unregistered requester for the observed binding",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "                                || -> (resolved: Option<[u8; 32]>) ensures resolved == requester { requester },",
            "                                || -> (resolved: Option<[u8; 32]>) ensures resolved == requester { None },",
        ),
    )
    yield (
        "explicit mount sealing resolves the row without the live registry lookup",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "            crate::storage_lease_requester::observe_row(live, key, get, copy_row, Ghost(current))",
            "            current",
        ),
    )
    yield (
        "explicit mount sealing ignores the observed registry row identity",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "                        |selected: &&(u64, u64, u64)| -> (key: u128) ensures key == selected.0 as u128 { selected.0 as u128 },",
            "                        |selected: &&(u64, u64, u64)| -> (key: u128) ensures key == selected.0 as u128 { id },",
        ),
    )
    yield (
        "explicit mount retirement bypasses admission and sealing",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let sealed = seal_bound_explicit_retirement(\n"
            "        aliases, principals, alias, pinned, table, id, get, copy_row, current, issued, cross_owner,\n"
            "        changed, missing_target, denied, wrong_row, seal,\n"
            "    )?;\n"
            "    let selected_lease = sealed.into_lease();",
            "    let selected_lease = lease;",
        ),
    )
    yield (
        "mount retirement substitutes callback drain state without observing its gate",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let observed_callbacks = read_callbacks(callback_observed_gate);",
            "    let observed_callbacks = callbacks;",
        ),
    )
    yield (
        "mount retirement accepts a callback drain from a different gate",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let callback_matches = callback_observed_gate == callback_gate;",
            "    let callback_matches = true;",
        ),
    )
    yield (
        "mount retirement accepts a connection drain from a different gate",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let connection_matches = connection_observed_gate == connection_gate;",
            "    let connection_matches = true;",
        ),
    )
    yield (
        "mount retirement supplies listener closure without the selected observation",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "select_listener_exit(listener, select_exit);",
            "(listener, Err(()));",
        ),
    )
    yield (
        "Windows production endpoint probe returns completion while the pipe is present",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    if absent { Ok(Some(pending)) } else { Ok(None) }",
            "    let _ = absent;\n    Ok(Some(pending))",
        ),
    )
    yield (
        "Windows retirement bypasses its probe history witness",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let witness = crate::hosted_mount_admission::windows_endpoint_witness_from_prefix(\n"
            "        samples, lease, join_error, timeout_error,\n"
            "    )?;",
            "    let witness = lease;",
        ),
    )
    yield (
        "Windows mount wait acknowledges absence after an all-present probe prefix",
        Path("verification/hosted_mount_admission.rs"),
        lambda text: replace_once(
            text,
            "        Some((_, Ok(()))) => Ok(Ok(())),\n"
            "        Some((_, Err(error))) => Ok(Err(error)),\n"
            "        None => Result::Err(()),",
            "        Some((_, Ok(()))) => Ok(Ok(())),\n"
            "        Some((_, Err(error))) => Ok(Err(error)),\n"
            "        None => Ok(Ok(())),",
        ),
    )
    yield (
        "mount retirement overwrites the selected endpoint timeout error",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "                |_: Elapsed| -> (error: String) ensures error == timeout_error { timeout_error },",
            "                |_: Elapsed| String::new(),",
        ),
    )
    yield (
        "mount retirement probes the resource directory in place of the selected callback endpoint",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "                ensures path == actual.2,\n            { actual.2 };",
            "                ensures path == actual.2,\n            { actual.1 };",
        ),
    )
    yield (
        "mount retirement treats a failed selected endpoint probe as successful",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "EndpointAbsent::observe(selected, outcome)?.into_lease()",
            "EndpointAbsent::observe(selected, Ok::<(), String>(()))?.into_lease()",
        ),
    )
    yield (
        "mount retirement accepts drain evidence without the selected endpoint observation",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "        endpoint_matches, (id, selected_lease),",
            "        true, (id, selected_lease),",
        ),
    )
    yield (
        "mount retirement enters guarded cleanup without matching drain evidence",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    let confirmed = retire_after_drain(\n        drained,",
            "    let confirmed = retire_after_drain(\n        Some((id, lease)),",
        ),
    )
    yield (
        "selected mount retirement reports an unconfirmed removal for a key still present",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "            || -> (error: String) ensures error == missing { missing },\n"
            "            || -> (error: String) ensures error == present { present },",
            "            || -> (error: String) ensures error == present { present },\n"
            "            || -> (error: String) ensures error == missing { missing },",
        ),
    )
    yield (
        "selected mount retirement confirms removal without reading back absence",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "            live, held, key, selected, remove, is_absent,",
            "            live, held, key, selected, remove, |_, _, _| true,",
        ),
    )
    yield (
        "mount retirement lookup is allowed to lose its reservation guard identity",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "        ensures exists|row: Option<(u64, u64, u64)>| #[trigger] lookup.ensures((live, held, key), row)",
            "        ensures exists|other: &Guard, row: Option<(u64, u64, u64)>|"
            " #[trigger] lookup.ensures((live, other, key), row)",
        ),
    )
    yield (
        "mount retirement classifies the selected row without reading the registry",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "        let row = lookup(live, held, key);",
            "        let row = Some(*selected);",
        ),
    )
    yield (
        "selected mount retirement acknowledges without filesystem cleanup",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "        cleanup_runs_on_the_retired_lease_paths(selected, unlink, prepare, manifest, directory)",
            "        Ok(())",
        ),
    )
    yield (
        "guarded mount retirement acknowledges without observing or removing",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    observe_locked_cleanup_and_acknowledge(table, guard, id, lease, observe, replaced, cleanup, remove)",
            "    Ok(id)",
        ),
    )
    yield (
        "mount retirement proceeds under a foreign reservation guard",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    if !guard_matches {",
            "    if false {",
        ),
    )
    yield (
        "mount registry accepts a foreign reservation guard",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
        lambda text: replace_once(
            text,
            "    same_registry\n}",
            "    true\n}",
        ),
    )
    yield (
        "mount registry removal ignores its selected allocation",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    same_key(key, observed_key) && same_lease(selected, observed)",
            "    same_key(key, observed_key)",
        ),
    )
    yield (
        "mount shard projection omits a same-key registry change",
        Path("verification/hosted_mount_registry_history.rs"),
        lambda text: replace_once(
            text,
            "                if id == key { earlier.push(changes.last()) } else { earlier },",
            "                if id == key { earlier } else { earlier.push(changes.last()) },",
        ),
    )
    yield (
        "mount registry samples commits after the guarded read",
        Path("verification/hosted_mount_registry_history.rs"),
        lambda text: replace_once(
            text,
            "    let ghost prefix = mount_registry_commit_prefix(commits, read_point);",
            "    let ghost prefix = commits.len() as int;",
        ),
    )
    yield (
        "mount reply flush treats a pending poll as completion",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "                if status == Ok(Some(())) && result == Ok(Some(())) {",
            "                if status.is_ok() {",
        ),
    )
    yield (
        "native writer retries a second profile contention",
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
        lambda text: replace_once(
            text,
            "    contended && untouched && !retrying",
            "    contended && untouched",
        ),
    )
    yield (
        "mount reply write history counts a pending poll as an accepted byte",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "            MountWritePoll::Scoped { accepted: Some(count), .. } => count as int,\n            _ => 0,",
            "            MountWritePoll::Scoped { accepted: Some(count), .. } => count as int,\n            _ => 1,",
        ),
    )
    yield (
        "mount reply write poll ignores revoked device authority",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "            &mut frame, scope_live, !device_live,",
            "            &mut frame, scope_live, false,",
        ),
    )
    yield (
        "native queue leaves pending replies after an admission overflow",
        Path("crates/astrid-uplink/src/native/delivery_queue.rs"),
        lambda text: replace_once(
            text,
            "            self.events.clear();",
            "            let _ = &mut self.events;",
        ),
    )
    yield (
        "native egress treats mount management as guest response traffic",
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
        lambda text: replace_once(
            text,
            '    guest_origin && accepts_rule(b"astrid.v1.response.", topic, true)',
            '    guest_origin && accepts_rule(b"astrid.v1.admin.response.", topic, true)',
        ),
    )
    yield (
        "native queue releases a frame after its provenance check rejects it",
        Path("crates/astrid-uplink/src/native/delivery_queue.rs"),
        lambda text: replace_once(
            text,
            "if allows(&event) { Selection::Event(event) } else { Selection::Rejected }",
            "if allows(&event) { Selection::Event(event) } else { Selection::Event(event) }",
        ),
    )
    yield (
        "retired mount reply bypasses the socket writer binding",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "crate::native_delivery_queue::bind_writer(registered_writer, handshake_writer, queue)",
            "Some(queue)",
        ),
    )
    yield (
        "retired mount reply bypasses the subscription UID binding",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    if !crate::native_transport_identity::same_captured_uid(registered_uid, socket_uid) {",
            "    if false {",
        ),
    )
    yield (
        "retired mount reply charges the wire body instead of its serialized payload",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "        Some(payload.len()), response_topic.as_bytes().len(), principal_bytes,",
            "        Some(encoded.len()), response_topic.as_bytes().len(), principal_bytes,",
        ),
    )
    yield (
        "native delivery stops charging the envelope overhead",
        Path("crates/astrid-uplink/src/native/delivery_queue.rs"),
        lambda text: replace_once(
            text,
            ".saturating_add(principal).saturating_add(1024)",
            ".saturating_add(principal)",
        ),
    )
    yield (
        "retired mount reply skips a queued predecessor",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    while received < ahead || (step < enqueue_before_dequeue.len()",
            "    while received < ahead.saturating_sub(1) || (step < enqueue_before_dequeue.len()",
        ),
    )
    yield (
        "retired mount reply bypasses the native queue byte budget",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    if !queue.enqueue((encoded, stamp), charged, queue_slots, queue_budget, false) {",
            "    if !queue.enqueue((encoded, stamp), 0, queue_slots, queue_budget, false) {",
        ),
    )
    yield (
        "retired mount reply skips kernel publisher provenance",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    if stamp.is_none() {\n        return Ok(None);\n    }",
            "",
        ),
    )
    yield (
        "management reply envelope drops the captured UID",
        Path("crates/astrid-kernel/src/kernel_router/response/recipient.rs"),
        lambda text: replace_once(text, "    *uid = recipient.1;", "    *uid = None;"),
    )
    yield (
        "management reply capture discards the admitted owner",
        Path("crates/astrid-kernel/src/kernel_router/response/recipient.rs"),
        lambda text: replace_once(text, "    (owner, uid)", "    (None, uid)"),
    )
    yield (
        "retired mount refusal uses the offered owner instead of the socket owner",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    if !crate::native_recipient::management_owner(owner, socket_owner)",
            "    if !crate::native_recipient::management_owner(owner, owner.unwrap_or(socket_owner))",
        ),
    )
    yield (
        "retired mount reply skips the native flush completion",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    let Some(flushed) = flush_scoped_mount_reply(&frame, flush_polls) else {\n        return Ok(None);\n    };",
            "    let flushed = 0usize;",
        ),
    )
    yield (
        "retired mount reply consumes an incomplete writer history",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    if frame.next_write().is_some() {\n        return Ok(None);\n    }",
            "",
        ),
    )
    yield (
        "retired mount reply accepts bytes from a different encoding",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    if body != encoded.as_slice() {\n        return Ok(None);\n    }",
            "",
        ),
    )
    yield (
        "retired mount refusal decodes outside its declared frame",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    let decoded = decode(body);",
            "    let decoded = decode(bytes);",
        ),
    )
    yield (
        "retired mount refusal accepts a different native reply topic",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    if !crate::native_admin_reply::matches_topic(response_topic, reply_topic) {",
            "    if !crate::native_admin_reply::matches_topic(response_topic, response_topic) {",
        ),
    )
    yield (
        "retired mount refusal bypasses native reply request correlation",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    let selected = crate::native_admin_reply::select_body(request_id, reply_id, received);",
            "    let selected = Some(received);",
        ),
    )
    yield (
        "retired mount missing-target reply selects the success constructor",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "        |error: String| -> (reply: Result<(), String>) ensures reply == Err(error) { Err(error) },",
            "        |error: String| -> (reply: Result<(), String>) ensures reply == Err(error) { Ok(()) },",
        ),
    )
    yield (
        "live mount retirement renders refusal without a later lookup",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    let result = crate::storage_lease_requester::resolve_from_live_table(table, &retired, lookup, authorize);",
            "    let result: Result<Option<u64>, String> = Ok(None);",
        ),
    )
    yield (
        "mount retirement receipt omits guarded absence readback",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "                let observed = read_after(live, locked, actual);",
            "                let observed: Option<u64> = None;",
        ),
    )
    yield (
        "mount retirement assumes the held guard observed the selected slot",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "            let current = lookup(live, held, actual);",
            "            let current = Some(allocation);",
        ),
    )
    yield (
        "registry commit at the read point counts as an earlier write",
        Path("verification/hosted_mount_registry_history.rs"),
        lambda text: replace_once(
            text,
            "    } else if commits.last() < read_point {",
            "    } else if commits.last() <= read_point {",
        ),
    )
    yield (
        "mount registry key replay clears a lease on another key's removal",
        Path("verification/hosted_mount_registry_history.rs"),
        lambda text: replace_once(
            text,
            "                if id == key && current == Some(lease) { None } else { current },",
            "                if current == Some(lease) { None } else { current },",
        ),
    )
    yield (
        "replacement mount lookup omits publication",
        Path("verification/hosted_mount_registry_history.rs"),
        lambda text: replace_once(
            text,
            "    let Ghost(published) = record_mount_publication(table, &replacement, &lease, insert, Ghost(live));",
            "    let ghost published = live.insert(replacement, lease);",
        ),
    )
    yield (
        "mount publication advances history without inserting the lease",
        Path("verification/hosted_mount_registry_history.rs"),
        lambda text: replace_once(
            text,
            "    crate::mount_reservation::publish_live_row(table, key, lease, insert);",
            "",
        ),
    )
    yield (
        "live mount retirement reports a miss without reading the shard",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "        observe_registry_at_read(installed, key, get, copy_lease,\n            Ghost(after), Ghost(changes), Ghost(commits), Ghost(read_point), Ghost(value))",
            "        None",
        ),
    )
    yield (
        "live mount retirement assumes removal without invoking it",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda text: replace_once(
            text,
            "    let receipt = crate::hosted_mount_retirement_receipts::observed_native_retirement_leaves_key_absent(\n"
            "        table, guard, retired, allocation, replaced, Ghost(before), Ghost(expected_after),\n"
            "        lookup, cleanup, remove, missing, read_after,\n"
            "    )?;",
            "    let receipt: (u128, Option<u64>) = (retired, None);",
        ),
    )
    yield (
        "conditional mount removal acknowledges an absent row",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    let Some(_row) = remove(guard, id, selected) else {\n        return false;",
            "    let Some(_row) = remove(guard, id, selected) else {\n        return true;",
        ),
    )
    yield (
        "paged journal restart skips the retired key lookup",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        let selected=retired_lookup_after_mount_registry_history(\n"
            "            retired,namespace,retired_sequence,sequence,&table,\n"
            "            Ghost(initial),Ghost(later),Ghost(observed_after),Ghost(shard),lookup,authorize,\n"
            "        );",
            "        let selected: Result<Option<L>, ()> = Ok(None);",
        ),
    )
    yield (
        "mount registry lease observation discards a present row",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
        lambda text: replace_once(
            text,
            "    let guard = get(table, id)?;",
            "    let guard = get(table, id)?; if true { return None; }",
        ),
    )
    yield (
        "mount registry row authorization bypasses the lease identity check",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda text: replace_once(
            text,
            "    let selected=check_retirement(expected,Ok(row),subject,mismatch)?;",
            "    let selected=row;",
        ),
    )
    yield (
        "mount policy ignores the captured directory UID",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        let snapshot=policy(caller,requested,admission_uid)?;",
            "        let snapshot=policy(caller,requested,transport_uid)?;",
        ),
    )
    yield (
        "mount dispatch drops the requester from an approved authorization",
        Path("crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"),
        lambda text: replace_once(
            text,
            "        Some(a) => project(a),",
            "        Some(a) => (project(a).0,None),",
        ),
    )
    yield (
        "mount dispatch grants full authority without an approved policy view",
        Path("crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"),
        lambda text: replace_once(
            text,
            "return MountGrants {full:false,read:false,write:false};",
            "return MountGrants {full:true,read:false,write:false};",
        ),
    )
    yield (
        "restarted mount grant collection ignores the pinned policy snapshot",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "                { view.allows(name.as_bytes()) };",
            "                { false };",
        ),
    )
    yield (
        "restarted mount checks the device allow list for a deny",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "{match_recovered_capability(self.deny,name)}",
            "{match_recovered_capability(self.allow,name)}",
        ),
    )
    yield (
        "capability list search ignores a matching pattern",
        Path("crates/astrid-capabilities/src/policy/attenuation.rs"),
        lambda text: replace_once(text, "        if matches(&patterns[i],cap) {", "        if false {"),
    )
    yield (
        "scoped device allows a capability despite a matching deny",
        Path("crates/astrid-capabilities/src/policy/attenuation.rs"),
        lambda text: replace_once(
            text, "    !scoped || (allow(cap) && !deny(cap))", "    !scoped || allow(cap)",
        ),
    )
    yield (
        "principal grant precedence ignores a matching revocation",
        Path("crates/astrid-capabilities/src/policy/attenuation.rs"),
        lambda text: replace_once(text, "    if revoked(cap) { return false; }", "    if revoked(cap) { return true; }"),
    )
    yield (
        "device scope can grant a capability denied by the principal",
        Path("crates/astrid-capabilities/src/policy/attenuation.rs"),
        lambda text: replace_once(text, "    principal(cap) && device(cap)", "    principal(cap) || device(cap)"),
    )
    yield (
        "mount grant collection drops the approved full mount capability",
        Path("crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"),
        lambda text: replace_once(text, 'let full=has("storage:mount");', "let full=false;"),
    )
    yield (
        "restarted mount admits a principal replaced during policy evaluation",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        crate::management_caller_uid::finish_management(caller,admission_uid,retiring,after_policy)\n"
            "            .map_err(|_| ())?;",
            "        let _=after_policy;",
        ),
    )
    yield (
        "restarted mount dispatch substitutes the retired ID for the submitted ID",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "            actual_topic,expected_topic,(submitted,transport_uid),",
            "            actual_topic,expected_topic,(retired,transport_uid),",
        ),
    )
    yield (
        "restarted mount admission loses the transport-bound requester",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "capture_mount(true,caller,transport_uid,directory)",
            "capture_mount(false,caller,transport_uid,directory)",
        ),
    )
    yield (
        "restarted mount dispatch ignores policy denial",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        let snapshot=policy(caller,requested,admission_uid)?;",
            "        let snapshot=match policy(caller,requested,admission_uid) {\n"
            "            Ok(capabilities)=>capabilities,\n"
            "            Err(())=>return Ok(((Err(false),Err(false),Err(false)),Ghost((BTreeMap::new(),None,\n"
            "                transport_uid,crate::mount_management_authority::MountGrants {full:false,read:false,write:false},admission_uid)))),\n"
            "        };",
        ),
    )
    yield (
        "post-restart sync claims success for an absent retired mount",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        Ok(((status,sync,revoke),Ghost((witness@,captured,transport_uid,grants,admission_uid))))",
            "        Ok(((status,Ok(()),revoke),Ghost((witness@,captured,transport_uid,grants,admission_uid))))",
        ),
    )
    yield (
        "post-restart lookup ignores registry changes after the first publication",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text, "        let table=advance(&first)?;", "        let table=first;",
        ),
    )
    yield (
        "post-restart mount publication substitutes the retired ID",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text, "        let first=publish(id,lease)?;", "        let first=publish(retired,lease)?;",
        ),
    )
    yield (
        "paged journal reservation discards the recovered allocator floor",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        let reserved=floor.reserve(observed,(),(),commit)?;",
            "        let floor=crate::hosted_mount_generation::RecoveredMountFloor { namespace:floor.namespace,sequence:0 };\n"
            "        let reserved=floor.reserve(observed,(),(),commit)?;",
        ),
    )
    yield (
        "paged journal startup loses the named region recovery witness",
        Path("verification/hosted_reclaim_crash/reclaimed_frame_reader.rs"),
        lambda text: replace_once(
            text,
            "        &&& crate::hosted_journal_scan::recovered(\n"
            "            (history@)@,selected.logical(),selected.extent_len(),limit,scheme,decode,recode,hash,\n"
            "        )",
            "        &&& true",
        ),
        Path("verification/hosted_wal_mount_startup.rs"),
    )
    yield (
        "named paged journal startup accepts a different System root",
        Path("verification/hosted_reclaim_crash/reclaimed_frame_reader.rs"),
        lambda text: replace_once(
            text,
            "    if !root.0.same(expected) { return Err(()); }",
            "    if false { return Err(()); }",
        ),
    )
    yield (
        "named journal read treats a selected region as missing",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/read_selection.rs"),
        lambda text: replace_once(
            text,
            "    let Some(selected)=select_read_region(regions,key) else { return Err(missing()); };",
            "    if regions.contains_key(key) { return Err(missing()); }\n"
            "    let Some(selected)=select_read_region(regions,key) else { return Err(missing()); };",
        ),
    )
    yield (
        "paged journal read drops the base extents",
        Path("verification/hosted_reclaim_crash/reclaimed_frame_reader.rs"),
        lambda text: replace_once(
            text,
            "read_recovered_paged_and_overlay(self.media,self.base,self.overlay,offset,end,base_end,buffer)",
            "read_recovered_paged_and_overlay(self.media,&[],self.overlay,offset,end,base_end,buffer)",
        ),
    )
    yield (
        "layered journal frame reader reports success without assembling the layers",
        Path("verification/hosted_reclaim_crash/reclaimed_frame_reader.rs"),
        lambda text: replace_once(text, "        read_layers(&layers,buffer)?;", "        let _=&layers;"),
    )
    yield (
        "recovered journal frame reader accepts an incomplete payload",
        Path("verification/hosted_reclaim_crash/reclaimed_frame_reader.rs"),
        lambda text: replace_once(
            text,
            "        if count!=capacity { return Err(()); }",
            "        if false { return Err(()); }",
        ),
    )
    yield (
        "hosted region read reports bytes without copying the bounded window",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda text: replace_once(
            text,
            "    read.read_window(offset,end,&mut buffer[..count])?;",
            "    let _=end;",
        ),
    )
    yield (
        "volume sequential read fetches from zero instead of its current position",
        Path("crates/astrid-storage/src/volume/read_cursor.rs"),
        lambda text: replace_once(
            text,
            "    let count=region.read_at(*cursor,buffer)?;",
            "    let count=region.read_at(0,buffer)?;",
        ),
    )
    yield (
        "volume recovery seek reports success without installing the position",
        Path("crates/astrid-storage/src/volume/read_cursor.rs"),
        lambda text: replace_once(text, "    *cursor = at;", "    let _ = cursor;"),
    )
    yield (
        "live recovery accepts a seek that reports the wrong position",
        Path("crates/astrid-storage/src/engine/durable/frame_repair.rs"),
        lambda text: replace_once(
            text,
            "    if actual!=w.start { return Err(wrong_position); }",
            "    if false { return Err(wrong_position); }",
        ),
    )
    yield (
        "mount boot accepts a foreign canonical root journal",
        Path("verification/hosted_mount_boot_recovery.rs"),
        lambda text: replace_once(text, "canonical.0, canonical.1, canonical.2, 254u8,", "canonical.0, true, canonical.2, 254u8,"),
    )
    yield (
        "retired mount startup treats an empty arena as the stable image",
        Path("verification/hosted_recovery_barrier.rs"),
        lambda text: replace_once(
            text,
            "                s.arena_target(),s.canonical_stable()[Target::Arena]),",
            "                s.arena_target(),Seq::<u8>::empty()),",
        ),
    )
    yield (
        "retired mount startup bypasses the fresh mount tables",
        Path("verification/hosted_recovery_barrier.rs"),
        lambda text: replace_once(
            text,
            "    let (pending,live)=crate::storage_lease_requester::initialize_fresh_tables(\n"
            "        new_pending,new_live,pending_empty,live_empty,\n"
            "    ).ok_or(tables_error)?;",
            "    let (pending,live)=(new_pending(),new_live());",
        ),
    )
    yield (
        "retired mount startup loses the exact native ingress launch parameters",
        Path("crates/astrid-daemon/src/native_ingress.rs"),
        lambda text: replace_once(
            text,
            "        ensures select.ensures((&self.parts().0.0,), out.1@)\n"
            "            && start.ensures((self.parts().0.0, self.parts().0.1, out.1@, self.parts().1), out.0),",
            "        ensures true,",
        ),
        Path("verification/hosted_recovery_barrier.rs"),
    )
    yield (
        "retired mount startup claims an absent lease without consulting the installed table",
        Path("verification/hosted_recovery_barrier.rs"),
        lambda text: replace_once(
            text,
            "    let entry=retired_lookup_after_mount_registry_history(\n"
            "        old_id,retired_namespace,retired_sequence,recovered_floor,&selected_live,\n"
            "        Ghost(Map::empty()),Ghost(changes),Ghost(observed_after),Ghost(shard),lookup,authorize,\n"
            "    )?;",
            "    let entry=None;",
        ),
    )
    yield (
        "retired mount lookup substitutes a zero allocator floor for the recovered floor",
        Path("verification/hosted_recovery_barrier.rs"),
        lambda text: replace_once(
            text,
            "        old_id,retired_namespace,retired_sequence,recovered_floor,&selected_live,",
            "        old_id,retired_namespace,retired_sequence,0,&selected_live,",
        ),
    )
    yield (
        "retired mount startup loses the captured allocator floor",
        Path("verification/hosted_recovery_barrier.rs"),
        lambda text: replace_once(
            text,
            "                ==> startup_floor(observed)==recovered_floor,",
            "                ==> true,",
        ),
    )
    yield (
        "startup watermark point read accepts a value without its System root",
        Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
        lambda text: replace_once(
            text,
            "    if root.is_none() && row.is_some() {",
            "    if false {",
        ),
    )
    yield (
        "startup watermark capture ignores the installed System root table",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "            { crate::root_transition::published(installed,key) },",
            "            { None },",
        ),
    )
    yield (
        "startup watermark uses unchecked root projection after journal replay",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        let roots=crate::journal_closure::project(history,candidate).ok_or(corrupt)?;",
            "        let roots=candidate;",
        ),
    )
    yield (
        "startup journal observation accepts a different System root",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "    if !entry.0.same(expected) { return Err(corrupt); }",
            "    if false { return Err(corrupt); }",
        ),
    )
    yield (
        "startup watermark loses the scanned journal history",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "            && crate::hosted_journal_scan::recovered((scanned@)@,stable,end,limit,scheme,decode,recode,hash),",
            "            && true,",
        ),
    )
    yield (
        "startup journal scan ignores its opened region length",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "        &mut reader,end,limit,scheme,decode,recode,hash,system,expected,corrupt,observe,Ghost(stable),",
            "        &mut reader,0,limit,scheme,decode,recode,hash,system,expected,corrupt,observe,Ghost(stable),",
        ),
    )
    yield (
        "startup watermark loses the opened volume journal provenance",
        Path("verification/hosted_wal_mount_startup.rs"),
        lambda text: replace_once(
            text,
            "            &&& open.ensures((volume,),Ok(reader))\n"
            "            &&& reader.target()==(container,region) && reader.image()==stable && end==stable.len()",
            "            &&& reader.image()==stable && end==stable.len()",
        ),
    )
