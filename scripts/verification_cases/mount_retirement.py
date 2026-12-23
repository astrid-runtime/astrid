"""Implementation mutations for mount worker custody and retirement."""

from pathlib import Path

from .common import edit_function, replace_once


def defects():
    return [
        (
            "mount replacement accepts a declined System watermark CAS",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        Ok(matches!(accepted, Some(true)))",
                "        Ok(accepted.is_some())",
            ),
        ),
        (
            "mount publication ignores the selected recovered watermark sequence",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        live, retired, namespace, acknowledged, watermark.namespace, watermark.sequence,",
                "        live, retired, namespace, acknowledged, watermark.namespace, watermark.sequence.saturating_sub(1),",
            ),
        ),
        (
            "delivered mount retirement uses an older reservation frontier after recovery",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        live, retired, acknowledged, frontier, admissions,",
                "        live, retired, acknowledged, frontier.saturating_sub(1), admissions,",
            ),
        ),
        (
            "mount restart accepts the delivered retirement after a failed listener claim",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "            && listener.is_ok() && policy.is_ok()",
                "            && listener.is_err() && policy.is_ok()",
            ),
        ),
        (
            "mount restart accepts a reply without checking that the pending table was fresh",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        pending, live, &observed, pending_empty, live_empty,",
                "        pending, live, &observed, |_table: &&Table| true, live_empty,",
            ),
        ),
        (
            "mount restart lookup substitutes a different ID for the delivered retirement",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        { probe(selected, &observed) },",
                "        { probe(selected, &missing) },",
            ),
        ),
        (
            "native writer advances by the offered length instead of the completed count",
            Path("crates/astrid-uplink/src/frame_segments.rs"),
            lambda text: replace_once(
                text,
                "        let progress = self.record_write(count);\n        proof {",
                "        let progress = self.record_write(_offered.len());\n        proof {",
            ),
        ),
        (
            "native socket poll discards the first outcome on scope reentry",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "        *outcome = guard(poll);\n    }",
                "        *outcome = guard(poll);\n    } else {\n        *outcome = None;\n    }",
            ),
        ),
        (
            "native retirement delivery loses the accepted write history",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "    if frame.next_write().is_some() {\n"
                "        return None;\n"
                "    }\n"
                "    let ghost written = mount_sync_written(counts@.take(used as int));",
                "    let ghost written = mount_sync_written(counts@.take(used as int));",
            ),
        ),
        (
            "native retirement receiver skips request ID correlation",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "crate::native_admin_reply::select_body(request_id, actual_id, outcome)",
                "crate::native_admin_reply::select_body(request_id, Some(request_id), outcome)",
            ),
        ),
        (
            "native revocation flush claims a complete frame without the accepted writes",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "    let status = poll_mount_sync_flush(&frame, scope_live, !device_live, flush)?;\n"
                "    assert(frame.remaining().len() == 0);",
                "    let status = flush();\n"
                "    assert(frame.remaining().len() == 0);",
            ),
        ),
        (
            "native revocation frame ignores the requested receipt identity",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "    if id != requested { return None; }",
                "    if id == requested { return None; }",
            ),
        ),
        (
            "native revocation reply substitutes the original issuer for the caller",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "connections, requested, initial, current, issued, caller, grants, listener,",
                "connections, requested, initial, current, issued, issued, grants, listener,",
            ),
        ),
        (
            "native revocation reply skips request-owner admission",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "let exact_request_owner = crate::native_recipient::management_owner(owner, socket_owner);",
                "let exact_request_owner = crate::native_recipient::management_owner(Some(socket_owner), socket_owner);",
            ),
        ),
        (
            "gateway revocation reply substitutes the expected request ID",
            Path("verification/hosted_gateway_admin_reply.rs"),
            lambda text: replace_once(
                text,
                "        (actual_id, ()),",
                "        (Some(request_id), ()),",
            ),
        ),
        (
            "administrative revocation renders success without registry absence",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "        drain_error, replaced, cleanup, removed, absent, removal_error,",
                "        drain_error, replaced, cleanup, removed, true, removal_error,",
            ),
        ),
        (
            "Windows mount retirement reply ignores the final registry observation",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "        exit, current, drain_error, replaced, cleanup, removed, absent, removal_error,",
                "        exit, current, drain_error, replaced, cleanup, removed, true, removal_error,",
            ),
        ),
        (
            "locked mount retirement omits the registry absence check",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "    let confirmed = confirm_registry_absence(id,\n"
                "        |key: &I| -> (observed: bool)\n"
                "            requires key == id,\n"
                "            ensures is_absent.ensures((&next, guard, key), observed),\n"
                "        { is_absent(&next, guard, key) },\n"
                "        present);",
                "    let confirmed = Ok(());",
            ),
        ),
        (
            "pre-handoff revocation ignores the remaining registry entry",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "        String::new(), String::new(), cleanup, removed, absent, String::new(),",
                "        String::new(), String::new(), cleanup, removed, true, String::new(),",
            ),
        ),
        (
            "pre-handoff revocation acknowledges a different lease allocation",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "        &Err::<(), ()>(()), current,\n"
                "        String::new(), String::new(), cleanup, removed, absent, String::new(),",
                "        &Err::<(), ()>(()), Some(allocation),\n"
                "        String::new(), String::new(), cleanup, removed, absent, String::new(),",
            ),
        ),
        (
            "pre-handoff revocation acknowledges while an unrelated callback remains",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "    assert(receipt.is_ok() == (!peer && !connection));",
                "    assert(receipt.is_ok());",
            ),
        ),
        (
            "native durable FSKit filename omits the final Base32 digit",
            Path("crates/astrid-core/src/fskit_name.rs"),
            lambda text: replace_once(text, "    while index < 26", "    while index < 25"),
        ),
        (
            "durable FSKit name drops the last five UUID bits",
            Path("verification/hosted_mount_endpoint_restart.rs"),
            lambda text: replace_once(text, "    (high, low)", "    (high, 0)"),
        ),
        (
            "native FSKit filename omits its last ASCII symbol",
            Path("crates/astrid-core/src/fskit_name.rs"),
            lambda text: replace_once(text, "    while index < 22", "    while index < 21"),
        ),
        (
            "native FSKit encoder discards the final UUID index",
            Path("crates/astrid-core/src/fskit_name.rs"),
            lambda text: replace_once(
                text, "        let out = ((id & 3) << 4) as u8;",
                "        let out = 0;",
            ),
        ),
        (
            "FSKit callback name drops the UUID suffix",
            Path("verification/hosted_mount_endpoint_restart.rs"),
            lambda text: replace_once(text, "    (first, last)", "    (first, 0)"),
        ),
        (
            "mount endpoint resolution substitutes a different UUID",
            Path("verification/hosted_mount_endpoint_restart.rs"),
            lambda text: replace_once(
                text, "    let endpoint = resolve(provider, id)?;",
                "    let endpoint = resolve(provider, 0)?;",
            ),
        ),
        (
            "recovered mount issue would publish the retired UUID",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    publish_mount_without_reviving_retired_id(live, retired, issued, allocation, pending)",
                "    publish_mount_without_reviving_retired_id(live, retired, retired, allocation, pending)",
            ),
        ),
        (
            "native mount issue substitutes an unreserved ID",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(text, "    admit(store, id)", "    admit(store, 0)"),
        ),
        (
            "mount watermark does not compare the observed namespace",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text, "    if observed.namespace != requested_namespace || requested_namespace >= (1u64 << 58) {",
                "    if requested_namespace >= (1u64 << 58) {",
            ),
        ),
        (
            "native boot ignores a failed projection inspection",
            Path("crates/astrid-kernel/src/native_boot/recovered_store.rs"),
            lambda text: replace_once(
                text, "    inspect(&custody, run)?;", "    let _ = inspect(&custody, run);",
            ),
        ),
        (
            "mount watermark acceptance drops the observed namespace",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "    let sequence = accept_mount_watermark_update(next, committed)?;\n"
                "    Some((namespace, sequence))",
                "    let sequence = accept_mount_watermark_update(next, committed)?;\n"
                "    Some((0, sequence))",
            ),
        ),
        (
            "mount listener accepts a reservation for a different resource",
            Path("verification/hosted_mount_publication.rs"),
            lambda text: replace_once(
                text, "    if claimed != resource { return Err(mismatched); }",
                "    let _ = mismatched;",
            ),
        ),
        (
            "mount generation discards its store namespace",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    Ok(Some((next, mount_namespaced_uuid(next, namespace))))",
                "    Ok(Some((next, mount_namespaced_uuid(next, 0))))",
            ),
        ),
        (
            "native mount UUID drops the upper sequence bits",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: edit_function(
                text,
                "mount_sequence_uuid",
                "    encoded\n",
                "    encoded & !(3u128 << 64)\n",
            ),
        ),
        (
            "mount generation releases an ID after a rejected watermark update",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    if !commit(watermark, next)? { return Ok(None); }",
                "    let _ = commit(watermark, next)?;",
            ),
        ),
        (
            "mount publication revives a retired ID",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text, "            live, &issued, &allocation,", "            live, &retired, &allocation,",
            ),
        ),
        (
            "named volume mount sync accepts an unpublished backing",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "identity(prepared) == stable.original.identity && named(identity(prepared))",
                "identity(prepared) == stable.original.identity",
            ),
        ),
        (
            "mount sync recovery loses the original backing identity",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "            &&& stable.original.identity == backing as int\n",
                "",
            ),
        ),
        (
            "first native mount sync substitutes the request key after boot",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "                &table, &mount_id, lookup, authorize,",
                "                &table, &0, lookup, authorize,",
            ),
        ),
        (
            "cold mount ingress ignores a failed retained launch inspection",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "ensures result == inspected { inspected },",
                "ensures result == Ok(()) { Ok(()) },",
            ),
        ),
        (
            "intervening mount publication reuses the retired ID before first sync",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "            live, retired, retired_sequence, recovered, next, issued, allocation, pending,",
                "            live, retired, retired_sequence, recovered, next, retired, allocation, pending,",
            ),
        ),
        (
            "native mount ingress loses the exact kernel and listener at start",
            Path("crates/astrid-daemon/src/native_ingress.rs"),
            lambda text: replace_once(
                text,
                "        ensures select.ensures((&self.parts().0.0,), out.1@)\n"
                "            && start.ensures((self.parts().0.0, self.parts().0.1, out.1@, self.parts().1), out.0),",
                "        ensures true,",
            ),
            Path("verification/hosted_mount_boot_recovery.rs"),
        ),
        (
            "native mount ingress reads the listener without claiming it",
            Path("crates/astrid-kernel/src/native_listener_claim.rs"),
            lambda text: replace_once(
                text, "    if claim() { read() } else { None }", "    read()",
            ),
        ),
        (
            "WAL-recovered mount boot opens ingress with unchecked tables",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "    let tables = crate::storage_lease_requester::confirm_fresh_tables(\n"
                "        pending, live,\n"
                "        |_: &u64| -> (empty: bool) ensures empty == pending_empty { pending_empty },\n"
                "        |_: &u64| -> (empty: bool) ensures empty == live_empty { live_empty },\n"
                "    ).ok_or(tables_error)?;",
                "    let tables = (pending, live);",
            ),
        ),
        (
            "mount boot publishes recovered state before checkpointing its WAL",
            Path("crates/astrid-storage/src/engine/durable/recovery_barrier.rs"),
            lambda text: replace_once(
                text,
                "        Some(writer) => Ok((state, Some(checkpoint(writer)?))),",
                "        Some(writer) => Ok((state, Some(writer))),",
            ),
        ),
        (
            "direct mount sync skips the root journal barrier",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(text, "    let roots_result = roots();", "    let roots_result = Ok(());"),
        ),
        (
            "volume-backed mount sync skips the selected container barrier",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "        Some(selected) => sync(selected),",
                "        Some(_selected) => Ok(()),",
            ),
        ),
        (
            "direct mount sync accepts an unrelated root journal",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "    if arena_matches && roots_match && representations_match { Ok(()) } else { Err(mismatch) }",
                "    if arena_matches && representations_match { Ok(()) } else { Err(mismatch) }",
            ),
        ),
        (
            "direct mount sync accepts unrelated representation files",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "    if arena_matches && roots_match && representations_match { Ok(()) } else { Err(mismatch) }",
                "    if arena_matches && roots_match { Ok(()) } else { Err(mismatch) }",
            ),
        ),
        (
            "WAL-enabled mount sync accepts an unrelated writer backing",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "    if matches { Ok(()) } else { Err(mismatch) }",
                "    Ok(())",
            ),
        ),
        (
            "mount publication accepts a foreign listener exit channel",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "    if mount_listener_channels_match(exit_matches,shutdown_matches) { install(listener) } else { Err(listener) }",
                "    if shutdown_matches { install(listener) } else { Err(listener) }",
            ),
        ),
        (
            "accepted callback close substitutes another socket",
            Path("verification/hosted_mount_listener.rs"),
            lambda text: edit_function(
                text,
                "admitted_connection_closes_its_stream_before_releasing_its_permit",
                "let mut transport = actor;",
                "let mut transport = actor.map(|(socket, permit)| (socket ^ 1, permit));",
            ),
        ),
        (
            "listener retirement ignores the consumed transport",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement_transport.rs"),
            lambda text: replace_once(
                text,
                "    close_transport_once(transport, close, signal)?;\n    Some(lease)",
                "    let _ = close_transport_once(transport, close, signal);\n    Some(lease)",
            ),
        ),
        (
            "listener joins an allocation after observing a completed task",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "if next.is_none() && empty(&source) {",
                "if empty(&source) {",
            ),
        ),
        (
            "listener accepts an empty join result from a nonempty task set",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "if next.is_none() && empty(&source) {",
                "if next.is_none() {",
            ),
        ),
        (
            "native ingress restart substitutes a different home",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "                { resolved },\n            );\n            assert(home == installed.0);",
                "                { 0 },\n            );\n            assert(home == installed.0);",
            ),
        ),
        (
            "native connection handoff weakens the selected runtime contract",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "    ensures start.ensures((runtime, stream, permit), out),",
                "    ensures true,",
            ),
            Path("verification/hosted_mount_registry.rs"),
        ),
        (
            "native serving loses its authenticated device session",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "    serve(stream, permit, identity, session)",
                "    serve(stream, permit, identity, None)",
            ),
        ),
        (
            "native management takes the active chat turn owner",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "    else if chat_input { turn().unwrap_or(connection) }",
                "    else if true { turn().unwrap_or(connection) }",
            ),
        ),
        (
            "reserved native publication loses the original event contract",
            Path("crates/astrid-events/src/admission/commit.rs"),
            lambda text: text.replace(
                "&& #[trigger] publish.ensures((event, delivery, handoff, guards), out)",
                "&& true",
            ),
            Path("verification/hosted_mount_profile_invalidation.rs"),
        ),
        (
            "native admin dispatch loses the admitted request handoff",
            Path("crates/astrid-kernel/src/kernel_router/admin/request_route.rs"),
            lambda text: replace_once(
                text,
                "    ensures start.ensures((kernel,topic,selected),out),",
                "    ensures true,",
            ),
            Path("verification/hosted_mount_profile_invalidation.rs"),
        ),
        (
            "broadcast callback loses the exact publisher guard contract",
            Path("crates/astrid-events/src/bus/publication.rs"),
            lambda text: replace_once(
                text,
                "    ensures send.ensures((sender, event, &guard), out),",
                "    ensures true,",
            ),
            Path("verification/hosted_mount_profile_invalidation.rs"),
        ),
        (
            "native admin envelope accepts its own response topic",
            Path("crates/astrid-kernel/src/kernel_router/admin/request_route.rs"),
            lambda text: replace_once(
                text,
                "    if is_response(topic) { None } else { Some((topic, body)) }",
                "    Some((topic, body))",
            ),
        ),
        (
            "native admin dispatcher ignores the decoded operation topic",
            Path("crates/astrid-kernel/src/kernel_router/admin/request_route.rs"),
            lambda text: replace_once(
                text,
                "    let routed = select(actual, expected.as_str(), selected);",
                "    let routed = select(actual, actual, selected);",
            ),
        ),
        (
            "mount mutation starts without the captured requester",
            Path("crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"),
            lambda text: replace_once(
                text,
                "    Some(start(uid, id, cross_owner))",
                "    Some(start(None, id, cross_owner))",
            ),
        ),
        (
            "native mount revoke reply loses the acknowledged mount ID contract",
            Path("crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"),
            lambda text: replace_once(
                text,
                "        Ok(receipt) => exists|selected: K| #[trigger] id.ensures((receipt,),selected)\n"
                "            && #[trigger] success.ensures((selected,),out),",
                "        Ok(_) => true,",
            ),
            Path("verification/hosted_mount_revoke_reply.rs"),
        ),
        (
            "mount policy lookup discards its captured principal incarnation",
            Path("crates/astrid-kernel/src/kernel_router/caller_uid.rs"),
            lambda text: replace_once(
                text,
                "    (captured, mount_admission_uid(captured, expected))",
                "    (captured, expected)",
            ),
        ),
        (
            "mount audit substitutes transport attribution for captured absence",
            Path("crates/astrid-kernel/src/kernel_router/caller_uid.rs"),
            lambda text: replace_once(
                text,
                "    (captured, match captured { Some(owner) => owner, None => transport })",
                "    (captured, mount_admission_uid(captured, transport))",
            ),
        ),
        (
            "paired native drain uses the current gate for both roles",
            Path("crates/astrid-kernel/src/runtime_work/state.rs"),
            lambda text: replace_once(
                text,
                "let first_matches = same_first(first.gate, expected_first);",
                "let first_matches = same_first(first.gate, current);",
            ),
        ),
        (
            "preserved mount drain accepts a foreign connection gate",
            Path("verification/hosted_sync_drain_trace.rs"),
            lambda text: replace_once(
                text,
                "connection.acknowledge_matching(callback, connection_matches, callback_matches, subject)",
                "connection.acknowledge_matching(callback, true, callback_matches, subject)",
            ),
        ),
        (
            "sync revocation acknowledges a different allocation",
            Path("verification/hosted_sync_drain_trace.rs"),
            lambda text: replace_once(
                text,
                "        id, lease, listener, exit, current, drain_error, replaced, cleanup, removed, absent, removal_error,",
                "        id, listener, listener, exit, current, drain_error, replaced, cleanup, removed, absent, removal_error,",
            ),
        ),
        (
            "dropping the sync waiter releases a worker permit",
            Path("verification/hosted_sync_drain_trace.rs"),
            lambda text: replace_once(
                text,
                "            DrainStep::WaiterDrop => {},",
                "            DrainStep::WaiterDrop => { let _ = gate.release_for_drain(); },",
            ),
        ),
        (
            "pre-handoff mount sync cancellation leaks callback admission",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "    assert(before_cancellation.is_none());\n"
                "    let released = state.release_and_notify(notify);",
                "    assert(before_cancellation.is_none());\n"
                "    let released = Some(());",
            ),
        ),
        (
            "mount sync drain disregards an index checkpoint failure",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "                                { checkpoint },",
                "                                { Ok(()) },",
            ),
        ),
        (
            "mount sync drain completes a different allocation",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "                { destination },",
                "                { (destination.0, destination.0, destination.2, destination.3) },",
            ),
        ),
        (
            "mount sync accepts a replacement in the forward requester binding",
            Path("crates/astrid-storage/src/principal_directory/binding.rs"),
            lambda text: replace_once(
                text,
                "        (Some(uid),Some(observed)) if U::eq(&uid,observed)=>{",
                "        (Some(uid),Some(_))=>{",
            ),
        ),
        (
            "mount sync audit drops the admitted UID",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "    let audit_uid = crate::audit_principal_uid::UidAttribution::Pinned(captured).resolve(observe_alias);",
                "    let audit_uid = crate::audit_principal_uid::UidAttribution::Pinned(None).resolve(observe_alias);",
            ),
        ),
        (
            "mount sync receipt drops its captured audit identity",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "    (audit_uid, receipt)",
                "    (None, receipt)",
            ),
        ),
        (
            "mount sync substitutes the public ID for the selected allocation",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "                id, lease, target, backing, lock, guard, live, *callback,",
                "                id, id, target, backing, lock, guard, live, *callback,",
            ),
        ),
        (
            "mount sync selects against an unrelated requester alias",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "        aliases, principals, alias, expected,",
                "        aliases, principals, &0, expected,",
            ),
        ),
        (
            "boot starts mount ingress without confirming fresh tables",
            Path("verification/hosted_arena_scan.rs"),
            lambda text: replace_once(
                text,
                "    let tables = crate::storage_lease_requester::confirm_fresh_tables(\n"
                "        pending, live, pending_empty, live_empty,\n"
                "    )?;",
                "    let tables = (pending, live);",
            ),
        ),
        (
            "mount boot omits ingress start on the installed kernel",
            Path("verification/hosted_arena_scan.rs"),
            lambda text: replace_once(
                text,
                "    crate::recovery_barrier::install_before_ready(recovery, install, start)",
                "    Ok(install(recovery?))",
            ),
        ),
        (
            "paired recovery skips boot inspection",
            Path("verification/hosted_arena_scan.rs"),
            lambda text: replace_once(
                text,
                "    inspect_reopened_volume(Some(volume),(),custody,run,inspect).ok()",
                "    Some((volume,custody))",
            ),
        ),
        (
            "mount recovery accepts an arena from a different container",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "        arena.target().0 == container, old(journal_region).target().0 == container,",
                "        old(journal_region).target().0 == container,",
            ),
        ),
        (
            "mount recovery interchanges the arena and journal regions",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "let opened = crate::recovery_barrier::open_recovery_regions_with_wal(volume, open_arena, open_journal, open_wal);",
                "let opened = crate::recovery_barrier::open_recovery_regions_with_wal(volume, open_journal, open_arena, open_wal);",
            ),
        ),
        (
            "mount recovery silently drops the retained WAL region",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "open_recovery_regions_with_wal(volume, open_arena, open_journal, open_wal);",
                "open_recovery_regions_with_wal(volume, open_arena, open_journal, |_| Ok(None));",
            ),
        ),
        (
            "native mount recovery projects journal roots without validating their closure",
            Path("crates/astrid-storage/src/engine/durable/journal_closure.rs"),
            lambda text: replace_once(
                text,
                "    let known=validate(history,table)?;",
                "    let known=BTreeSet::new();",
            ),
        ),
        (
            "native startup substitutes an unrelated arena",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "        Ok(arena) => recover_roots(arena),",
                "        Ok(_) => recover_roots(0),",
            ),
        ),
        (
            "mount recovery publishes the arena after an index replacement error",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "        |_: &u64| -> (out: Result<(), u8>) ensures out == published { published },",
                "        |_: &u64| -> (out: Result<(), u8>) ensures out == Ok(()) { Ok(()) },",
            ),
        ),
        (
            "native mount sync pending write advances the frame cursor",
            Path("verification/hosted_mount_write_cursor.rs"),
            lambda text: replace_once(
                text,
                "            Some(Ok(None))\n        },\n        Err(error) => {",
                "            Some(Ok(Some(frame.record_write(1))))\n        },\n        Err(error) => {",
            ),
        ),
        (
            "native mount sync flush ignores unwritten frame bytes",
            Path("crates/astrid-uplink/src/frame_segments.rs"),
            lambda text: replace_once(
                text,
                "    if self.next_write().is_none() { Some(flush()) } else { None }",
                "    Some(flush())",
            ),
        ),
        (
            "native frame discards a nonempty offered segment",
            Path("crates/astrid-uplink/src/frame_segments.rs"),
            lambda text: replace_once(
                text,
                "if bytes.is_empty() { None } else { Some(bytes) }",
                "if bytes.is_empty() { None } else { None }",
            ),
        ),
        (
            "native mount sync write poll ignores device retirement",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        if device_live { claimed } else { None }",
                "        claimed",
            ),
        ),
        (
            "native mount sync receipt ignores the captured request owner",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "    if !crate::native_recipient::management_owner(owner, socket_owner)\n"
                "        || !crate::native_recipient::admits(",
                "    if !crate::native_recipient::admits(",
            ),
        ),
        (
            "gateway remaps the successful mount sync receipt to another ID",
            Path("verification/hosted_gateway_admin_reply.rs"),
            lambda text: replace_once(
                text,
                "            (actual_id, receipt),",
                "            (actual_id, receipt.wrapping_add(1)),",
            ),
        ),
        (
            "administrative sync acknowledges without the index checkpoint",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "            let out = checkpoint(flushed);",
                "            let out = Ok(());",
            ),
        ),
        (
            "fresh mount publication does not preserve retired key absence",
            Path("verification/hosted_mount_registry_history.rs"),
            lambda text: replace_once(
                text,
                "publish_mount_keys(mounts,published.drop_last()).insert(key,mount)",
                "publish_mount_keys(mounts,published.drop_last()).insert(0,mount)",
            ),
        ),
        (
            "mount reclaim handoff omits proof that interrupted recovery can resume",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "    if recovered.is_ok() {\n        proof {\n"
                "            hosted_reclaim_crash::recover_journal_after_restarts(\n"
                "                cut, trace, selected, stable, reopened, decode, roots, objects, certifies,\n"
                "            );\n",
                "    if recovered.is_ok() {\n        proof {\n",
            ),
        ),
        (
            "mount recovery can inspect prior launches but skip fresh authority",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "        Some(result) => Some((boot, result)),",
                "        Some(_) => None,",
            ),
        ),
        (
            "mount management lookup skips the kernel table observation",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "        { lookup(table, key) },",
                "        { None },",
            ),
        ),
        (
            "mount first lookup loses the confirmed table handoff",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "ensures result.is_some() ==> result == Some((pending, live))",
                "ensures result.is_some() ==> true",
            ),
            Path("verification/hosted_lease_model.rs"),
        ),
        (
            "mount retirement ignores the registry slot observation",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "let receipt=cleanup_and_acknowledge(id,lease,observation,replaced,cleanup,remove);",
                "let receipt=cleanup_and_acknowledge(id,lease,RegistryObservation::Absent,replaced,cleanup,remove);",
            ),
        ),
        (
            "mount receipt observes a different registry key",
            Path("verification/hosted_runtime_work.rs"),
            lambda text: replace_once(
                text,
                "cleanup_under_owning_registry_guard(owns,&registry,&guard,confirmed,&retired,",
                "cleanup_under_owning_registry_guard(owns,&registry,&guard,confirmed.wrapping_add(1),&retired,",
            ),
        ),
        (
            "mount drain disregards the observed listener identity",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "acknowledge_listener_drain(same_lease,endpoint_matches,subject,drain)",
                "acknowledge_listener_drain(true,endpoint_matches,subject,drain)",
            ),
        ),
        (
            "mount listener exit evidence accepts an ordinary channel value",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "Some(Self { lease: observe_listener_exit(lease, observation)? })",
                "Some(Self { lease })",
            ),
        ),
        (
            "mount scheduling loses the queued pair provenance",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "        ensures exists|work: Self| work.binding() == (payload, callback)\n            && #[trigger] spawn.ensures((work,), handle),",
                "        ensures true,",
            ),
            Path("verification/hosted_runtime_work.rs"),
        ),
        (
            "mount revoke hands off a lease before sealing it",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "        seal(&lease);", "        let _ = seal;"),
        ),
        (
            "mount revoke accepts an inconsistent reverse requester binding",
            Path("crates/astrid-storage/src/principal_directory/binding.rs"),
            lambda text: replace_once(
                text,
                "            if !A::eq(owner,alias) { return None; }",
                "            let _ = owner;",
            ),
        ),
        (
            "mount revoke ignores the captured requester binding",
            Path("verification/hosted_mount_retirement_receipts.rs"),
            lambda text: replace_once(
                text,
                "    if !crate::principal_binding::matches_pair(alias,pinned,forward,reverse) {",
                "    if !cross_owner && !crate::principal_binding::matches_pair(alias,pinned,forward,reverse) {",
            ),
        ),
        (
            "Projection cleanup releases its permit before dropping kernel custody",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "    if !finished {\n        record(&owner);\n    }\n    drop_owner(owner);\n    release(permit);",
                "    if !finished {\n        record(&owner);\n    }\n    release(permit);\n    drop_owner(owner);",
            ),
        ),
        (
            "Projection cleanup interruption can be reported as success",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "    if interrupted { Err(error()) } else { Ok(()) }",
                                      "    if false { Err(error()) } else { Ok(()) }"),
        ),
    ]
