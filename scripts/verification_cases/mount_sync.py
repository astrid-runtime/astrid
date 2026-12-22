"""Mutation challenges for administrative mount-sync worker and reply proofs."""

from pathlib import Path

from .common import replace_once


def consumer_defects():
    yield (
        "mount sync ignores scheduler failure after the worker ran",
        Path("verification/hosted_mount_admission.rs"),
        lambda source: replace_once(
            source,
            "let joined = if let Some(error) = join_error { Err(error) } else { Ok(worker) };",
            "let joined = Ok(worker);",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "mount sync acknowledges a receipt for a different mount",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda source: replace_once(
            source,
            "    check_retirement(expected,receipt,\n"
            "        |id:&I| -> (observed:I) ensures observed==*id, { *id },mismatch)",
            "    receipt",
        ),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
    )
    yield (
        "mount sync accepts a queued backing from another allocation",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(
            source,
            "    if matches(&queued,issued) { Ok(queued) } else { Err(stale) }",
            "    Ok(queued)",
        ),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
    )
    yield (
        "mount sync replaces the admitted worker backing",
        Path("verification/hosted_mount_admission.rs"),
        lambda source: replace_once(
            source,
            "{ (mount_id, retained.0, retained.1, retained.2) },",
            "{ (mount_id, retained.0, retained.1, retained.3) },",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "mount sync acknowledges a failed prepared footer flush",
        Path("verification/hosted_mount_admission.rs"),
        lambda source: replace_once(
            source,
            "requires *same == backing, ensures out == flush_footer,\n        { flush_footer };",
            "requires *same == backing, ensures out == Ok(()),\n        { Ok(()) };",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "durable sync drops the validated volume before the barrier",
        Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
        lambda source: replace_once(
            source,
            "    check(&volume)?;\n    Ok(volume)",
            "    check(&volume)?;\n    Ok(None)",
        ),
        Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
    )
    yield (
        "native mount callback reports success after a worker join failure",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "        |failure: u8| -> (reply: Result<u64, u8>) ensures reply == Err(failure) { Err(failure) },",
            "        |failure: u8| -> (reply: Result<u64, u8>) ensures reply == Ok(failure as u64) { Ok(failure as u64) },",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "scheduler discard loses custody of the queued mount payload",
        Path("verification/hosted_runtime_work.rs"),
        lambda source: replace_once(
            source,
            "    discard(queued);",
            "    let _ = queued;",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount worker completion leaves its original callback counted",
        Path("verification/hosted_runtime_work.rs"),
        lambda source: replace_once(
            source,
            "    let released = state.release_and_notify(notify);\n    assert(released.is_some());\n    let after = acknowledge_mount_drains(state, connections, ());",
            "    let after = acknowledge_mount_drains(state, connections, ());",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount revocation acknowledges a cancelled waiter before its worker returns",
        Path("verification/hosted_runtime_work.rs"),
        lambda source: replace_once(
            source,
            "    let early = acknowledge_mount_drains(state, connections, ());\n    assert(early.is_none());\n    let result = queued.run_then_release",
            "    let early = Some(());\n    assert(early.is_none());\n    let result = queued.run_then_release",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount worker release contract loses the completed effect witness",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(
            source,
            "&& release.ensures((self.binding().1, value), out),",
            "&& !release.ensures((self.binding().1, value), out),",
        ),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
    )
    yield (
        "device drain certifies a channel with one remaining receiver",
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
        lambda source: replace_once(
            source,
            "    count == 0\n}\n\nimpl<'a, S> DrainBatch",
            "    count <= 1\n}\n\nimpl<'a, S> DrainBatch",
        ),
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
    )
    yield (
        "device removal acknowledges a mismatched generation",
        Path("verification/hosted_request_identity.rs"),
        lambda source: replace_once(
            source,
            "PublicationResult::Acknowledged(confirmed.key_id().to_owned(),subject.2)",
            "PublicationResult::Acknowledged(confirmed.key_id().to_owned(),None)",
        ),
        Path("verification/hosted_request_identity.rs"),
    )
    yield (
        "device generation retirement captures fingerprint-wide channels",
        Path("verification/hosted_device_profile.rs"),
        lambda source: replace_once(
            source,
            "        registry::RetirementScope::Registration(generation),",
            "        registry::RetirementScope::Fingerprint,",
        ),
        Path("verification/hosted_device_profile.rs"),
    )
    yield (
        "device registry binds a challenge after retirement",
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
        lambda source: replace_once(
            source,
            "    if retired {\n        Binding::Retired\n    } else {",
            "    if false {\n        Binding::Retired\n    } else {",
        ),
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
    )
    yield (
        "device binding refuses to preserve the original receiver on error",
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
        lambda source: replace_once(
            source,
            "        Err(error) => Err((receiver, error)),",
            "        Err(_error) => Ok(build(receiver)),",
        ),
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
    )
    yield (
        "mount history lookup attributes an accepted count to the next poll",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda source: replace_once(
            source,
            "&& write_prefix_bytes(polls, index + 1) == write_prefix_bytes(polls, index) + count,",
            "&& write_prefix_bytes(polls, index + 1) == write_prefix_bytes(polls, index),",
        ),
        Path("verification/hosted_mount_reply_delivery.rs"),
    )
    yield (
        "mount reply history requires one extra byte to have been offered",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda source: replace_once(
            source,
            "0 < count && count <= if before < 4 { 4 - before } else { total - before }",
            "0 < count && count < if before < 4 { 4 - before } else { total - before }",
        ),
        Path("verification/hosted_mount_reply_delivery.rs"),
    )
    yield (
        "mount cursor renames a zero-byte backend result as an oversized write",
        Path("verification/hosted_mount_write_cursor.rs"),
        lambda source: replace_once(
            source,
            "            Some(Ok(Some(progress)))",
            "            Some(Ok(Some(if count == 0 { crate::native_frame_segments::WriteProgress::BeyondOffer } else { progress })))",
        ),
        Path("verification/hosted_mount_write_cursor.rs"),
    )
    yield (
        "guarded mount poll treats a completed frame as profile contention",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "    let Some(offered) = frame.next_write() else {\n        return (crate::native_transport_identity::ScopedPoll::Refused, None);",
            "    let Some(offered) = frame.next_write() else {\n        return (crate::native_transport_identity::ScopedPoll::RetryProfile, None);",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "partial mount write skips the rest of the offered segment",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda source: replace_once(
            source,
            "        *segment = suffix;",
            "        *segment = &[];",
        ),
        Path("crates/astrid-uplink/src/frame_segments.rs"),
    )
    yield (
        "guarded mount refusal advances the frame cursor",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "super::update_mount_write_cursor(frame, offered, *backend),\n        _ => None,",
            "super::update_mount_write_cursor(frame, offered, *backend),\n        _ => super::update_mount_write_cursor(frame, offered, Ok(Some(1))),",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "guarded mount write substitutes a different offered slice",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "write_offered_socket_slice(offered, effect)",
            "write_offered_socket_slice(&[], effect)",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "profile retry consumes a timer before it is ready",
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
        lambda source: replace_once(
            source,
            "    let (timer, elapsed) = ready(timer);\n    if elapsed {",
            "    let (timer, _elapsed) = ready(timer);\n    if true {",
        ),
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
    )
    yield (
        "native socket write drops the offered frame bytes",
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
        lambda source: replace_once(
            source,
            "{\n    write(offered)\n}",
            "{\n    write(&[])\n}",
        ),
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
    )
    yield (
        "mount accepts a retry or refusal as a backend result",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "    if authorized && !armed { Some(status) } else { None }",
            "    if !armed { Some(status) } else { None }",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "mount reply ignores the contention delay state",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "    status == Ok(None) && delay",
            "    status == Ok(None) || !delay",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "bound mount writer treats the backend poll as profile contention",
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
        lambda source: replace_once(
            source,
            "        ScopedPoll::Effect(result) => result,\n        ScopedPoll::RetryProfile => retry(),",
            "        ScopedPoll::Effect(_result) => retry(),\n        ScopedPoll::RetryProfile => retry(),",
        ),
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
    )
    yield (
        "mount socket ignores the selected retirement guard observation",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "                                selected, read_signal, session_retired,",
            "                                selected, read_signal, |_: &Signal| false,",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "device session guard ignores the retirement it observes",
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
        lambda source: replace_once(
            source,
            "    let retired = observe(&guard);\n    poll_live(retired, effect)",
            "    let retired = observe(&guard);\n    poll_live(false, effect)",
        ),
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
    )
    yield (
        "mount poll accepts a replaced profile registration",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "enabled, keypair, selected_rows, fingerprint, generation,",
            "enabled, keypair, selected_rows, fingerprint, None,",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "native principal guard retains a fenced retirement view",
        Path("crates/astrid-core/src/principal/retirement.rs"),
        lambda source: replace_once(
            source,
            "    if contains(&held, principal) { None } else { Some(held) }",
            "    if contains(&held, principal) { Some(held) } else { Some(held) }",
        ),
        Path("crates/astrid-core/src/principal/retirement.rs"),
    )
    yield (
        "native mount fence invokes a retired registration callback",
        Path("crates/astrid-kernel/src/native_device_fences/address.rs"),
        lambda source: replace_once(
            source,
            "        caller_retired, responder_retired,",
            "        caller_retired, false,",
        ),
        Path("crates/astrid-kernel/src/native_device_fences/address.rs"),
    )
    yield (
        "mount profile handoff accepts a missing principal binding",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "    let Some(retained) = retain_mount_principal_binding(binding, alias, uid, observe) else {",
            "    let Some(retained) = Some(binding) else {",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "native principal guard retains a mismatched binding",
        Path("crates/astrid-storage/src/principal_directory/binding.rs"),
        lambda source: replace_once(
            source,
            "    if check(&held) { Some(held) } else { None }",
            "    if check(&held) { Some(held) } else { Some(held) }",
        ),
        Path("crates/astrid-storage/src/principal_directory/binding.rs"),
    )
    yield (
        "native profile check retains a changed snapshot",
        Path("crates/astrid-capsule/src/profile_cache/snapshot_guard.rs"),
        lambda source: replace_once(
            source,
            "        Some(false) => Err(SnapshotGuardError::Changed),",
            "        Some(false) => Ok(guard),",
        ),
        Path("crates/astrid-capsule/src/profile_cache/snapshot_guard.rs"),
    )
    yield (
        "kernel callback invocation fails to mark the release",
        Path("crates/astrid-kernel/src/runtime_policy/profile_handoff.rs"),
        lambda source: replace_once(
            source,
            "    *released = true;\n    effect(input)",
            "    *released = false;\n    effect(input)",
        ),
        Path("crates/astrid-kernel/src/runtime_policy/profile_handoff.rs"),
    )
    yield (
        "successful profile acquisition is mistaken for socket callback release",
        Path("crates/astrid-kernel/src/runtime_policy/profile_handoff.rs"),
        lambda source: replace_once(
            source,
            "            Ok(()) => GatewayResponseAuthorization::Refused,",
            "            Ok(()) => GatewayResponseAuthorization::Released,",
        ),
        Path("crates/astrid-kernel/src/runtime_policy/profile_handoff.rs"),
    )
    yield (
        "daemon treats profile contention as a completed native scope",
        Path("crates/astrid-daemon/src/native_scope_outcome.rs"),
        lambda source: replace_once(
            source,
            "GatewayResponseAuthorization::ProfileContended => WriteScopeOutcome::ProfileContended,",
            "GatewayResponseAuthorization::ProfileContended => WriteScopeOutcome::Checked,",
        ),
        Path("crates/astrid-daemon/src/native_scope_outcome.rs"),
    )
    yield (
        "mount scope decision invents an authorization",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "    finish_mount_socket_observation(released, retired, retrying, effect)",
            "    finish_mount_socket_observation(Ok(true), retired, retrying, effect)",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "bound native writer retries an already visited poll",
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
        lambda source: replace_once(
            source,
            "        (untouched, finish_scoped_poll(contended, untouched, retrying, self.outcome))",
            "        (untouched, finish_scoped_poll(contended, true, retrying, self.outcome))",
        ),
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
    )
    yield (
        "native frame write advances despite a backend error",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda source: replace_once(
            source,
            "        Ok(self.complete_write(offered, outcome?))",
            """        match outcome {
            Ok(count) => Ok(self.complete_write(offered, count)),
            Err(error) => {
                self.complete_write(offered, 1);
                Err(error)
            },
        }""",
        ),
        Path("crates/astrid-uplink/src/frame_segments.rs"),
    )
    yield (
        "mount write turns a backend failure into a pending poll",
        Path("verification/hosted_mount_write_cursor.rs"),
        lambda source: replace_once(
            source,
            "            let Err(failure) = completed else { return None; };\n            Some(Err(failure))",
            "            let Err(failure) = completed else { return None; };\n            Some(Ok(None))",
        ),
        Path("verification/hosted_mount_write_cursor.rs"),
    )
    yield (
        "pending mount flush reuses stale session liveness",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "    finish_mount_socket_observation(retry_scope, retired_on_retry, false, next_flush)",
            "    finish_mount_socket_observation(retry_scope, false, false, next_flush)",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "mount socket disposition treats a refused kernel scope as released",
        Path("verification/hosted_mount_socket_poll.rs"),
        lambda source: replace_once(
            source,
            "    if matches!(scope, Ok(true)) {",
            "    if matches!(scope, Ok(_)) {",
        ),
        Path("verification/hosted_mount_socket_poll.rs"),
    )
    yield (
        "profile snapshot contention becomes a terminal refusal",
        Path("crates/astrid-kernel/src/runtime_policy/profile_handoff.rs"),
        lambda source: replace_once(
            source,
            "    let held = snapshot?;",
            "    let held = snapshot.map_err(|_| GatewayResponseAuthorization::Refused)?;",
        ),
        Path("crates/astrid-kernel/src/runtime_policy/profile_handoff.rs"),
    )
    yield (
        "mount profile handoff skips exact active registration",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda source: replace_once(
            source,
            "            if crate::hosted_device_profile::resolve(enabled, keypair, snapshot, fingerprint, generation).is_none() {",
            "            if false {",
        ),
        Path("verification/hosted_mount_reply_delivery.rs"),
    )
    yield (
        "native registration lookup drops the selected key",
        Path("crates/astrid-kernel/src/native_device_fences/address.rs"),
        lambda source: replace_once(
            source,
            "        Some(key) => lookup(view, owner, key, generation),",
            "        Some(_) => false,",
        ),
        Path("crates/astrid-kernel/src/native_device_fences/address.rs"),
    )
    yield (
        "mount socket release ignores the observed registration fence",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda source: replace_once(
            source,
            "    scope_live && crate::native_device_fence_address::release_pair(false, registration_retired, || ()).is_some()",
            "    scope_live",
        ),
        Path("verification/hosted_mount_reply_delivery.rs"),
    )
    yield (
        "native frame poll retries after its permitted wait",
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
        lambda source: replace_once(
            source,
            "    if retry_profile_contention(contended, untouched, retrying) {",
            "    if retry_profile_contention(contended, untouched, false) {",
        ),
        Path("crates/astrid-uplink/src/native/transport_identity.rs"),
    )
    yield (
        "sync frame encoder receives a different queued event sequence",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "    let bytes = match crate::native_frame_segments::encode_wire_frame(&selected, project, encode) {",
            "    let mut selected = selected;\n"
            "    selected.sequence ^= 1;\n"
            "    let bytes = match crate::native_frame_segments::encode_wire_frame(&selected, project, encode) {",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync frame completion loses the checked reply length",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "    let (prefix, body) = crate::native_frame_segments::prepare_wire_body(bytes.as_slice())?;",
            "    let (prefix, body) = crate::native_frame_segments::prepare_wire_body(&[])?;",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync frame completion loses the successful guarded flush",
        Path("verification/hosted_mount_reply_delivery.rs"),
        lambda source: replace_once(
            source,
            "    ensures out matches Some(index) ==> flush_completed(polls@, index as int),",
            "    ensures true,",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "dequeued sync reply can poll without rechecking the current principal binding",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "        || !crate::native_transport_identity::allows(captured, current, event.recipient.1.as_ref(), require_uid)\n",
            "",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "a later sync queue arrival can advance the selected reply as if dequeued",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "            assert(queue.contents()[remaining as int] == pending[remaining as int]);",
            "            assert(queue.contents()[remaining as int] == pending[remaining as int]);\n            remaining = remaining.saturating_sub(1);",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync publication replaces the kernel origin classification",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "payload, principal, device, registration, source, false),",
            "payload, principal, device, registration, source, true),",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync dequeue wrapping changes the admitted event sequence",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "        { frame },\n    );\n    match selected",
            "        { let mut frame = frame; frame.sequence ^= 1; frame },\n    );\n    match selected",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync FIFO proof loses the exact event appended by enqueue",
        Path("crates/astrid-uplink/src/native/delivery_queue.rs"),
        lambda source: replace_once(
            source, "            accepted ==> final(self).contents() == old(self).contents().push((event, bytes)),",
            "            accepted ==> final(self).contents().len() == old(self).contents().len() + 1,",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "native wire payload discards the existing JSON value",
        Path("crates/astrid-uplink/src/frame_segments.rs"),
        lambda source: replace_once(
            source,
            "        Some(value) => Ok(preserve(value)),",
            "        Some(_) => fallback(),",
        ),
        Path("crates/astrid-uplink/src/frame_segments.rs"),
    )
    yield (
        "sync client success loses the worker outcome in codec refinement",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "            ==> decoded == body && decoded_topic@ == published.body.0@",
            "            ==> decoded_topic@ == published.body.0@",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync dispatch passes a different completion to the client reader",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "        ensures written == result\n    { result };",
            "        ensures written == result\n    { None };",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync client handoff loses the writer receipt",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "    (result, Ghost(completed))",
            "    (result, Ghost(None))",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync client accepts a frame with bytes outside the guarded write",
        Path("verification/hosted_mount_restart_wire.rs"),
        lambda source: replace_once(
            source,
            "    if consumed != frame.len() || body != written.0.as_slice() { return None; }",
            "    if consumed != frame.len() { return None; }",
        ),
        Path("verification/hosted_mount_restart_wire.rs"),
    )
    yield (
        "sync client accepts a frame without evidence of a completed guarded flush",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "            && flush_completed(flushes@, flushed as int),\n    ensures out",
            ",\n    ensures out",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync writer receipt replaces the written frame header",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "    Some((bytes, used, flushed, prefix))",
            "    Some((bytes, used, flushed, [0; 4]))",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync client correlation uses another request ID",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            '        (written.0, written.1, written.2), frame, limit, chunks, "astrid.v1.admin.response.storage.mount.sync", expected_id, decode,',
            '        (written.0, written.1, written.2), frame, limit, chunks, "astrid.v1.admin.response.storage.mount.sync", "other-request", decode,',
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "admin compatibility decoder unwraps an untagged value",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda source: replace_once(
            source,
            "    if has_type(payload) { inner(payload) } else { None }",
            "    inner(payload)",
        ),
        Path("crates/astrid-uplink/src/admin_reply.rs"),
    )
    yield (
        "admin frame projection bypasses the parsed topic check",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda source: replace_once(
            source,
            "    (actual, matching_payload(expected, actual, payload))",
            "    (actual, payload)",
        ),
        Path("crates/astrid-uplink/src/admin_reply.rs"),
    )
    yield (
        "shared admin decoder releases a mismatched reply",
        Path("crates/astrid-uplink/src/admin_reply.rs"),
        lambda source: replace_once(
            source,
            "        let out = Ok(Err(id));",
            "        let out = Ok(Ok(body));",
        ),
        Path("crates/astrid-uplink/src/admin_reply.rs"),
    )
    yield (
        "sync client uses a different ID than the published payload",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "read_sync_writer_result(write, wire, chunks, read_limit, expected_id, decode, writes, flushes)",
            'read_sync_writer_result(write, wire, chunks, read_limit, "other-request", decode, writes, flushes)',
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync client selection accepts a different response topic",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            '        (written.0, written.1, written.2), frame, limit, chunks, "astrid.v1.admin.response.storage.mount.sync", expected_id, decode,',
            '        (written.0, written.1, written.2), frame, limit, chunks, "astrid.v1.admin.response.storage.mount.status", expected_id, decode,',
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync wire projection loses the queued event source",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "            &event.body.0, payload, event.body.5,\n"
            "            Some(&event.body.2), event.recipient.0,\n"
            "        );",
            "            &event.body.0, payload, 0,\n"
            "            Some(&event.body.2), event.recipient.0,\n"
            "        );",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync delivery substitutes an event at the observer handoff",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "    let Some(observed) = crate::bus_publication::matching_event(published, admit_to_registry)\n"
            "        else {\n"
            "            assert(admit_to_registry.ensures((&published,), false));\n"
            "            return (None, Ghost(None), Ghost((false, false)));\n"
            "        };",
            "    let Some(mut observed) = crate::bus_publication::matching_event(published, admit_to_registry)\n"
            "        else {\n"
            "            assert(admit_to_registry.ensures((&published,), false));\n"
            "            return (None, Ghost(None), Ghost((false, false)));\n"
            "        };\n"
            "    observed.sequence ^= 1;",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync delivery loses the codec guarantee for the decoded body",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "            ==> reply == request.2,",
            "            ==> true,",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "native observer refusal removes an unrelated FIFO entry",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "            return (None, Ghost(None), Ghost((false, false)));",
            "            let _ = queue.receive();\n"
            "            return (None, Ghost(None), Ghost((false, false)));",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "native recipient refusal removes an unrelated FIFO entry",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "    let Some(event) = sync_egress::prepare_admitted_sync_queue_event(event, client)\n"
            "        else { return (None, Ghost(false)); };",
            "    let Some(event) = sync_egress::prepare_admitted_sync_queue_event(event, client)\n"
            "        else {\n"
            "            let _ = queue.receive();\n"
            "            return (None, Ghost(false));\n"
            "        };",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "native registry routes a mount response after losing its registration",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "let registry = if registry_live { Some(()) } else { None };",
            "let registry = Some(());",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync FIFO delivery substitutes a different event before encoding",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "    let result = complete_dequeued_sync_reply(\n",
            "    let mut dequeued = dequeued;\n"
            "    dequeued.sequence ^= 1;\n"
            "    let result = complete_dequeued_sync_reply(\n",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "native sync queue substitutes the socket registration for the observed reply registration",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "        registration: candidate.body.4,",
            "        registration: client.registration,",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "native sync queue ignores the observed recipient address",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "            crate::native_recipient::admits(\n"
            "                &target, client, true, false, crate::native_recipient::FrameKind::Ordinary,\n"
            "            )",
            "            true",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "native queue preparation rewrites the authenticated mount reply",
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
        lambda source: replace_once(
            source,
            "    let queued = if preserved { event } else { rewrite(event) };",
            "    let queued = rewrite(event);",
        ),
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
    )
    yield (
        "native observer routes a reply without the publisher selection",
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
        lambda source: replace_once(
            source,
            "    let selected = select_observed_mount_reply(event, topic_of, provenance)?;",
            "    let selected = event;",
        ),
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
    )
    yield (
        "native observer ignores the routing topic projected from the event",
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
        lambda source: replace_once(
            source,
            "    let selected = select_mount_reply(event, topic, provenance);",
            "    let selected = select_mount_reply(event, None, provenance);",
        ),
        Path("crates/astrid-uplink/src/native/topic_policy.rs"),
    )
    yield (
        "native sync selection ignores the observed reply topic",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            '    if topic != "astrid.v1.admin.response.storage.mount.sync" {\n'
            "        return None;\n"
            "    }\n",
            "",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "native sync selection ignores the requesting connection owner",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "mount_reply_owner(topic, selected.recipient.0, connection_owner)",
            "mount_reply_owner(topic, Some(connection_owner), connection_owner)",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync publication stamps the wrong mount response topic",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            '            body: ("astrid.v1.admin.response.storage.mount.sync".to_owned(), payload, principal, device, registration, source, false),',
            '            body: ("astrid.v1.admin.response.storage.mount.status".to_owned(), payload, principal, device, registration, source, false),',
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync observer delivery uses a different publication receipt",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "notify.ensures((&published, bus, receipt), ()), observe.requires((&published, bus, receipt)),",
            "observe.requires((&published, bus, receipt)),",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync bus notification substitutes a different event sequence",
        Path("verification/hosted_mount_sync_egress.rs"),
        lambda source: replace_once(
            source,
            "            crate::hosted_mount_revoke_reply::notify_permanent_mount_observer(\n                &event, selected_bus,",
            "            let mut event = event;\n"
            "            event.sequence ^= 1;\n"
            "            crate::hosted_mount_revoke_reply::notify_permanent_mount_observer(\n                &event, selected_bus,",
        ),
        Path("verification/hosted_mount_sync_egress.rs"),
    )
    yield (
        "sync publication loses the payload sent to the admitted bus",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source,
            "            && event.body == offered.body && event.recipient == offered.recipient",
            "            && event.recipient == offered.recipient",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync bus handoff loses the exact queued recipient",
        Path("verification/hosted_mount_revoke_reply.rs"),
        lambda source: replace_once(
            source,
            "                && event.body == offered.body && event.recipient == offered.recipient",
            "                && event.body == offered.body",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "mount sync event loses the captured recipient owner",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source, "            { make(recipient, value) },",
            "            { make((None, recipient.1), value) },",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "sync serialization loses provenance of the offered payload",
        Path("crates/astrid-kernel/src/kernel_router/response/serialization.rs"),
        lambda source: replace_once(
            source, "        sent ==> exists|payload: Payload| #[trigger] encode.ensures((envelope,), Ok(payload))\n            && #[trigger] publish.ensures((payload,), ()),",
            "        sent ==> true,",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "mount sync reply loses its original request correlation",
        Path("verification/hosted_mount_sync_worker.rs"),
        lambda source: replace_once(
            source, "    let envelope = crate::admin_request_route::wrap_terminal_reply(request_id, body, None, wrap);",
            "    let envelope = crate::admin_request_route::wrap_terminal_reply(None, body, None, wrap);",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "mount sync accepts a worker receipt for another mount",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda source: replace_once(
            source,
            "    if I::eq(&subject(&value), expected) { Ok(value) } else { Err(mismatch()) }",
            "    let _ = subject(&value);\n    Ok(value)",
        ),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
    )
    yield (
        "mount sync join loses the exact worker receipt",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(
            source, "    ensures match joined {\n        Ok(observed) => result == observed,",
            "    ensures match joined {\n        Ok(_) => true,",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "admitted sync loses the exact submitted worker binding",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(
            source, "        ensures spawn.ensures((self,), handle),",
            "        ensures true,",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
