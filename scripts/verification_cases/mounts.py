"""Implementation mutations for mounts verification."""

from pathlib import Path

from . import mount_callback_defects, mount_durable_recovery, mount_retirement, mount_watermark_projection
from .common import (
    FILESYSTEM_PATH,
    RELATIVE_FILESYSTEM_PATH,
    LEASE_CALLBACK,
    LEASE_REQUESTER,
    LEASE_RESERVATION,
    LEASE_SUBTREE,
    MOUNT,
    STORAGE_FILE,
    STORAGE_HANDLES,
    replace_once,
)


def defects():
    operation = Path("crates/astrid-core/src/storage_filesystem/operation.rs")
    destination = Path("crates/astrid-kernel/src/storage_mount/lease_authority/destination.rs")
    return [
        *mount_durable_recovery.defects(),
        *mount_watermark_projection.defects(),
        *mount_retirement.defects(),
        (
            "mount callback admits a declared frame above its limit",
            LEASE_CALLBACK,
            lambda text: replace_once(
                text, "if u64::from(declared) <= limit as u64", "if true",
            ),
        ),
        (
            "explicit mount revocation reply substitutes a different receipt",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text, "        { Ok(confirmed) },", "        { Ok((0, 0)) },",
            ),
        ),
        (
            "mount retirement loses the missing-entry error",
            Path("verification/hosted_lease_model.rs"),
            lambda text: replace_once(
                text,
                "    id: &K, missing: E, authorize: Authorize,",
                "    id: &K, missing: E, authorize: Authorize, alternate: E,",
            ).replace(
                "        selected, || -> (error: E) ensures error == missing { missing },",
                "        selected, || -> (error: E) ensures error == alternate { alternate },",
                1,
            ),
        ),
        (
            "mount status ignores a mismatched permit",
            LEASE_REQUESTER,
            lambda text: replace_once(
                text, "        Some(admitted) if matches(&admitted, lease) => Some(render(&admitted, lease)),",
                "        Some(admitted) => Some(render(&admitted, lease)),",
            ),
        ),
        (
            "mount worker accepts a retained permit from another lease",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "if matches(&permit, &self.effect) { Some(self.retain(permit)) } else { None }",
                "Some(self.retain(permit))",
            ),
        ),
        (
            "mount sync treats a missing worker permit as a successful flush",
            Path("verification/hosted_runtime_work.rs"),
            lambda text: replace_once(
                text,
                "    crate::worker::Worker::new(guard, lease).run_matching(permit, compare, run)",
                "    Some(Ok(id))",
            ),
        ),
        (
            "mount sync acknowledges success without completing the selected lease",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(text, "            complete(lease);\n", ""),
        ),
        (
            "mount management skips liveness on an authorized entry",
            LEASE_REQUESTER,
            lambda text: replace_once(
                text,
                "        Ok(Some(lease)) if live(&lease) => Ok(lease),",
                "        Ok(Some(lease)) => Ok(lease),",
            ),
        ),
        (
            "fresh boot lookup refuses publication despite both tables being empty",
            Path("verification/hosted_lease_model.rs"),
            lambda text: replace_once(
                text,
                "    Some(selected)",
                "    None",
            ),
        ),
        (
            "fresh mount authority skips checking the live registry",
            LEASE_REQUESTER,
            lambda text: replace_once(
                text,
                "    if pending_empty(&pending) && live_empty(&live) {",
                "    if pending_empty(&pending) {",
            ),
        ),
        (
            "mount lookup discards a live registry entry",
            LEASE_REQUESTER,
            lambda text: replace_once(
                text,
                "        Some(lease) => match authorize(lease) {\n            Ok(allowed) => Ok(Some(allowed)),\n            Err(error) => Err(error),\n        },",
                "        Some(_) => Ok(None),",
            ),
        ),
        (
            "mount rollback contract accepts a substituted listener",
            LEASE_RESERVATION,
            lambda text: replace_once(text,
                "            ==> refused == listener && rollback.requires((listener,)),",
                "            ==> rollback.requires((refused,)),",
            ),
        ),
        (
            "prepared mount reports success when installation refuses",
            LEASE_RESERVATION,
            lambda text: replace_once(
                text,
                "            rollback(handle);\n            Err(rejected)",
                "            rollback(handle);\n            Ok(receipt)",
            ),
        ),
        (
            "mount issuance detaches the token from its digest",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "    (token, digest)\n", "    (token, [0; 32])\n"),
        ),
        (
            "mount credential comparison substitutes the issued digest for the supplied digest",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "    compare(issued, &digest)\n", "    compare(issued, issued)\n"),
        ),
        (
            "mount retirement treats a replaced slot as selected for cleanup",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "    if !observation.select(replaced)? {\n        return Ok(false);\n    }",
                "    if matches!(observation, RegistryObservation::Absent) {\n        return Ok(false);\n    }",
            ),
        ),
        (
            "mount registry observation lets a replacement pass the identity check",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "            Some(_) => Self::Replacement,\n", "            Some(_) => Self::Selected,\n"),
        ),
        (
            "mount shutdown receipt mismatch disappears from the report",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "    crate::mount_shutdown::record_checked_retirement(\n"
                "        &mut failures,\n"
                "        &selected, Ok(received),\n"
                "        |id: &u64| -> (subject: u64) ensures subject == *id { *id },\n"
                "        || -> (error: E) ensures error == mismatch { mismatch },\n"
                "    );\n",
                "",
            ),
        ),
        (
            "mount shutdown accepts retirement of a different lease",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "    if I::eq(&subject(&value), expected) { Ok(value) } else { Err(mismatch()) }\n",
                "    Ok(value)\n",
            ),
        ),
        (
            "mount shutdown omits an observed retirement outcome",
            Path("verification/hosted_mount_shutdown_errors.rs"),
            lambda text: replace_once(text, "        crate::mount_shutdown::record_retirement(&mut failures, result);\n", ""),
        ),
        (
            "storage close success masks a pack failure",
            Path("crates/astrid-storage/src/principal_state/lifecycle/outcome.rs"),
            lambda text: replace_once(
                text,
                "        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),\n",
                "        (Err(_), Ok(())) => Ok(()),\n        (Ok(()), Err(error)) => Err(error),\n",
            ),
        ),
        (
            "failed storage packing hides the close failure",
            Path("crates/astrid-storage/src/principal_state/lifecycle/outcome.rs"),
            lambda text: replace_once(text, "        (Err(pack), Err(close)) => Err(both(pack,close)),\n", "        (Err(pack), Err(_)) => Err(pack),\n"),
        ),
        (
            "shutdown producer receipt is lost before successful storage finalization",
            Path("verification/hosted_shutdown_outcomes.rs"),
            lambda text: replace_once(
                text,
                "        crate::retained_shutdown_outcome::record(&mut pending, error, |previous, _| previous);\n",
                "",
            ),
        ),
        (
            "failed storage handoff discards the earlier shutdown error",
            Path("crates/astrid-storage/src/principal_state/lifecycle/outcome.rs"),
            lambda text: replace_once(text, "        Some(prior) => both(handoff, prior),\n", "        Some(_) => handoff,\n"),
        ),
        (
            "recording a later shutdown failure drops the earlier failure",
            Path("crates/astrid-storage/src/principal_state/lifecycle/outcome.rs"),
            lambda text: replace_once(text, "        Some(previous) => merge(previous, error),\n", "        Some(_) => error,\n"),
        ),
        (
            "successful packing hides a prior shutdown failure",
            Path("crates/astrid-storage/src/principal_state/lifecycle/outcome.rs"),
            lambda text: replace_once(
                text,
                "        (Ok(()), Some(prior)) => Err(earlier(prior)),\n",
                "        (Ok(()), Some(_)) => Ok(()),\n",
            ),
        ),
        (
            "two failing shutdown producers report only the mount error",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "        (Err(first), Err(second)) => Err(both(first, second)),\n",
                "        (Err(first), Err(_)) => Err(first),\n",
            ),
        ),
        (
            "shutdown drops a mount cleanup failure",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "        failures.push(error);\n", ""),
        ),
        (
            "mount shutdown selects the snapshot before lifecycle drains",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "    let Some(drained) = lifecycle.observe_drain() else { return None; };\n    let select =",
                "    let Some(drained) = lifecycle.observe_drain() else {\n        return Some(crate::mount_shutdown::select_and_seal(kernel, snapshot, seal).into_leases());\n    };\n    let select =",
            ),
        ),
        (
            "mount shutdown accepts an unrelated shard count",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "        table_count == mount_shard_count(mount_shards_at(\n"
                "            mount_snapshot_at(initial, published, commits, first), shard_count, shard_of)),",
                "",
            ),
        ),
        (
            "cold management accepts the wrong recovered mount namespace",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    if observed_namespace != namespace || observed_sequence != recovered {",
                "    if observed_sequence != recovered {",
            ),
        ),
        (
            "cold management lookup proceeds after failed mount retirement",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    let receipt = crate::mount_shutdown::MountRevocation::from_retirement(retired)?;",
                "    let receipt = crate::mount_shutdown::MountRevocation::from_retirement(Ok::<u128, String>(id))?;",
            ),
        ),
        (
            "mount receipt discards a retirement failure",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "            Err(error) => Err(error),\n        }\n    }\n\n    pub(crate) fn mount_id",
                "            Err(_) => panic!(\"lost retirement failure\"),\n        }\n    }\n\n    pub(crate) fn mount_id",
            ),
        ),
        (
            "shutdown retirement skips an allocation after selecting it",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "        Some(start(lease))",
                "        *index = index.saturating_add(1);\n        Some(start(lease))",
            ),
        ),
        (
            "keyed shutdown sealing drops the selected allocations",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "    let sealed = prepare_retirement(leases, seal);\n    assert forall",
                "    let sealed = prepare_retirement(Vec::new(), seal);\n    assert forall",
            ),
        ),
        (
            "mount shutdown retains a row from outside the guarded observation interval",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "            &&& first <= row_points[i] <= last",
                "",
            ),
        ),
        (
            "mount shutdown combines registry observations across a mutation",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "        mount_snapshot_prefix_stays_fixed(commits, first, last);",
                "",
            ),
        ),
        (
            "mount shutdown accepts rows without passing the observed issuing identity",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "collected.retain(key, key, id,",
                "collected.retain(key, key, key,",
            ),
        ),
        (
            "mount restart proof skips draining old connections",
            Path("verification/hosted_runtime_work.rs"),
            lambda text: replace_once(
                text,
                "    let (receipt, cleanup) = finish_mount_connections(\n        connections, state, connection_count, peers, revoked_id, revoked, observation, replaced, cleanup, remove,\n    );",
                "    let (receipt, cleanup) = finish_drained_mount(state, peers, revoked_id, revoked, observation, replaced, cleanup, remove);",
            ),
        ),
        (
            "mount retirement acknowledges unconfirmed registry removal",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "    remove(id, lease)?;\n", "    let _ = remove(id, lease);\n"),
        ),
        (
            "mount retirement acknowledges a replacement registry entry",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "            Self::Replacement => Err(replaced),\n        }\n    }", "            Self::Replacement => Ok(false),\n        }\n    }"),
        ),
        (
            "mount publication accepts a reservation in another registry",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "    same_mount && same_registry && same_requester", "    same_mount && same_requester"),
        ),
        (
            "mount publication fabricates success after rejecting installation",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "            rollback(handle);\n            Err(rejected)", "            rollback(handle);\n            Ok(receipt)"),
        ),
        (
            "mount publication rejected by retirement skips listener rollback",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "            rollback(handle);\n", ""),
        ),
        (
            "mount listener starts without inserting the selected lease",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "    insert(&lease);\n", ""),
        ),
        (
            "mount endpoint bind failure skips empty directory cleanup",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "        cleanup(error);\n", ""),
        ),
        (
            "mount publication skips rollback after its manifest fails",
            LEASE_RESERVATION,
            lambda text: replace_once(
                text, "    match write(input) {\n        Ok(manifest) => Ok((listener, manifest)),\n        Err(error) => {\n            rollback(listener);",
                "    match write(input) {\n        Ok(manifest) => Ok((listener, manifest)),\n        Err(error) => {",
            ),
        ),
        (
            "mount resource cleanup ignores a failed manifest unlink",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text, "    removed?;", "    let _ = removed;",
            ),
        ),
        (
            "requester disable can acknowledge failed mount cleanup",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "        cleanup?;\n", ""),
        ),
        (
            "mount receipt proceeds with no connection drain observation",
            Path("verification/hosted_runtime_work.rs"),
            lambda text: replace_once(
                text,
                "    let Some(connection) = connection_gate.observe_drain() else { return None; };\n    connection.acknowledge_matching(callback, true, true, subject)",
                "    Some(callback.acknowledge(subject))",
            ),
        ),
        (
            "mount receipt accepts exit evidence for another listener",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "if listener_matches && endpoint_matches { drain(subject) } else { None }",
                "if listener_matches && endpoint_matches { drain(subject) } else { Some(subject) }",
            ),
        ),
        (
            "Windows mount receipt accepts endpoint evidence for another lease",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "if listener_matches && endpoint_matches { drain(subject) } else { None }",
                "if listener_matches { drain(subject) } else { None }",
            ),
        ),
        (
            "Windows revoke reply accepts a probe for a mount without an authorized registry row",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "    let selected = crate::hosted_mount_retirement_receipts::resolve_explicit_revocation_target(\n"
                "        requested, initial, issued, caller, cross_owner, missing, denied,\n    )?;",
                "    let selected = *probe_lease;",
            ),
        ),
        (
            "Windows restart refusal binds the transport reply to the old listener",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "        listener, reply, version, request, stale_message,",
                "        previous, reply, version, request, stale_message,",
            ),
        ),
        (
            "Windows restart refusal bypasses the replacement reply gate",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "    Ok(crate::hosted_mount_listener::bound_credential_refusal_samples_deadline(\n"
                "        replacement_gate, deadline, within_idle, now,\n"
                "        listener, reply, version, request, stale_message,\n"
                "        |selected: u64, payload: StorageFilesystemReply| -> (out: Option<(u64, StorageFilesystemReply)>)\n"
                "            ensures out == Some((selected, payload)),\n"
                "        { Some((selected, payload)) },\n"
                "        || -> (out: Option<(u64, StorageFilesystemReply)>) ensures out.is_none() { None },\n"
                "    ))",
                "    Ok(Some((listener, reply)))",
            ),
        ),
        (
            "Windows restart credential refusal ignores the request protocol",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "from_request_protocol(protocol)\n    else { return Ok(None); };\n"
                "    windows_probe_trace_refuses_old_credential_after_restart(",
                "from_request_protocol(crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1)\n"
                "    else { return Ok(None); };\n"
                "    windows_probe_trace_refuses_old_credential_after_restart(",
            ),
        ),
        (
            "Windows restart credential refusal targets the previous listener",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "    let Some(refused) = old_lookup else { return Ok(None); };\n"
                "    assert(refused == Err(missing));\n"
                "    Ok(Some(crate::lease_model::replacement_mount_replies_to_old_credential_with_exact_refusal(\n"
                "        request, replacement, operation, replacement, replacement_digest,",
                "    let Some(refused) = old_lookup else { return Ok(None); };\n"
                "    assert(refused == Err(missing));\n"
                "    Ok(Some(crate::lease_model::replacement_mount_replies_to_old_credential_with_exact_refusal(\n"
                "        request, previous, operation, previous, replacement_digest,",
            ),
        ),
        (
            "Windows fresh boot lookup follows a refused revocation",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "    let confirmed = receipt?;\n    Ok(confirmed_mount_id_is_missing_on_fresh_boot(",
                "    let confirmed = match receipt { Ok(confirmed) => confirmed, Err(_) => requested };\n"
                "    Ok(confirmed_mount_id_is_missing_on_fresh_boot(",
            ),
        ),
        (
            "Windows probe-to-reply composition replaces failed cleanup with success",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "String::new(), String::new(), cleanup, String::new(), endpoint, identity,",
                "String::new(), String::new(), Ok(()), String::new(), endpoint, identity,",
            ),
        ),
        (
            "Windows revoke reply accepts a different callback path under the selected lease identity",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "        Ok(witness) if witness.1 == selected.1 => (Ok(()), witness.0),\n"
                "        Ok(_) => (Err(String::new()), 0),",
                "        Ok(witness) => (Ok(()), witness.0),",
            ),
        ),
        (
            "Windows revoke reply substitutes the lease named by the request for the probe lease",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "Ok(witness) if witness.1 == selected.1 => (Ok(()), witness.0),",
                "Ok(witness) if witness.1 == selected.1 => (Ok(()), selected.0),",
            ),
        ),
        (
            "Windows endpoint probe accepts a present-only trace",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(text, "        None => Err(()),\n    };", "        None => Ok(Ok(())),\n    };"),
        ),
        (
            "Windows endpoint probe sequence continues after a terminal error",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "Err(error) => return Some((i, Err(error))),",
                "Err(_) => { i += 1; },",
            ),
        ),
        (
            "Windows endpoint retirement treats a failed worker as absence",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "    crate::mount_retirement::settle_endpoint_probe(observed, lease)",
                "    crate::mount_retirement::settle_endpoint_probe(observed.or(Ok(false)), lease)",
            ),
        ),
        (
            "Windows endpoint retirement treats a timed-out wait as absence",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "assert(timed_out.ensures((elapsed,), error));\n            Err(error)",
                "assert(timed_out.ensures((elapsed,), error));\n            Ok(())",
            ),
        ),
        (
            "Windows endpoint witness disregards the selected probe completion",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "crate::mount_retirement::EndpointAbsent::observe(selected, outcome)?",
                "crate::mount_retirement::EndpointAbsent::observe(selected, Ok(()))?",
            ),
        ),
        (
            "administrative mount receipt substitutes the selected lease for the endpoint witness",
            Path("verification/hosted_shutdown_collection.rs"),
            lambda text: replace_once(
                text,
                "Ok(()) => Ok(endpoint_lease),",
                "Ok(()) => Ok(lease),",
            ),
        ),
        (
            "mount receipt accepts a drain from another gate",
            Path("crates/astrid-kernel/src/runtime_work/state.rs"),
            lambda text: replace_once(text, "if current_matches && first_matches {\n", "if current_matches || first_matches {\n"),
        ),
        (
            "mount shutdown signal precedes admission sealing",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "    connections(lease);\n    signal(lease);", "    signal(lease);\n    connections(lease);"),
        ),
        (
            "mount cleanup discards a non-missing error",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "    let result = if missing { Ok(()) } else { Err(error) };",
                "    let result = Ok::<(), E>(());",
            ),
        ),
        (
            "mount cleanup accepts another listener's exit",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "    if listener_matches && endpoint_matches { drain(subject) } else { None }", "    drain(subject)"),
        ),
        (
            "mount listener notification is accepted as exit",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "        Ok(_) => None,\n        Err(()) => Some(lease),", "        Ok(_) => Some(lease),\n        Err(()) => Some(lease),"),
        ),
        (
            "mount expiry retains the listener for a stale lease",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "    !live(lease)\n", "    live(lease)\n"),
        ),
        (
            "mount listener retries after a terminal accept error",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "        Err(_) => ListenerPoll::Retire,", "        Err(_) => ListenerPoll::Retry,"),
        ),
        (
            "mount retirement leaves connection work undrained",
            Path("verification/hosted_runtime_work.rs"),
            lambda text: replace_once(
                text, "    drain_sealed_mount(connections, connection_count, (), || ());\n", "",
            ),
        ),
        (
            "production mount shutdown skips a snapshot entry",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "        seal(&leases[i]);\n", ""),
        ),
        (
            "orderly shutdown skips sealing the mount gates",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "        lease.0.close();\n",
                "",
            ),
        ),
        (
            "orderly shutdown leaves mount connections undrained",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "        drain_sealed_mount(&mut lease.1, connections, (), || ());\n",
                "",
            ),
        ),
        (
            "mount retirement removes the lease after failed cleanup",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "    cleanup(lease)?;",
                "    let _ = cleanup(lease);",
            ),
        ),
        (
            "mount recovery removes staging that is still catalogued as durable content",
            Path("crates/astrid-storage/src/principal_state/runtime_tree/file_edit/decision.rs"),
            lambda text: replace_once(
                text,
                "    if catalogued { None } else { Some(operand) }",
                "    Some(operand)",
            ),
        ),
        (
            "directory recovery releases a replacement operand for removal",
            Path("crates/astrid-storage/src/principal_state/runtime_tree/file_edit/decision.rs"),
            lambda text: replace_once(
                text,
                "    if matches_record { Some(operand) } else { None }",
                "    Some(operand)",
            ),
        ),
        (
            "rename recovery accepts an unrelated native destination",
            Path("crates/astrid-storage/src/principal_state/runtime_tree/file_edit/rename_decision.rs"),
            lambda text: replace_once(
                text,
                "Some((true, handle)) if target_unchanged => HostMove::Move(handle),",
                "Some((true, handle)) => HostMove::Move(handle),",
            ),
        ),
        (
            "rename recovery acknowledges a host move without invoking it",
            Path("crates/astrid-storage/src/principal_state/runtime_tree/file_edit/rename_decision.rs"),
            lambda text: replace_once(
                text,
                "        Phase::Committed => apply(paths),",
                "        Phase::Committed => Ok(true),",
            ),
        ),
        (
            "system mount recovery clears the intent after an unexpected catalog change",
            Path("crates/astrid-storage/src/principal_state/runtime_tree/file_edit/decision.rs"),
            lambda text: replace_once(
                text,
                "        match self {\n            Self::Unexpected => None,",
                "        match self {\n            Self::Unexpected => Some(false),",
            ),
        ),
        (
            "a system projection edit acknowledges before flushing its receipt",
            Path("crates/astrid-storage/src/principal_state/runtime_tree/edit_receipt.rs"),
            lambda text: replace_once(
                text,
                "Ok(()) => flush(),",
                "Ok(()) => Ok(()),",
            ),
        ),
        (
            "a system projection edit accepts an ancestor of a protected runtime path",
            Path("crates/astrid-storage/src/principal_state/runtime_tree/file_edit/path_policy.rs"),
            lambda text: replace_once(
                text,
                "starts_with_component(path, name) || starts_with_component(name, path)",
                "starts_with_component(path, name)",
            ),
        ),
        (
            "mount sync destination drops successful lease bookkeeping",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "sync_selected(id,&lease,target,backing,flush,complete)",
                "sync_selected(id,&lease,target,backing,flush,|_: &L| ())",
            ),
        ),
        (
            "a mount sync issues a receipt after the backend fails",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(text, "        Err(error) => Err(error),", "        Err(_) => Ok(id),"),
        ),
        (
            "a mount read grant authorizes cross-owner write effects",
            Path("crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"),
            lambda text: replace_once(
                text,
                "        self.full || self.write || (!writes && self.read)\n",
                "        self.full || self.write || self.read\n",
            ),
        ),
        (
            "mount disable acknowledges after the requester changes during drain",
            LEASE_RESERVATION,
            lambda text: replace_once(
                text,
                "&& matches!(Self::for_disable(observed, after), Self::AliasAndCaptured)",
                "&& true",
            ),
        ),
        (
            "mount management accepts a lease without matching requester authority",
            LEASE_REQUESTER,
            lambda text: replace_once(
                text,
                "cross_owner || same_requester(issued, resolve())",
                "cross_owner || { let _ = resolve(); true }",
            ),
        ),
        (
            "a mount failure bypasses expiry on the stale code alone",
            Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
            lambda text: replace_once(
                text,
                'self.code.as_str() == "stale-lease" && self.message.as_str() == stale_message',
                'self.code.as_str() == "stale-lease"',
            ),
        ),
        (
            "a mount callback admits a different operation for the request ID",
            LEASE_CALLBACK,
            lambda text: replace_once(
                text,
                "(id, admit(lease, live, authenticated, writable, operation))",
                "(id, admit(lease, live, authenticated, writable, Operation::Sync))",
            ),
        ),
        (
            "a capsule publication path ignores the component boundary",
            operation,
            lambda text: replace_once(
                text,
                "if path.len() < end || (path.len() > end && path[end] != b'/') {",
                "if path.len() < end {",
            ),
        ),
        (
            "a capsule publication rename ignores the destination",
            operation,
            lambda text: replace_once(
                text,
                "Self::Rename { from, to, .. } => is_publication_path(from.as_str()) || is_publication_path(to.as_str()),",
                "Self::Rename { from, .. } => is_publication_path(from.as_str()),",
            ),
        ),
        (
            "a principal owner-root callback forwards a capsule publication mutation",
            destination,
            lambda text: replace_once(
                text,
                "if operation.mutates_capsule_publication() =>",
                "if false =>",
            ),
        ),
        (
            "a capsule publication callback forwards an invalid path",
            destination,
            lambda text: replace_once(
                text,
                "if !operation.has_canonical_paths() =>",
                "if false =>",
            ),
        ),
        (
            "a capsule publication path validation ignores the rename destination",
            operation,
            lambda text: replace_once(
                text,
                "Self::Rename { from, to, .. } => relative_path::is_canonical(from.as_str().as_bytes())\n                && relative_path::is_canonical(to.as_str().as_bytes()),",
                "Self::Rename { from, .. } => relative_path::is_canonical(from.as_str().as_bytes()),",
            ),
        ),
        (
            "a capsule publication callback forwards a different admitted operation",
            destination,
            lambda text: replace_once(
                text,
                "_ => Backend::Filesystem(self, operation),",
                "_ => Backend::Filesystem(self, Operation::Sync),",
            ),
        ),
        (
            "a content name admits a terminal parent component",
            RELATIVE_FILESYSTEM_PATH,
            lambda text: replace_once(text, "after < path.len() && path[after] != b'/'", "after == path.len() || path[after] != b'/'"),
        ),
        (
            "a content name joins the suffix without a component separator",
            FILESYSTEM_PATH,
            lambda text: replace_once(text, "path.push('/');", "path.push('.');"),
        ),
        (
            "a storage mount omits its supplied root handle",
            STORAGE_HANDLES,
            lambda text: replace_once(text, "table.register(key, root);", "let _ = (key, root);"),
        ),
        (
            "directory registration discards the resolved subdirectory",
            STORAGE_HANDLES,
            lambda text: replace_once(text, "self.entries.insert(key, directory);", "let _ = directory;"),
        ),
        (
            "storage registration reports a collision as successful",
            STORAGE_HANDLES,
            lambda text: replace_once(text, "Entry::Occupied(_) => false", "Entry::Occupied(_) => true"),
        ),
        (
            "storage lookup suppresses a live binding",
            STORAGE_HANDLES,
            lambda text: replace_once(text, "self.entries.get(key)", "None"),
        ),
        (
            "storage retirement leaves the handle usable",
            STORAGE_HANDLES,
            lambda text: replace_once(text, "self.entries.remove(key)", "None"),
        ),
        (
            "a storage read exposes bytes before the open cursor",
            STORAGE_FILE,
            lambda text: replace_once(text, "as_slice().split_at(self.offset)", "as_slice().split_at(0)"),
        ),
        (
            "a buffered storage write discards the supplied content",
            STORAGE_FILE,
            lambda text: replace_once(text, "destination.copy_from_slice(content);", "let _ = destination;"),
        ),
        (
            "a dirty storage handle publishes without write authority",
            STORAGE_FILE,
            lambda text: replace_once(text, "if self.writable && self.dirty { Some", "if self.dirty { Some"),
        ),
        (
            "a buffered storage write ignores its open offset",
            STORAGE_FILE,
            lambda text: replace_once(text, "Some(end) => WriteRange::End(end)", "Some(end) => WriteRange::End(length)"),
        ),
        (
            "logical home gate selects a workspace destination",
            MOUNT,
            lambda text: replace_once(text, '("home://", VfsTarget::Home)', '("home://", VfsTarget::Workspace)'),
        ),
        (
            "logical capability gate omits the destination suffix",
            MOUNT,
            lambda text: replace_once(text, "gate.push_str(relative);", 'gate.push_str("");'),
        ),
        (
            "logical storage operation drops the admitted relative path",
            MOUNT,
            lambda text: replace_once(text, "(gate, relative, target)", '(gate, "", target)'),
        ),
        (
            "missing invocation workspace falls back to the runtime despite required binding",
            MOUNT,
            lambda text: replace_once(text, "if requires_binding { invocation }", "if requires_binding { runtime }"),
        ),
        (
            "restart retains a published native lease",
            Path("verification/hosted_lease_model.rs"),
            lambda text: replace_once(text, "| Event::Revoke | Event::Restart => Phase::Closed", "| Event::Revoke => Phase::Closed"),
        ),
        (
            "late publication reopens a retired lease identity",
            Path("verification/hosted_lease_model.rs"),
            lambda text: replace_once(text, "Event::Publish if phase == Phase::Preparing => Phase::Published", "Event::Publish => Phase::Published"),
        ),
        (
            "retiring a requester keeps its preparation open",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "if affected { *self = Self::Closed; }", "if !affected { *self = Self::Closed; }"),
        ),
        (
            "one reservation allows repeated callback listener publication",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "        *self = Self::Closed;\n        admitted", "        admitted"),
        ),
        (
            "retired preparation grants publication",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "let admitted = matches!(self, Self::Preparing(_));", "let admitted = true;"),
        ),
        (
            "mismatched native mount scope claims the reservation",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "matches_scope && self.claim_publication()", "self.claim_publication()"),
        ),
        (
            "profile-only retirement closes unrelated management requesters",
            LEASE_RESERVATION,
            lambda text: replace_once(text, "Self::Management(name) => name == alias\n                && (matches!(scope, RequesterRetirement::AliasAndCaptured) || uid.is_none()),", "Self::Management(name) => true,"),
        ),
        (
            "native mount recognizes home as the shared subtree",
            LEASE_SUBTREE,
            lambda text: replace_once(text, 'if prefix == "home" { Some(Self::PrincipalHome) }', 'if prefix == "home" { Some(Self::FleetShared) }'),
        ),
        (
            "fleet subtree reports the principal home prefix",
            LEASE_SUBTREE,
            lambda text: replace_once(text, 'Self::FleetShared => "shared" }', 'Self::FleetShared => "home" }'),
        ),
        (
            "native mount drops the owner of an admitted home",
            LEASE_SUBTREE,
            lambda text: replace_once(text, "\n        match (self, owner) {\n            (Self::PrincipalHome, Owner::Principal(uid)) => Some(BoundSubtree::PrincipalHome(uid)),", "\n        match (self, owner) {\n            (Self::PrincipalHome, Owner::Principal(_)) => None,"),
        ),
        (
            "live native mount can skip the credential comparison",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "live && credential_matches()", "live || credential_matches()"),
        ),
        (
            "native mount wire rename is classified as a read",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "| Operation::Rename { .. } => OperationClass::Write,\n        Operation::Sync", "=> OperationClass::Write,\n        Operation::Rename { .. } => OperationClass::Read,\n        Operation::Sync"),
        ),
        (
            "callback ticket downgrades a write to a read before execution",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "destinations.backing, operation, self.class)", "destinations.backing, operation, OperationClass::Read)"),
        ),
        (
            "false assertion in the lease closure consumer",
            Path("verification/hosted_lease_model.rs"),
            lambda source: replace_once(source, "proof { no_admission_after_close(events, closed, count); }",
                "proof { assert(false); no_admission_after_close(events, closed, count); }"),
        ),
        (
            "trace closure no longer establishes the runtime phase for dispatch",
            Path("verification/hosted_lease_model.rs"),
            lambda source: replace_once(source, "self.phase() == after(events, count),", "true,"),
        ),
        (
            "published authenticated callback loses its authorized effect",
            Path("verification/hosted_lease_model.rs"),
            lambda text: replace_once(
                text,
                "match self.callback(self.issued.bind(lease_id), clock, authenticated, writable, operation) {\n"
                "            Admission::Accepted(ticket) => Some(ticket.into_effect()),",
                "match self.callback(self.issued.bind(lease_id), clock, authenticated, writable, operation) {\n"
                "            Admission::Accepted(_) => None,",
            ),
        ),
        (
            "system reads select the host administration projection",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/destination.rs"),
            lambda source: replace_once(source, "(Self::OwnerRoot(Owner::System), OperationClass::Write) =>", "(Self::OwnerRoot(Owner::System), _) =>"),
        ),
        (
            "workspace writes select the host administration projection",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/destination.rs"),
            lambda source: replace_once(source, "(Self::OwnerRoot(Owner::System), OperationClass::Write) =>", "(_, OperationClass::Write) =>"),
        ),
        (
            "mount read ignores the available extent",
            LEASE_CALLBACK,
            lambda source: replace_once(
                source,
                "    let available = file_length.saturating_sub(offset);\n"
                "    if requested <= available { requested } else { available }",
                "    requested",
            ),
        ),
        (
            "mount read substitutes a different offset",
            LEASE_CALLBACK,
            lambda source: replace_once(
                source,
                "    read(path, offset, length)",
                "    read(path, 0, length)",
            ),
        ),
        (
            "mount range write may shrink the retained file extent",
            LEASE_CALLBACK,
            lambda source: replace_once(
                source,
                "    let length = if end > old { end } else { old };",
                "    let length = end;",
            ),
        ),
        (
            "mount replacement stream starts a patch at the wrong byte",
            LEASE_CALLBACK,
            lambda source: replace_once(
                source,
                "ReplacementSpan::Patch((at - offset) as usize, count as usize)",
                "ReplacementSpan::Patch(0, count as usize)",
            ),
        ),
        (
            "mount replacement copies the wrong patch slice",
            LEASE_CALLBACK,
            lambda source: replace_once(
                source,
                "let selected = vstd::slice::slice_subrange(data, start, end);",
                "let selected = vstd::slice::slice_subrange(data, 0, count);",
            ),
        ),
        (
            "mount replacement admits a gap above the byte budget",
            LEASE_CALLBACK,
            lambda source: replace_once(source, "        gap <= budget", "        gap >= budget"),
        ),
        (
            "catalog publication accepts a different present file identity",
            Path("crates/astrid-storage/src/storage_model/root_state.rs"),
            lambda source: replace_once(
                source,
                "        same_entry(expected, observed)",
                "        expected.is_some() == observed.is_some()",
            ),
        ),
        *mount_callback_defects.defects(),
    ]
