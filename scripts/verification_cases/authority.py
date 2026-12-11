"""Implementation mutations for authority verification."""

from pathlib import Path

from .common import (
    AUTHORITY,
    MODEL,
    edit_function,
    replace_once,
)


def defects():
    storage = "recovery_observes_acknowledged_markers"
    sleep = Path("crates/astrid-capsule/src/engine/wasm/host/sys/sleep_admission.rs")
    return [
        (
            "restart accepts an attachment under a shared propagation parent",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    !duplicate_child && !self_parent && parent_shared == Some(false) && !duplicate_parent\n}", "    !duplicate_child && !self_parent && !duplicate_parent\n}"),
        ),
        (
            "restart removes a recorded Unix mountpoint without fresh mount evidence",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "let checked = check();", "let checked = Ok(());"),
        ),
        (
            "restart moves a projection without a preceding clear mount snapshot",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "let before_result = before();", "let before_result = Ok(());"),
        ),
        (
            "restart acknowledges relocation without a fresh mount snapshot",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    after()\n}", "    Ok(())\n}"),
        ),
        (
            "restart accepts a descriptor for the wrong Linux mount ID",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "let matches = observed.get() == id.get();", "let matches = true;"),
        ),
        (
            "restart classifies an unowned descendant mount as owned",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    !in_subtree || exact_owner\n}", "    true\n}"),
        ),
        (
            "restart deletes recovery records without observing root absence",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "let observed = observe_absence();", "let observed = Ok(true);"),
        ),
        (
            "restart deletes recovery records without a successful root fence",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "let synced = fence();", "let synced = Ok(());"),
        ),
        (
            "restart deletes its drain checkpoint without a successful intent fence",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "let intent_sync_result = fence_intent();", "let intent_sync_result = Ok(());"),
        ),
        (
            "restart treats a checkpoint without intent as authority to remove a present root",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "(true, false) => ReclaimRootAction::Preserve,", "(true, false) => ReclaimRootAction::RemoveRecordedRoot,"),
        ),
        (
            "restart records mountpoint removal with unexpected retained files",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    exact_inventory\n}", "    true\n}"),
        ),
        (
            "restart reclaims workspace with the owner directory identity",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "[(workspace.0, Some(workspace.1)), (owner.0, Some(owner.1)), shared]", "[(workspace.0, Some(owner.1)), (owner.0, Some(workspace.1)), shared]"),
        ),
        (
            "restart skips the durability fence for a moved projection",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text,
                "    let synced = fence(target);\n"
                "    assert(fence.ensures((target,), synced));\n"
                "    synced?;\n",
                ""),
        ),
        (
            "restart accepts a move using only the observation before the fence",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    if second? {", "    if true {"),
        ),
        (
            "restart prepares reclaim of a projection with unexpected entries",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    gone && empty && inventory\n}", "    gone && empty\n}"),
        ),
        (
            "restart treats a nonempty Fleet mountpoint as empty",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "workspace && owner && shared.unwrap_or(true)", "workspace && owner"),
        ),
        (
            "restart ignores the missing Fleet provider observation",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "        && (!has_shared || provider_instance_is_gone(shared))\n", ""),
        ),
        (
            "restart accepts a projection source obscured by a stacked mount",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "if another_row {\n        return false;\n    }", ""),
        ),
        (
            "restart accepts a receipt belonging to a different provider role",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "\n    receipt.version == PROVIDER_RECEIPT_VERSION && expected_role == Some(receipt.role)", "\n    receipt.version == PROVIDER_RECEIPT_VERSION"),
        ),
        (
            "restart attributes a replacement process exit to the recorded daemon",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "Some(start) if start == expected && exited => ProcessObservation::ExitedInstance,", "Some(_) if exited => ProcessObservation::ExitedInstance,"),
        ),
        (
            "restart treats missing identity as daemon absence without kernel evidence",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "None => ProcessObservation::Unavailable,", "None => ProcessObservation::AbsentAtObservation,"),
        ),
        (
            "restart opens a record whose leaf is mounted",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "if root_absent && record_absent { Some(read(root)) } else { None }", "if root_absent { Some(read(root)) } else { None }"),
        ),
        (
            "restart probes a mounted or unobserved projection subtree",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    subtree_mounted == Some(false) && workspace_absent && owner_absent && shared_absent.unwrap_or(true)", "    workspace_absent && owner_absent && shared_absent.unwrap_or(true)"),
        ),
        (
            "restart directory probe ignores the Fleet shared mount",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, " && shared_absent.unwrap_or(true)", ""),
        ),
        (
            "mountpoint lookup failure reports the original directory",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "None => MountpointObservation::Unavailable,", "None => MountpointObservation::RecordedDirectory,"),
        ),
        (
            "restart record swaps workspace and owner directory identities",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "    (workspace, owner, shared)\n}", "    (owner, workspace, shared)\n}"),
        ),
        (
            "restart directory recheck accepts a mismatched record",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "if record_matches { confirm(held_identity) } else { Ok(false) }", "if record_matches { confirm(held_identity) } else { Ok(true) }"),
        ),
        (
            "retained launch record accepts a replacement native directory",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "&& recorded_directory_matches\n}", "\n}"),
        ),
        (
            "restart lookup failure is treated as an observed replacement",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "None => ProcessObservation::Unavailable,", "None => ProcessObservation::DifferentInstance,"),
        ),
        (
            "retained launch record accepts a different projection root",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda text: replace_once(text, "version == RECORD_VERSION && projection == root_projection && parent_pid > 1 && valid_start_identity\n        && recorded_directory_matches\n}", "version == RECORD_VERSION && parent_pid > 1 && valid_start_identity\n        && recorded_directory_matches\n}"),
        ),
        (
            "provider readiness accepts a different mount",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/ready_identity.rs"),
            lambda text: replace_once(text, "&& mount == expected_mount && control_path_matches\n}", "&& control_path_matches\n}"),
        ),
        (
            "provider startup invokes the operation with a stale parent",
            Path("crates/astrid-core/src/storage_filesystem/parent_lifetime.rs"),
            lambda text: replace_once(text, "if parent_current { Some(start()) } else { None }", "Some(start())"),
        ),
        (
            "provider continues after a failed callback probe",
            Path("crates/astrid-core/src/storage_filesystem/parent_lifetime.rs"),
            lambda text: replace_once(text, "    parent_current && callback_healthy", "    parent_current"),
        ),
        (
            "provider accepts a reused parent PID with a different start identity",
            Path("crates/astrid-core/src/storage_filesystem/parent_lifetime.rs"),
            lambda text: replace_once(text, "=> expected == observed,", "=> true,"),
        ),
        (
            "projection root cleanup loses the exact root operand",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
            lambda text: replace_once(text, "ensures remove.ensures((previous.root(),), result),\n{", "ensures true,\n{"),
        ),
        (
            "projection unmount accepts a still-mounted path at the deadline",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
            lambda text: replace_once(text, "else if deadline_elapsed { UnmountPoll::Expired }", "else if deadline_elapsed { UnmountPoll::Complete }"),
        ),
        (
            "projection snapshot omits a resolved owner lease",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "if let Some(lease) = owner { snapshot.push(lease); }", ""),
        ),
        (
            "process projection revocation drops the issued shared lease",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "[Some(branch), owner, shared]", "[Some(branch), owner, None]"),
        ),
        (
            "provider STOP acknowledgement bypasses child reap",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/stop_confirmation.rs"),
            lambda text: replace_once(text, "if !reaped { Confirmation::Rejected }", "if !reaped && !acknowledged { Confirmation::Rejected }"),
        ),
        (
            "process projection cleanup proceeds without confirmed unmount",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
            lambda text: replace_once(text, "if workspace.is_ok() && owner.is_ok() && shared_detached && previous.shared_issued == shared.is_some()", "if true"),
        ),
        (
            "process projection cleanup removes a different cached projection",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"),
            lambda text: replace_once(text, "    cleanup_ok && matches_cache", "    cleanup_ok"),
        ),
        (
            "Wasm teardown resets channels but skips its owned process sweep",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text, "    let stopped = shutdown(processes);\n    (Some(stopped), reset(channels))", "    (None, reset(channels))"),
        ),
        (
            "Wasm teardown finalizes while process services still own runtime state",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text, "if workers.is_empty() && services.is_empty()", "if workers.is_empty()"),
        ),
        (
            "persistent monitor wait may use a different registry",
            Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/cleanup.rs"),
            lambda text: replace_once(text,
                "wait.ensures((registry,),out),",
                "exists|other:I| #[trigger] wait.ensures((other,),out),"),
            Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/cleanup.rs"),
        ),
        (
            "Wasm unload retry may ignore remaining run workers",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text,
                "let retry = after_workers_join(workers,services,",
                "let retry = after_workers_join(&[] as &[u64],services,"),
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
        ),
        (
            "Wasm teardown reset can use different readiness channels",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text,
                "reset.ensures((channels,), out.1),",
                "exists|other:C| #[trigger] reset.ensures((other,), out.1),"),
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
        ),
        (
            "Wasm teardown may finalize with a live service after releasing a worker",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text,
                "after_workers_join(workers.as_slice(),services,",
                "after_workers_join(workers.as_slice(),&[] as &[u64],"),
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
        ),
        (
            "Wasm teardown drops a worker before its join completes",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text, "if completed { workers.pop() } else { None }", "workers.pop()"),
        ),
        (
            "a cancelled Wasm worker polls its guest",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text, "if cancelled { None } else { Some(poll(operand)) }", "Some(poll(operand))"),
        ),
        (
            "a pending activation sample can start a prepared Wasm worker",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text,
                "else { ActivationSample::Wait }",
                "else { ActivationSample::Published }"),
        ),
        (
            "a cancelled Wasm worker passes activation admission",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text, "same_generation(channel, store) && activated && !cancelled", "same_generation(channel, store) && activated"),
        ),
        (
            "an unready capsule candidate can reach registry publication",
            Path("crates/astrid-kernel/src/capsule_candidate/ownership.rs"),
            lambda text: replace_once(text, "    if !matches!(readiness, Readiness::Ready) {\n        return Ok(None);\n    }\n", ""),
        ),
        (
            "restart publication can substitute the drained generation for the reservation",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "Some(publish(current, reserved))",
                "Some(publish(current, current))"),
        ),
        (
            "restart invocation treats a retired tracker as untracked",
            Path("crates/astrid-capsule/src/engine/wasm/invocation_owner/admission.rs"),
            lambda text: replace_once(text,
                "Some(tracker) => Some(Some(begin(tracker, principal)?)),",
                "Some(tracker) => Some(begin(tracker, principal)),"),
        ),
        (
            "callerless restart invocation can substitute the default principal for its owner",
            Path("crates/astrid-capsule/src/engine/wasm/invocation_owner/admission.rs"),
            lambda text: replace_once(text,
                "        None => owner,",
                "        None => None,"),
        ),
        (
            "restart notification can substitute another installed handle",
            Path("crates/astrid-kernel/src/capsule_restart/route_handoff.rs"),
            lambda text: replace_once(text,
                "ensures notify.ensures((installed,), out),",
                "ensures exists|other: &N| #[trigger] notify.ensures((other,), out),"),
            Path("verification/hosted_event_frame.rs"),
        ),
        (
            "install release can carry another package into publication",
            Path("crates/astrid-kernel/src/kernel_router/install/env_edit.rs"),
            lambda text: replace_once(text,
                "ensures if !required || authorized { publish.ensures((route,), out) }",
                "ensures if !required || authorized { exists|other: A| #[trigger] publish.ensures((other,), out) }"),
            Path("verification/hosted_install_admission.rs"),
        ),
        (
            "install route publication skips its environment release check",
            Path("crates/astrid-kernel/src/kernel_router/install/env_edit.rs"),
            lambda text: replace_once(text,
                "if route_release_allowed(required, authorized) { publish(route) }",
                "if true { publish(route) }"),
        ),
        (
            "restart admits install publication after failed release",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "    result?;\n    Ok(Some(route))",
                "    Ok(Some(route))"),
        ),
        (
            "restart environment preparation can substitute the install route",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "out matches Some(value) ==> prepare.ensures((input, &self.binding().0), value),",
                "out matches Some(value) ==> exists|other: A| #[trigger] prepare.ensures((other, &self.binding().0), value),"),
            Path("verification/hosted_event_frame.rs"),
        ),
        (
            "restart selects pending viewers from the completed viewer list",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "let pending = pending_viewers(attached, finished);",
                "let pending = pending_viewers(attached, attached);"),
        ),
        (
            "restart can enumerate viewers of a different quiesced generation",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "ensures *selected == self.generation(),",
                "ensures true,"),
            Path("verification/hosted_runtime_residency.rs"),
        ),
        (
            "restart accepts a timed-out whole runtime as quiesced",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "        observation?;\n        Ok(Self { generation })",
                "        Ok(Self { generation })"),
        ),
        (
            "restart retry cancels a different pending viewer",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "        cancel(runtime, viewer);",
                "        cancel(runtime, pending[0]);"),
        ),
        (
            "restart records a timed-out viewer as drained",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "    observed?;\n    drained.push(viewer);",
                "    drained.push(viewer);\n    observed?;"),
        ),
        (
            "restart retirement skips cancellation for an attached viewer",
            Path("crates/astrid-kernel/src/capsule_restart/drained_generation.rs"),
            lambda text: replace_once(text,
                "cancel_view(&runtime, &viewers[index]);",
                "cancel_view(&runtime, &viewers[0]);"),
        ),
        (
            "replacement quiescence skips a Store-owning worker",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text,
                "if !finished(&workers[index]) {",
                "if !finished(&workers[0]) {"),
        ),
        (
            "pool retirement detaches the replacement queue instead of its Stores",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text,
                "    std::mem::swap(queue, &mut replacement);",
                "    let _ = &mut replacement;"),
        ),
        (
            "pool retirement releases Stores while its evictor is pending",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text,
                "Some(task) if !finished(task) => None,",
                "Some(task) if finished(task) => None,"),
        ),
        (
            "cancelled Store pool retirement clears the retained pool",
            Path("crates/astrid-capsule/src/engine/wasm/worker_join.rs"),
            lambda text: replace_once(text,
                "if retired { *pool = None; }",
                "*pool = None;"),
        ),
        (
            "durable object read can substitute the capture state",
            Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
            lambda text: replace_once(text,
                "&& #[trigger] read.ensures((after, snapshot), out),",
                "&& exists|unrelated: State| #[trigger] read.ensures((unrelated, snapshot), out),"),
            Path("verification/hosted_batch_slots.rs"),
        ),
        (
            "a cold snapshot can publish a projection for another head",
            Path("crates/astrid-storage/src/kv/tree/memo_projection.rs"),
            lambda text: replace_once(text,
                "    if !p.matches(id) {",
                "    if false {"),
        ),
        (
            "snapshot operation can use a context from a different header",
            Path("crates/astrid-storage/src/kv/tree/root_capture.rs"),
            lambda text: replace_once(text,
                "ensures exists|selected: C| #[trigger] context.ensures((header,), selected)",
                "ensures exists|selected: C, other: &H| #[trigger] context.ensures((other,), selected)"),
            Path("verification/hosted_identity_dispatch.rs"),
        ),
        (
            "restart reports a failed cleanup task as clean",
            Path("crates/astrid-kernel/src/capsule_restart/cleanup_outcome.rs"),
            lambda text: replace_once(text,
                "Some(Err(error)) => CleanupOutcome::Failed(decode(error)),",
                "Some(Err(_)) => CleanupOutcome::Clean,"),
        ),
        (
            "retired cleanup can submit a different work admission",
            Path("crates/astrid-kernel/src/capsule_retirement/custody.rs"),
            lambda text: replace_once(text,
                "ensures spawn.ensures((retired, work, device, task), handle),",
                "ensures exists|other: W| #[trigger] spawn.ensures((retired, other, device, task), handle),"),
            Path("verification/hosted_shutdown_outcomes.rs"),
        ),
        (
            "replacement publication accepts readiness before activation",
            Path("crates/astrid-kernel/src/capsule_candidate/ownership.rs"),
            lambda text: replace_once(text,
                "let admitted = ready && matches!(self, Self::Activated);",
                "let admitted = ready;"),
        ),
        (
            "startup consumes readiness from a different runtime generation",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text, "if same_generation(current, self.generation) { Some(&self.receiver) } else { None }", "Some(&self.receiver)"),
        ),
        (
            "guest readiness accepts a different runtime generation",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text, "if matches { Some(send(&self.sender)) } else { None }", "Some(send(&self.sender))"),
        ),

        (
            "guest sleep may retain a different admitted device",
            sleep,
            lambda text: replace_once(text,
                "&& device.ensures((),Ok(session)),",
                "&& (exists|other:D| #[trigger] device.ensures((),Ok(other))),"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "composed sleep can mark progress after failed admission",
            Path("verification/hosted_sleep_admission.rs"),
            lambda text: replace_once(text,
                "Err(error) => Err(error),\n                Ok((_,session))",
                "Err(error) => { progress = true; Err(error) },\n                Ok((_,session))"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "cancelled sleep admission may report a capability denial",
            sleep,
            lambda text: replace_once(text,
                "if observed_cancelled { cancelled } else { denied }\n}",
                "denied\n}"),
        ),
        (
            "guest sleep may complete without its signed-device retirement guard",
            sleep,
            lambda text: replace_once(text,
                "let device_live = !matches!(&guard, Some(None));",
                "let device_live = true;"),
        ),
        (
            "guest timer may substitute its acquired host slot",
            sleep,
            lambda text: replace_once(text,
                "ensures timer.ensures((slot,duration),out),",
                "ensures exists|other:S| #[trigger] timer.ensures((other,duration),out),"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "guest sleep may wait for a different admitted duration",
            sleep,
            lambda text: replace_once(text,
                "else { wait.ensures((requested,),out) },",
                "else { exists|other:u64| #[trigger] wait.ensures((other,),out) },"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "cancelled guest sleep marks progress",
            sleep,
            lambda text: replace_once(text, "        return Err(cancelled);", "        *yielded = true;\n        return Err(cancelled);"),
        ),
        (
            "guest sleep succeeds after its device retires",
            sleep,
            lambda text: replace_once(text, "if !timer_elapsed || !invocation_live || !device_live {", "if !timer_elapsed || !invocation_live {"),
        ),
        (
            "guest sleep succeeds after its invocation cancels",
            sleep,
            lambda text: replace_once(text, "if !timer_elapsed || !invocation_live || !device_live {", "if !timer_elapsed || !device_live {"),
        ),
        (
            "ambient entropy consumer may replace bytes supplied by the successful fill",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/entropy_admission.rs"),
            lambda text: replace_once(text,
                "Ok(bytes) if bytes@.len() == length => result == Ok(bytes),",
                "Ok(bytes) if bytes@.len() == length => result matches Ok(output) && output@.len() == length,"),
            Path("verification/hosted_entropy_admission.rs"),
        ),
        (
            "missing readiness observation may start the shared wait",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text,
                "None => ReadyWait::Crashed,",
                "None => ReadyWait::Wait,"),
        ),
        (
            "shared readiness wait appends the unvalidated receiver",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text,
                "receiver.observe(generation, clone) else { return false }",
                "receiver.observe(receiver.generation, clone) else { return false }"),
        ),
        (
            "shared readiness wait skips an outstanding worker",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text,
                "self.next = index + 1;",
                "self.next = self.workers;"),
        ),
        (
            "readiness observation may read a different receiver",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text,
                "out matches Some(observation) ==> inspect.ensures((&self.binding().1,),observation),",
                "out matches Some(observation) ==> exists|other: &R| #[trigger] inspect.ensures((other,),observation),"),
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
        ),
        (
            "guest readiness may substitute the active generation",
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
            lambda text: replace_once(text,
                "Some(selected) => live.ensures((selected, generation), out),",
                "Some(selected) => exists|other: Option<u64>| #[trigger] live.ensures((selected, other), out),"),
            Path("crates/astrid-capsule/src/engine/wasm/ready_signal.rs"),
        ),
        (
            "guest log publication may use a different record",
            Path("crates/astrid-capsule/src/engine/wasm/native_logs/dispatch.rs"),
            lambda text: replace_once(text,
                "&& publish.ensures((record,operation,session),receipt),",
                "&& (exists|other:R| #[trigger] publish.ensures((other,operation,session),receipt)),"),
            Path("verification/hosted_native_log.rs"),
        ),
        (
            "empty capability allowlist can appear held",
            Path("crates/astrid-capsule-types/src/manifest/capability_value.rs"),
            lambda text: replace_once(text,
                "CapabilityValue::Allowlist(count) => count > 0,\n        CapabilityValue::Other => false,\n    }\n}",
                "CapabilityValue::Allowlist(_) => true,\n        CapabilityValue::Other => false,\n    }\n}"),
        ),
        (
            "capability enumeration may ignore device admission",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/capability_lookup.rs"),
            lambda text: replace_once(text, "    let _device = device()?;\n", ""),
        ),
        (
            "capability query may check a different capability name",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/capability_lookup.rs"),
            lambda text: replace_once(text,
                "&& check.ensures((capsule, name), out)),",
                "&& (exists|other: N| #[trigger] check.ensures((capsule, other), out))),"),
            Path("verification/hosted_capability_lookup.rs"),
        ),
        (
            "secret system fallback may use a different key",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/config.rs"),
            lambda text: replace_once(text,
                "principal.ensures((key,), None) && system.ensures((key,), out)",
                "principal.ensures((key,), None) && (exists|other: K| #[trigger] system.ensures((other,), out))"),
            Path("verification/hosted_config.rs"),
        ),
        (
            "secret redaction may register a different value from disclosure",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/config.rs"),
            lambda text: replace_once(text,
                "&& note.ensures((disclosed,), recorded),",
                "&& (exists|other: &T| #[trigger] note.ensures((other,), recorded)),"),
            Path("verification/hosted_config.rs"),
        ),
        (
            "declared secret may fall back to a non-secret configuration value",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/config.rs"),
            lambda text: replace_once(text,
                "        read_secret(key)\n",
                "        match read_secret(key) { Some(value) => Some(value), None => read_default(key) }\n"),
        ),
        (
            "received publisher may be resolved through a different alias",
            Path("crates/astrid-capsule/src/engine/wasm/recv_authority.rs"),
            lambda text: replace_once(text,
                "Some(alias) => lookup.ensures((alias,), uid),",
                "Some(_) => exists|other: A| #[trigger] lookup.ensures((other,), uid),"),
            Path("verification/hosted_caller.rs"),
        ),
        (
            "received publisher may bypass the runtime owner UID",
            Path("crates/astrid-capsule/src/engine/wasm/recv_authority.rs"),
            lambda text: replace_once(text,
                "        && (!has_publisher || !wrong_owner_uid)\n}",
                "}"),
        ),
        (
            "caller slot can retain the previous invocation on pooled return",
            Path("crates/astrid-capsule/src/engine/wasm/caller_slot.rs"),
            lambda text: replace_once(text, "    *slot = captured;", ""),
        ),
        (
            "guest caller disclosure may validate the device of a different invocation",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/caller.rs"),
            lambda text: replace_once(text,
                "#[trigger] device.ensures((context,), Ok(session))",
                "#[trigger] device.ensures((other,), Ok(session))").replace(
                    "exists|operation: O, session: D|",
                    "exists|operation: O, session: D, other: Option<C>|", 1),
            Path("verification/hosted_caller.rs"),
        ),
        (
            "guest caller disclosure can ignore device admission",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/caller.rs"),
            lambda text: replace_once(text, "    let _device = device(context)?;\n", ""),
        ),
        (
            "guest clock can wrap past its ABI width",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/clock.rs"),
            lambda text: replace_once(text,
                "if value > u64::MAX as u128 { u64::MAX } else { value as u64 }",
                "value as u64"),
        ),
        (
            "ambient entropy accepts a changed output length",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/entropy_admission.rs"),
            lambda text: replace_once(text, "    if buffer.len() != length { return Err(invalid_fill()); }\n", ""),
        ),
        (
            "ambient entropy adapter receives the wrong length",
            Path("crates/astrid-capsule/src/engine/wasm/host/sys/entropy_admission.rs"),
            lambda text: replace_once(text, "        Some(length) => generate(length),", "        Some(_) => generate(0),"),
        ),
        (
            "retirement recovery skips the signed device admission fence",
            Path("crates/astrid-kernel/src/authority_recovery/publication.rs"),
            lambda text: replace_once(text, "    device(alias)\n", "    Ok(())\n"),
        ),
        (
            "restart enumerates revoked markers twice and drops consumption",
            AUTHORITY,
            lambda text: replace_once(text, "[Self::Revoked, Self::Consumed]", "[Self::Revoked, Self::Revoked]"),
        ),
        (
            "revoked tokens are written to the used marker namespace",
            AUTHORITY,
            lambda text: replace_once(text, 'Self::Revoked => "caps:revoked", Self::Consumed => "caps:used"', 'Self::Revoked => "caps:used", Self::Consumed => "caps:used"'),
        ),
        (
            "admit ignores revocation for reusable tokens",
            AUTHORITY,
            lambda text: replace_once(
                text,
                "if self.revoked {\n            Admission::Revoked",
                "if self.revoked && single_use {\n            Admission::Revoked",
            ),
        ),
        (
            "recover_markers skips a recorded marker",
            AUTHORITY,
            lambda text: replace_once(text, "status.restore(markers[i]);", "let _ = markers[i];"),
        ),
        (
            "recovery forgets an acknowledged revocation",
            MODEL,
            lambda text: edit_function(
                text,
                storage,
                "(revocation_acknowledged_before(events, i) ==> markers.contains(Marker::Revoked))",
                "true",
            ),
        ),
        (
            "recovery forgets an acknowledged consumption",
            MODEL,
            lambda text: edit_function(
                text,
                storage,
                "(consumption_acknowledged_before(events, i) ==> markers.contains(Marker::Consumed))",
                "true",
            ),
        ),
        (
            "a revoke keeps the grant's prior state",
            MODEL,
            lambda text: edit_function(
                text,
                "grant_step",
                "GrantEvent::Revoke { .. } => GrantState { revoked: true, used: state.used },",
                "GrantEvent::Revoke { .. } => state,",
            ),
        ),
        (
            "recovery ignores revoked markers",
            MODEL,
            lambda text: edit_function(
                text,
                "grant_step",
                "revoked: markers.contains(Marker::Revoked),",
                "revoked: false,",
            ),
        ),
        (
            "recovery ignores consumed markers",
            MODEL,
            lambda text: edit_function(
                text,
                "grant_step",
                "used: markers.contains(Marker::Consumed),",
                "used: false,",
            ),
        ),
        (
            "revocation theorem stated without the storage condition",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_acknowledged_revocation_keeps_grant_revoked",
                "        recovery_observes_acknowledged_markers(events),\n",
                "",
            ),
        ),
        (
            "acknowledged revocation theorem reports only single-use denial",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_acknowledged_revocation_keeps_grant_revoked",
                "        forall|j: int| i <= j <= events.len()"
                " ==> (#[trigger] grant_run(events, j)).revoked,\n",
                "        forall|j: int| i <= j <= events.len()"
                " ==> !grant_admits(#[trigger] grant_run(events, j), true),\n",
            ),
        ),
        (
            "recovery-fence theorem reports only single-use denial",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_revocation_keeps_grant_revoked_until_recovery",
                "            ==> (grant_run(events, k)).revoked,",
                "            ==> !grant_admits(grant_run(events, k), true),",
            ),
        ),
        (
            "consumption theorem reports only single-use denial",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_acknowledged_consumption_keeps_grant_used",
                "        forall|j: int| i <= j <= events.len() ==> (#[trigger] grant_run(events, j)).used,\n",
                "        forall|j: int| i <= j <= events.len()"
                " ==> !grant_admits(#[trigger] grant_run(events, j), true),\n",
            ),
        ),
        (
            "consumption theorem omits the index itself",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_acknowledged_consumption_keeps_grant_used",
                "        forall|j: int| i <= j <= events.len() ==> (#[trigger] grant_run(events, j)).used,\n",
                "        forall|j: int| i < j <= events.len() ==> (#[trigger] grant_run(events, j)).used,\n",
            ),
        ),
        (
            "retirement proof ignores resumes after the retirement",
            MODEL,
            lambda text: edit_function(
                text, "retired_until_resume", "no_resume_between(events, i, k),", "true,"
            ),
        ),
        (
            "retirement theorem counts a resume before the retirement",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_retirement_admits_no_operation",
                "            && #[trigger] no_resume_between(events, i, k)\n"
                "            ==> !operation_admits(operation_run(events, k)),",
                "            && !(events.take(k).contains(OperationEvent::Resume))\n"
                "                ==> !operation_admits(operation_run(events, k)),",
            ),
        ),
        (
            "single-use proof loses the consumption lemma",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_single_use_grant_admits_one_consumption",
                "acknowledged_consumption_closes(events, first);",
                "",
            ),
        ),
        (
            "a reservation is admitted without fitting",
            MODEL,
            lambda text: edit_function(
                text,
                "fuel_transition_is_admitted",
                "FuelEvent::Reserve { requested } => fuel_admits(state, requested as int, limit),",
                "FuelEvent::Reserve { .. } => true,",
            ),
        ),
        (
            "a settlement releases more than it promised",
            MODEL,
            lambda text: edit_function(
                text,
                "fuel_transition_is_admitted",
                "FuelEvent::Settle { released, .. } => released as int <= state.reserved,",
                "FuelEvent::Settle { .. } => true,",
            ),
        ),
        (
            "a settlement hides the fuel charged beyond its promise",
            MODEL,
            lambda text: edit_function(
                text,
                "fuel_step",
                "+ if actual as int > released as int { actual as int - released as int } else { 0 },",
                "+ 0,",
            ),
        ),
        (
            "budget corollary stated without its no-excess condition",
            MODEL,
            lambda text: edit_function(
                text,
                "theorem_committed_fuel_stays_within_budget",
                "        forall|m: int| 0 <= m < events.len()"
                " ==> #[trigger] settlement_charges_within_promise(events, m),\n",
                "",
            ),
        ),
        (
            "apply_revocation records consumption",
            MODEL,
            lambda text: edit_function(
                text, "apply_revocation", "status.record_revocation();", "status.record_consumption();"
            ),
        ),
        (
            "apply_consumption records a revocation",
            MODEL,
            lambda text: edit_function(
                text,
                "apply_consumption",
                "status.confirm_consumption(won)",
                "{ status.record_revocation(); false }",
            ),
        ),
        (
            "store_admission allows everything",
            MODEL,
            lambda text: edit_function(
                text,
                "store_admission",
                "matches!(status.admit(single_use), Admission::Allowed)",
                "true",
            ),
        ),
        (
            "apply_recovery ignores the markers",
            MODEL,
            lambda text: edit_function(
                text,
                "apply_recovery",
                "TokenStatus::recover_markers(markers)",
                "TokenStatus::recover(false, false)",
            ),
        ),
        (
            "apply_operation skips finish",
            MODEL,
            lambda text: edit_function(
                text,
                "apply_operation",
                "OperationEvent::Finish => {\n            state.finish();\n            false\n        },",
                "OperationEvent::Finish => false,",
            ),
        ),
        (
            "fuel_reservation_fits confuses the request with the limit",
            MODEL,
            lambda text: edit_function(
                text,
                "fuel_reservation_fits",
                "crate::arithmetic::reservation_fits(spent, reserved, requested, limit)",
                "crate::arithmetic::reservation_fits(spent, reserved, limit, requested)",
            ),
        ),
        (
            "fuel_settlement confuses the release with the charge",
            MODEL,
            lambda text: edit_function(
                text,
                "fuel_settlement",
                "crate::arithmetic::settle_amounts(spent, reserved, released, actual)",
                "crate::arithmetic::settle_amounts(spent, reserved, actual, released)",
            ),
        ),
    ]


def live_token_consumers():
    for label, argument in [
        ("namespace", '"caps:used",key,value'),
        ("token", "namespace,[0u8;36],value"),
        ("presence", "namespace,key,[0u8]"),
    ]:
        yield (
            f"revocation submission changes {label}", AUTHORITY,
            lambda s, arg=argument: replace_once(s, "let result=write(namespace,key,value);", f"let result=write({arg});"), AUTHORITY,
        )
    for label, clause in [
        ("marker namespace", 'address.0@ == "caps:revoked"@'),
        ("marker identity", "*address.1 == *id"),
        ("prior consumption", "final(authority)@[*id].used() == (old(authority)@.contains_key(*id) && old(authority)@[*id].used())"),
        ("live refusal", "final(authority)@[*id].revoked()"),
        ("peer isolation", "final(authority)@ == old(authority)@.insert(*id, final(authority)@[*id])"),
    ]:
        yield (
            f"token revocation fence loses {label}", AUTHORITY,
            lambda s, clause=clause: replace_once(s, clause, "true"), MODEL,
        )
    for label, clause in [
        ("CAS address", "*out.1 == self.target()"),
        ("admission", "admitted == (won && !revoked && !used)"),
        ("live consumption", "final(authority)@[id].used()"),
        ("prior revocation", "final(authority)@[id].revoked() == revoked"),
        ("peer isolation", "final(authority)@ == old(authority)@.insert(id,final(authority)@[id])"),
    ]:
        yield (
            f"single-use completion loses {label}", AUTHORITY,
            lambda s, clause=clause: replace_once(s, clause, "true"), MODEL,
        )


def marker_batch_consumers():
    membership = Path("verification/hosted_checkpoint_membership.rs")
    for label, clause, weaker in [
        ("reader stability", "requires stable(read),\n    ensures image", "requires true,\n    ensures image"),
        ("leaf row", "contains(rows@,rows@.len(),key,start,end)\n    } else", "true\n    } else"),
        ("selected child", "scheduled(c@,0,start,end).contains(pages.drop_last().last())\n        &&&", "true\n        &&&"),
        ("complete path", "&&& path(read,pages.drop_last(),key,start,end)",
         "&&& (pages.len() == 2 || path(read,pages.drop_last(),key,start,end))"),
    ]:
        yield (
            f"checkpoint membership loses {label}", membership,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), membership,
        )
    projection = Path("crates/astrid-storage/src/kv/tree/memo_projection.rs")
    for label, clause, weaker in [
        ("captured snapshot", "out == Ok((captured.unwrap(),None))", "out.is_ok()"),
        ("current snapshot", "p.head == Some(id) && lookup.ensures((owner,id),Some(p))", "p.head == Some(id)"),
        ("cold projection", "None) && decode.ensures((owner,id),Ok((p,c))),", "None),"),
        ("cold rejection", "decode.ensures((owner,id),Err(e))\n                ||", "true\n                ||"),
    ]:
        yield (
            f"KV projection selection loses {label}", projection,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_checkpoint_record.rs"),
        )
    record = Path("crates/astrid-storage/src/kv/tree/checkpoint_record.rs")
    record_reader = Path("verification/hosted_checkpoint_record.rs")
    for label, clause, weaker in [
        ("staged page", "scheduled_result(page,&staged@[id],version,validate,out)", "true"),
        ("engine owner and ID", "#[trigger] engine.ensures((owner,id),Ok(Some(r)))",
         "(#[trigger] engine.ensures((owner,id),Ok(Some(r))) || true)"),
        ("missing ID", "engine.ensures((owner,id),Ok(None)) && missing.ensures((id,),e)",
         "engine.ensures((owner,id),Ok(None))"),
    ]:
        yield (
            f"owner page selection loses {label}", record,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), record_reader,
        )
    for label, clause, weaker in [
        ("scheduled summary", "checkpoint_page::agrees(*page,Handle {object:checkpoint_page::object(*page),node:n}) &&", "true &&"),
        ("decode rejection", "=> refusal(record,validate,e) && match e", "=> true && match e"),
        ("summary mismatch", "!checkpoint_page::agrees(*page,Handle {object:checkpoint_page::object(*page),node:n})", "true"),
        ("kind error precedence", "EnvelopeError::Kind) => record.contents().1 == version.number() &&",
         "EnvelopeError::Kind) => true &&"),
        ("record version", "&&& record.contents().1 == version.number() &&", "&&& true &&"),
        ("record binding", "body == n.contents()", "true"),
        ("source failure", "=> load.ensures((checkpoint_page::object(*page),),Err(e))", "=> true"),
    ]:
        yield (
            f"scheduled record reader loses {label}", record,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), record_reader,
        )
    walk = Path("verification/hosted_checkpoint_walk.rs")
    replay = Path("verification/hosted_token_recovery.rs")
    for label, path, clause, weaker, consumer in [
        ("namespace boundary", Path("crates/astrid-storage/src/kv/encoding.rs"),
         "prefix.len() == 0 ==> end@ == namespace@ + seq![1u8]", "prefix.len() == 0 ==> end.len() == namespace.len()+1", walk),
        ("range confinement", walk, "==> #[trigger] encoding::matches_prefix(k,ns@ + seq![0u8])",
         "==> (#[trigger] encoding::matches_prefix(k,ns@ + seq![0u8]) || true)", replay),
        ("root membership", walk, "(table.deep_view().get(k) == Some(true)) == (root matches Some(id) && h(Page::Root(id)))",
         "(table.deep_view().get(k) == Some(true)) ==> (root matches Some(id) && h(Page::Root(id)))", replay),
        ("reopened consumption", replay, "single_use && marker_in_snapshot(Marker::Consumed,target,used_id,used_read,crate::traversal::deref_option(used_overlay)) ==> !(decision is Allowed)",
         "true", replay),
        ("reopened revocation", replay, "marker_in_snapshot(Marker::Revoked,target,rev_id,rev_read,crate::traversal::deref_option(rev_overlay)) ==> decision is Revoked",
         "true", replay),
    ]:
        yield (
            f"checkpoint marker scan loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), consumer,
        )
    mixed = Path("verification/hosted_token_recovery.rs")
    for label, clause, weaker in [
        ("earlier namespace", "out matches Ok(step) ==> forall|m:Marker| marker_batch::has(pending.groups(),target,m) ||", "out matches Ok(step) ==> forall|m:Marker| false ||"),
        ("canonical row", "(pending.kind()==m && listed(rows@,target)) ==>", "false ==>"),
        ("rejected row address", "exists|i:int,k:&[u8]| 0 <= i < rows.len() && #[trigger] rows@[i]@ == k@ &&",
         "exists|i:int,k:&[u8]| 0 <= i < rows.len() && #[trigger] rows@[i]@.len() >= 0 &&"),
    ]:
        yield (
            f"mixed marker recovery loses {label}", mixed,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), mixed,
        )
    for label, path, clause, weaker in [
        ("overlay precedence", "verification/hosted_overlay_range.rs", "{ Some(found.unwrap().is_some()) }",
         "{ final(keys).deep_view().get(key) }"),
        ("checkpoint fallback", "verification/hosted_overlay_range.rs", "else { old(keys).deep_view().get(key) }",
         "else { final(keys).deep_view().get(key) }"),
        ("canonical encoding", "crates/astrid-core/src/uuid_text.rs", "ensures a == b,", "ensures true,"),
        ("physical source", "verification/hosted_key_projection.rs",
         "keys.deep_view().get(namespace@ + seq![0u8] + #[trigger] logical@[i]@) == Some(true)",
         "#[trigger] logical@[i]@.len() >= 0"),
    ]:
        yield (
            f"marker image recovery loses {label}", Path(path),
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_token_recovery.rs"),
        )
    for label, clause, weaker in [
        ("complete enumeration", "Ok(()) => ids.len() == keys.len()", "Ok(()) => ids.len() <= keys.len()"),
        ("decoded identity", "&& decoded(keys@,ids,decode) && match out", "&& match out"),
        ("failed row", "&& decode.ensures((&keys@[ids.len() as int],),Err(e))", ""),
        ("namespace membership", "#[trigger] has(after,id,tag) ==",
         "#[trigger] has(after,id,tag) ==>"),
    ]:
        yield (
            f"token marker batch loses {label}", Path("crates/astrid-capabilities/src/store/marker_batch.rs"),
            lambda s, clause=clause, weaker=weaker: replace_once(s, clause, weaker),
            Path("verification/hosted_token_recovery.rs"),
        )
