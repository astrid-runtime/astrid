"""Caller, target, and token publication guarantees used by persistent process operations."""
from pathlib import Path

from .common import edit_function, replace_once


def defects():
    yield (
        "process sandbox wrapping may use unrelated command preparation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/command.rs"),
        lambda text: replace_once(
            text,
            "ensures exists|builder: B| #[trigger] builder.steps()\n        == command_steps(program, args, cwd, environment, injections)\n        && #[trigger] wrap.ensures((&builder, paths), out),",
            "ensures exists|builder: B| #[trigger] wrap.ensures((&builder, paths), out),",
        ),
        Path("verification/hosted_process_command.rs"),
    )
    yield (
        "native process spawn may omit its final authority observation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "Ok(observation) => authorize.ensures((), Ok(()))\n            && spawn.ensures((command,), observation),",
            "Ok(observation) => spawn.ensures((command,), observation),",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "background process quota may ignore the principal's persistent processes",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "&& allowed == ((background_live as int + live as int) < principal_limit as int\n            && total < total_limit),",
            ",",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "background process publication may omit charging the selected creator",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "out.is_ok() ==> charge.ensures((creator,), ()),",
            "true,",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "deferred process watch may report an installed subscription",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "ensures out == Err(unavailable),",
            "ensures true,",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent stop may remove a row without matching the retained identity",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/selection.rs"),
        lambda text: replace_once(
            text,
            "                && same.ensures((&old(entries)@[*key],), true)\n",
            "",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent stop may wait on a substituted cleanup receiver",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/exit_confirmation.rs"),
        lambda text: replace_once(
            text,
            "ensures out.0 == exit.observed(), out.1 == receiver,",
            "ensures out.0 == exit.observed(),",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent release may report success without retiring the removed row",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/selection.rs"),
        lambda text: replace_once(
            text,
            "Release::Removed(entry) => out == Ok(()) && reap.ensures((entry,), ()),",
            "Release::Removed(_) => out == Ok(()),",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent stdin cancellation may discard the pipe without closing its row",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/stdin_custody.rs"),
        lambda text: replace_once(
            text,
            "close.ensures((row,), ()) && dispose.ensures((checked_out,), ()),",
            "dispose.ensures((checked_out,), ()),",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent process dispatch may return a different invocation guard",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "Ok(guard) => out matches Ok((retained, result)) && retained == guard",
            "Ok(guard) => out matches Ok((_, result))",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent stdin admission may substitute a payload",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/stdin_custody.rs"),
        lambda text: replace_once(text, "bytes.len() <= limit && payload == bytes", "bytes.len() <= limit && payload.len() == bytes.len()"),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent stdin completion may restore a pipe after close",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/stdin_custody.rs"),
        lambda text: replace_once(
            text,
            """},
        *final(slot) == if written.is_ok() && *old(slot) is Writing {
            Stdin::Idle(pipe)
        } else {
            Stdin::Closed
        },""",
            "},",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent completion may release tracking without disposing injection custody",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/cleanup.rs"),
        lambda text: replace_once(
            text,
            "ensures retained == reservation, dispose.ensures((injection,), ()),",
            "ensures retained == reservation,",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent rejected cleanup may begin without proven custody loss",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/exit_confirmation.rs"),
        lambda text: replace_once(
            text,
            "ready == cleanup && lost.ensures((&error,), true),",
            "ready == cleanup,",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent prepublication refusal may lose the exact custody handed to retirement",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "Err(error) => out == Err(error) && retire.ensures((custody,), ()),",
            "Err(error) => out == Err(error),",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent spawn may return a different shutdown reservation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "Ok((retained, child)) => retained == original && authorize.ensures((), Ok(()))",
            "Ok((_, child)) => authorize.ensures((), Ok(()))",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent launch may reserve without an open tracker observation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/cleanup.rs"),
        lambda text: replace_once(
            text,
            "Some(reservation) => closed.ensures((&guard, tracker), false)\n            && reserve.ensures((&guard, tracker), reservation),",
            "Some(reservation) => reserve.ensures((&guard, tracker), reservation),",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent rejected retirement loses the shutdown reservation or cleanup",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/publication.rs"),
        lambda text: replace_once(
            text,
            "ensures start.ensures((reservation, child, cleanup), ()),",
            "ensures true,",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent post-kill probe may finish without loss of custody",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/exit_confirmation.rs"),
        lambda text: replace_once(
            text,
            "done == Some(Err(error)) && lost.ensures((&error,), true)",
            "done == Some(Err(error))",
        ),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent retirement loses the exact child selected for signaling",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/exit_confirmation.rs"),
        lambda text: replace_once(
            text,
            "observed == Ok(None) ==> signal.ensures((child,), ()),",
            "true,",
        ),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent monitor may retire after an interrupted exit observation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/exit_confirmation.rs"),
        lambda text: replace_once(
            text,
            "lost.ensures((&error,), false) && interrupted.ensures((&error,), false),",
            "lost.ensures((&error,), false),",
        ),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent monitor startup loses the child, cleanup, reservation and cancellation binding",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/publication.rs"),
        lambda text: replace_once(
            text,
            "ensures published_token == token, start.ensures((child, cleanup, reservation, &token), ()),",
            "ensures published_token == token,",
        ),
        Path("verification/hosted_process_custody.rs"),
    )
    yield (
        "persistent launch PID can differ from the newly spawned child's observation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"),
        lambda text: replace_once(
            text,
            "&& out == match observed { Some(pid) if pid != 0 => Some(pid), _ => None },",
            "&& true,",
        ),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent prelude can publish stdin without retention opt-in",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/stdin_custody.rs"),
        lambda text: replace_once(text, "ensures out == if keep == Some(true) { pipe } else { None },", "ensures true,"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent clean EOF loses the selected pipe observation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/log_window.rs"),
        lambda text: replace_once(text, "ensures out == (exited && clean_eof && next >= end),", "ensures out ==> exited,"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent quota cleanup loses the rejected candidate",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/quota.rs"),
        lambda text: replace_once(text, "ensures cleanup.ensures((candidate,),()), out == Err(reason),", "ensures out == Err(reason),"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent quota scan loses the exact live count",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/quota.rs"),
        lambda text: replace_once(text, "&& out.1 == charges.filter(|c:Charge| c is Live).len(),", "&& true,"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent registry quota loses the exact live-limit refusal",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/quota.rs"),
        lambda text: replace_once(text, "else if live >= live_limit { Err(Refusal::Quota) }", "else if live >= live_limit { out }"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent log readers lose the exact stderr descriptor",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/log_window.rs"),
        lambda text: replace_once(text, "stderr.ensures((core,pipes.1),out.1),", "true,"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent log backpressure loses the original buffer",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/log_window.rs"),
        lambda text: replace_once(text, "out.is_none() && final(buffer)@ == old(buffer)@", "out.is_none()"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent log producer loses its stream direction",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/log_window.rs"),
        lambda text: replace_once(text, " && direction == stdout &&", " &&"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent log drain loses the stderr byte correspondence",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/log_window.rs"),
        lambda text: replace_once(text, "out.1@ == old(stderr)@,", "true,"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent status loses its exact last-touch observation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/snapshot.rs"),
        lambda text: replace_once(text, "        && #[trigger] millis.ensures((now,touched),idle)",
            "        && #[trigger] millis.ensures((now,spawned),idle)"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent process status loses the selected command",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/snapshot.rs"),
        lambda text: replace_once(text, "out.2@ == command@,", "true,"),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "persistent process status loses the phase-bound PID observation",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent/snapshot.rs"),
        lambda text: replace_once(
            text, "out.pid == if phase is Running { Some(pid) } else { None },", "true,",
        ),
        Path("verification/hosted_process_selection.rs"),
    )
    projection_release = Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs")
    yield (
        "reclaim root removal ignores failure to drain the selected target",
        projection_release,
        lambda source: replace_once(
            source, "    drained?;\n    assert(observation.is_ok());\n    remove(target)",
            "    let _ = drained;\n    remove(target)",
        ),
        projection_release,
    )
    yield (
        "reclaim retirement skips the final directory inventory check",
        projection_release,
        lambda source: replace_once(
            source, "    assert(launch_outcome.is_ok());\n    finish()",
            "    assert(launch_outcome.is_ok());\n    Ok(())",
        ),
        projection_release,
    )
    yield (
        "reclaim retirement skips removing the saved launch receipt",
        projection_release,
        lambda source: replace_once(source, "    let result = remove(launch);", "    let result = Ok(());"),
        projection_release,
    )
    yield (
        "projection interruption loses its selected retry destination",
        projection_release,
        lambda source: replace_once(
            source, "        self.selected.take()", "        None",
        ),
        projection_release,
    )
    yield (
        "Failed projection teardown may hand its row to eviction",
        projection_release,
        lambda text: replace_once(
            text,
            "        if complete_teardown(self.selected, cleanup_ok, failed) {\n            Some(self.selected)\n        } else {\n            None\n        }",
            "        complete_teardown(self.selected, cleanup_ok, failed);\n        Some(self.selected)",
        ),
    )
    yield (
        "Projection teardown may be admitted without a final release",
        projection_release,
        lambda text: replace_once(
            text,
            "    let closing = if admitted { Some(ClosingProjection { selected }) } else { None };",
            "    let closing = Some(ClosingProjection { selected });",
        ),
    )
    yield (
        "Final projection release substitutes one for the observed prior count",
        projection_release,
        lambda text: replace_once(
            text,
            "    let admitted = fence_last_reference(cache, key, selected, previous, matches, fence);",
            "    let admitted = fence_last_reference(cache, key, selected, 1, matches, fence);",
        ),
    )
    yield (
        "Last projection release may fence a different cached generation",
        projection_release,
        lambda text: replace_once(
            text,
            "    if previous_refs != 1 || !matches(cache, key, selected) {",
            "    if previous_refs != 1 {",
        ),
    )
    yield (
        "Cleanup handoff loses the guarantee that its drop slot is empty",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "    ensures final(slot).is_none(),", "    ensures true,"),
        Path("verification/hosted_shutdown_outcomes.rs"),
    )
    yield (
        "A weakened cleanup guard contract may lose the shutdown interruption",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "        !completed ==> abort.ensures((guard,), outcome),", "        true,"),
        Path("verification/hosted_shutdown_outcomes.rs"),
    )
    yield (
        "Unsuccessful projection teardown may release shutdown custody as complete",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "if completed { finish(guard) } else { abort(guard) }", "finish(guard)"),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "The cleanup completion contract loses the panic payload",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(
            text,
            "        Some(Err(payload)) => Err(Some(payload)),\n        None => Err(None),\n    },",
            "        Some(Err(_)) => outcome,\n        None => Err(None),\n    },",
        ),
        Path("verification/hosted_shutdown_outcomes.rs"),
    )
    yield (
        "The capsule waiter may turn incomplete teardown into success",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(
            text,
            "    match report {\n        Some(Ok(completed)) => Ok(completed),",
            "    match report {\n        Some(Ok(_)) => Ok(true),",
        ),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "The drop fallback contract loses original admission",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "        None => fallback.ensures((callback,), ()),", "        None => true,"),
        Path("verification/hosted_shutdown_outcomes.rs"),
    )
    yield (
        "Failure to build the drop worker runtime may silently discard the guarded cleanup",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "        None => fallback(callback),", "        None => {},"),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "The capsule worker may report success after executing a failed cleanup",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "    report(outcome);", "    report(Ok(true));"),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "A missing capsule cleanup report may be accepted as completion",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(
            text,
            "        Some(Err(payload)) => Err(Some(payload)),\n        None => Err(None),\n    }\n}",
            "        Some(Err(payload)) => Err(Some(payload)),\n        None => Ok(true),\n    }\n}",
        ),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "An unready capsule cleanup worker may lose the guarded callback",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "        return Some(callback);", "        return None;"),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "A disconnected capsule cleanup worker may lose the callback",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "        Err(failed) => Some(failed),", "        Err(_failed) => None,"),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "Projection cleanup can discard the guard before callback handoff",
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
        lambda text: replace_once(text, "        Some(callback) => *slot = Some(wrap(callback, guard, finish)),",
                                  "        Some(callback) => *slot = Some(callback),"),
        Path("crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"),
    )
    yield (
        "Projection cleanup may record success after removal fails",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda text: replace_once(
            text,
            "    record_root_cleanup(cleaned, outcome)",
            "    *cleaned = true;\n    outcome",
        ),
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
    )
    yield (
        "Projection stop receipt loses its exact mountpoint operands",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda text: replace_once(
            text,
            "pub(super) closed spec fn has_shared(&self) -> bool { self.shared_issued }\n\n"
            "    pub(super) fn subject(&self) -> (subject: &R)\n        ensures *subject == self.root(),",
            "pub(super) closed spec fn has_shared(&self) -> bool { self.shared_issued }\n\n"
            "    pub(super) fn subject(&self) -> (subject: &R)\n        ensures true,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "Projection detachment accepts missing Fleet evidence",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda text: replace_once(text, " && previous.shared_issued == shared.is_some() {", " {"),
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
    )
    yield (
        "Detached projection lease selection loses its original subject",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda text: replace_once(
            text,
            "        ensures *self.subject_ref() == self.root(), build.ensures((self.subject_ref(),), request),",
            "        ensures true,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "Projection detachment loses the original stopped root",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda text: replace_once(
            text,
            "        step matches Some(receipt) ==> receipt.root() == root && receipt.has_shared() == shared.is_some(),",
            "        step matches Some(receipt) ==> receipt.has_shared() == shared.is_some(),",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "Projection cleanup may proceed despite a Fleet provider stop failure",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda text: replace_once(text, "    if workspace && owner && shared != Some(false) {",
                                  "    if workspace && owner {"),
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
    )
    yield (
        "Projection retry may clear its fence before cache removal",
        projection_release,
        lambda text: replace_once(
            text,
            "    remove(cache, key, selected);\n    if clear_fence {\n        clear(selected);\n    }",
            "    if clear_fence {\n        clear(selected);\n    }\n    remove(cache, key, selected);",
        ),
        projection_release,
    )
    yield (
        "Failed projection teardown may omit its retry fence",
        projection_release,
        lambda text: replace_once(text, "        failed(selected);", ""),
        projection_release,
    )
    yield (
        "Projection reference admission may wrap at capacity",
        projection_release,
        lambda text: replace_once(text, "    previous.checked_add(1)", "    Some(previous.wrapping_add(1))"),
        projection_release,
    )
    yield (
        "Last projection release may skip fencing the original row",
        projection_release,
        lambda text: replace_once(text, "    fence(selected);\n    true", "    true"),
        projection_release,
    )
    yield (
        "Projection reference release may wrap at zero",
        projection_release,
        lambda text: replace_once(text, "    previous.checked_sub(1)", "    Some(previous.wrapping_sub(1))"),
        projection_release,
    )
    yield (
        "restart replay skips matching the selected launch bytes to the intent",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source, "    if !record_bytes_equal(&observed, intended) {",
            "    if false {",
        ),
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
    )
    yield (
        "restart inventory loses the exact native observation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source, "ensures observe.ensures((root, names), result.1),", "ensures",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart emptiness loses the exact native child observation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source, "ensures observe.ensures((root, name, child), result.1),", "ensures",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    for name, condition, weaker in [
        ("mount observation",
         "gone && empty && inventory ==> check.ensures((&target,), result.is_some()),",
         "result.is_some() ==> gone && empty && inventory,"),
        ("selected receipt", "result matches Some(receipt) ==> persist.ensures((target,), receipt),", "true,"),
    ]:
        yield (
            f"restart persistence loses its {name} guarantee",
            Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
            lambda source, a=condition, b=weaker: replace_once(source, a, b),
            Path("verification/hosted_projection_diagnostic.rs"),
        )
    yield (
        "restart intent persistence loses its error before replay",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "        Err(error) => result == Err(error),\n    },\n{\n    Ok(replay(persistence?))",
            "        Err(_) => true,\n    },\n{\n    Ok(replay(persistence?))"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart relocation loses the first mount or move error",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "        result matches Err(error) ==> before.ensures((), Err(error))",
            "        result matches Err(error) ==> true || before.ensures((), Err(error))"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart receipts lose the successful drain requirement",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "Ok(value) => drain.ensures((target,), Ok(()))\n"
            "            && reopen.ensures((target,), Ok(Some(value))),",
            "Ok(value) => reopen.ensures((target,), Ok(Some(value))),"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart record retirement loses provenance for a failed absence check",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "(result matches Err(error) && observe_absence.ensures((target,), Err(error)))",
            "result.is_err()"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart retirement loses the selected checkpoint removal",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source, "&& (exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, checkpoint), out))",
            "&& true",
        ),
        Path("verification/hosted_mount_id_history.rs"),
    )
    yield (
        "restart checkpoint error loses the successful intent fence requirement",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "((exists|out: Result<(), E>| out.is_ok() && fence_intent.ensures((parent,), out)) && (",
            "(true && ("),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart record persistence loses its conflict refusal",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "        } else {\n            result matches Err(error) && conflict.ensures((), error)\n",
            "        } else {\n            true\n"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart checkpoint loses the selected payload or clear mount check",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "result.is_ok() ==> check.ensures((), Ok(())) && mutate.ensures((target,), result),",
            "result.is_ok() ==> true,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart removal loses the exact boundary or removal error",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "        result matches Err(error) ==> check.ensures((), Err(error))"
            "\n            || check.ensures((), Ok(())) && mutate.ensures((target,), Err(error)),",
            "        result matches Err(error) ==> true,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart move loses the receipt for the selected root",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source, "move_root.ensures((target,), result)", "true"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart replay loses the parent fence before accepting a move",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source, "Ok(true) => fence.ensures((target,), Ok(()))", "Ok(true) => true",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart move replay loses the original observation or fence error",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "Err(error) => before.ensures((target,), Err(error))",
            "Err(error) => true || before.ensures((target,), Err(error))"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart root selection loses the exact path passed to validation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source,
            "    ensures selected == match (source_exists, moved_exists) {\n"
            "        (true, false) => Some((source, false)),\n"
            "        (false, true) => Some((moved, true)),\n"
            "        _ => None,\n"
            "    },",
            "    ensures selected.is_some() == (source_exists != moved_exists),",
        ),
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
    )
    yield (
        "restart name inspection loses its original vacancy requirement",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "Ok(present) => original_absent.ensures((parent,), Ok(true))\n"
            "            && retired_present.ensures((parent,), Ok(present)),",
            "Ok(present) => retired_present.ensures((parent,), Ok(present)),"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "checkpoint intent loses the mismatched parent refusal",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "Some((false, _)) => result matches Err(error) && changed.ensures((), error),",
            "Some((false, _)) => true,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "checkpoint capture loses its selected shared receipt slot",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "(Some(role), Some(bytes)) => read.ensures((role,), Ok(bytes)),",
            "(Some(_), Some(_)) => true,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "reclaim launch capture loses its canonical intent binding",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "canonical@ != intent@ ==> result.is_none(),\n"
            "        canonical@ == intent@ ==> observe.ensures((pid, start), result.is_some()),\n"
            "        result matches Some(saved) ==> saved == bytes && canonical@ == intent@,",
            "canonical@ == intent@ ==> observe.ensures((pid, start), result.is_some()),\n"
            "        result matches Some(saved) ==> saved == bytes,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "drained receipt capture loses the recorded process observation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "        observe.ensures((pid, start), result.is_some()),",
            "true,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "drained provider receipt loses exact role and byte provenance",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "bytes.len() <= limit ==> decode.ensures((role, bytes), result),",
            "true,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "projection snapshot loses whole-set sealing",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda source: replace_once(
            source,
            "        sealed@ == leases@,\n"
            "        forall|i: int| 0 <= i < sealed@.len() ==> seal.ensures((&sealed[i],), ()),",
            "        sealed@ == leases@,",
        ),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
    )
    yield (
        "projection eviction loses the selected cleanup row",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"),
        lambda source: replace_once(
            source,
            "        evicted ==> evict.ensures((cache, key, selected), ()),",
            "        true,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "cached mount close loses the original registry identity",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"),
        lambda source: replace_once(
            source,
            "        previous_refs == 1 ==> matches.ensures((cache, key, selected), admitted),",
            "        true,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "cached mount handle loses the retained projection identity",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"),
        lambda source: replace_once(
            source,
            "            && publish.ensures((selected,), handle),",
            "            ,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "cached mount success loses the exact retained projection",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"),
        lambda source: replace_once(
            source,
            " && retain.ensures((selected,), result)",
            "",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "cached mount retain loses the provider observation result",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"),
        lambda source: replace_once(
            source,
            "        (result.is_err() && observe.ensures((selected,), result))",
            "        result.is_err()",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "projection reuse loses the cleanup-fence refusal",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"),
        lambda source: replace_once(
            source,
            "ensures reusable == if cleanup_failed { None } else { selected },",
            "ensures !cleanup_failed ==> reusable == selected,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "projection cleanup can acknowledge an unremoved root",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda source: replace_once(source, "*cleaned |= removal.is_ok();", "*cleaned = true;"),
    )
    yield (
        "projection root cleanup loses the retirement refusal",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda source: replace_once(
            source,
            "        Err(error) => step == Err(error),",
            "        Err(_) => true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "projection detachment ignores workspace refusal",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda source: replace_once(
            source,
            "    if workspace.is_ok() && owner.is_ok() && shared_detached && previous.shared_issued == shared.is_some() {",
            "    if owner.is_ok() && shared_detached && previous.shared_issued == shared.is_some() {",
        ),
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
    )
    yield (
        "Windows junction confirmation loses the fresh absence observation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda source: replace_once(
            source,
            "        Ok(UnmountPoll::Complete) => inspect.ensures((mountpoint,), Ok(false)),",
            "        Ok(UnmountPoll::Complete) => true,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "Windows junction unlink loses the inspected mountpoint",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda source: replace_once(
            source,
            "        || (inspect.ensures((mountpoint,), Ok(true)) && unlink.ensures((mountpoint,), result)),",
            "        || inspect.ensures((mountpoint,), Ok(true)),",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "provider observation loses the projection cleanup fence",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"),
        lambda source: replace_once(
            source,
            "ensures state.0 == observed.is_err(), state.1 == observed,",
            "ensures state.1 == observed,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "drained checkpoint loses its exact shared receipt requirement",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "ensures accepted == (launch_valid && launch_within_limit\n"
            "        && shared.recorded == shared.expected && intent_matches),",
            "ensures accepted ==> launch_valid && launch_within_limit && intent_matches,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "reopened restart root loses its intent byte mismatch refusal",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            """            && (exists|bytes: Vec<u8>| read.ensures((moved,), Ok(bytes)) && bytes@ == intended@)
        } else {
            source_exists && !moved_exists
            && (exists|bytes: Vec<u8>| read.ensures((source,), Ok(bytes)) && bytes@ == intended@)""",
            """            && (exists|bytes: Vec<u8>| read.ensures((moved,), Ok(bytes)))
        } else {
            source_exists && !moved_exists
            && (exists|bytes: Vec<u8>| read.ensures((source,), Ok(bytes)))"""),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "initial mount capture loses the selected path and descriptor identity",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "Ok(Some(descriptor)) => open.ensures((path,), Ok(descriptor))\n"
            "            && (exists|observed: core::num::NonZeroU64|\n"
            "                read.ensures((&descriptor,), Ok(observed)) && observed.get() == selected.get()),",
            "Ok(Some(_)) => true,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "retained mount confirmation loses its descriptor evidence",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source,
            "ensures confirmed ==> (snapshot matches Some(id) && id.get() == selected.get()) && nonshared\n"
            "        && (exists|result: Result<core::num::NonZeroU64, E>|\n"
            "            read.ensures((descriptor,), result) && (result matches Ok(id) && id.get() == selected.get())),",
            "ensures confirmed ==> (snapshot matches Some(id) && id.get() == selected.get()) && nonshared,",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    persistent = Path("crates/astrid-capsule/src/engine/wasm/host/process/persistent")
    process_trace = Path("verification/hosted_process_selection.rs")
    disposal = persistent / "reap.rs"
    yield (
        "persistent child disposal skips monitor termination", disposal,
        lambda s: replace_once(s, "    cancel(token);", ""),
        disposal,
    )
    yield (
        "persistent child disposal loses the exact termination token", disposal,
        lambda s: replace_once(s, "    ensures cancel.ensures((token,), ()),", "    ensures true,"),
        process_trace,
    )
    admission = persistent.parent / "spawn_admission.rs"
    for name, original, changed in [
        ("checks a different capsule", "gate.host(capsule, command)", "gate.host(command, command)"),
        ("omits persistence capability", "if !allows_persistence(names)", "if false"),
        ("ignores zero idle timeout", "if idle == Some(0)", "if false"),
        ("skips cancellation", "if gate.cancelled()", "if false"),
        ("audits another command", "gate.audit(command)", "gate.audit(capsule)"),
        ("prepares another command", "gate.prepare(&principal, command)", "gate.prepare(&principal, capsule)"),
    ]:
        yield (
            f"persistent spawn admission {name}", admission,
            lambda s, a=original, b=changed: replace_once(s, a, b), admission,
        )
    yield (
        "persistent spawn admission loses the returned projection", admission,
        lambda s: replace_once(s,
            "after == host.push(Check::Owner(Some(p))).push(Check::Cancelled(false)).push(Check::Audit(command@,None))\n                    .push(Check::Prepare(p,command@,Ok(m))),",
            "exists|other:M| after == host.push(Check::Owner(Some(p))).push(Check::Cancelled(false)).push(Check::Audit(command@,None)).push(Check::Prepare(p,command@,Ok(other))),"),
        process_trace,
    )
    for file, name, clause, weakened in [
        ("cleanup", "shutdown may leave a live slot", "final(entries)@ == Map::<K,T>::empty()", "true"),
        ("cleanup", "shutdown can detach the wrong map", "drained@ == old(entries)@", "true"),
        ("cleanup", "shutdown cleanup may omit a registered pair", "&& order.to_set() == drained@.kv_pairs()", "&& true"),
        ("cleanup", "shutdown may clean a pair twice", "order.no_duplicates() && order.to_set()", "order.to_set()"),
        ("cleanup", "shutdown loses cleanup arguments", "&& final(reaper).calls() == old(reaper).calls() + values(order)", "&& true"),
        ("retirement", "retirement may omit an owned key", "matches.ensures((&before[k],),keys.contains(k))", "true"),
        ("retirement", "retirement loses the cleanup target", "&& removed[i] == before[keys[i]]", "&& true"),
        ("retirement", "retirement can alter a foreign slot", "&& after == before.remove_keys(keys.to_set())", "&& true"),
        ("retirement", "retirement may duplicate cleanup", "keys.no_duplicates() && keys.len()", "keys.len()"),
        ("publication", "may skip an earlier free digest", "&& forall|j:u8| j < i ==> #[trigger] collided(before,mint,digest,j)", "&& true"),
        ("publication", "can displace an existing token", "&& !before.contains_key(key)", "&& true"),
        ("publication", "can publish an unrelated entry", "&& build.ensures((&token,pending),entry)", "&& true"),
        ("publication", "can exhaust retries with a fresh digest", "&& forall|i:u8| i < TOKEN_ATTEMPTS ==> #[trigger] collided", "&& forall|i:u8| i < 8 ==> #[trigger] collided"),
        ("publication", "can discard pending child on refusal", "Err(p) => p == pending &&", "Err(p) =>"),
        ("selection", "release returns the wrong child", "&& removed == e", "&& true"),
        ("selection", "release skips exit observation", "&& live.ensures((&e,),false)", "&& true"),
        ("selection", "release can change another slot", "&& final(entries)@ == before.remove(*key)", "&& true"),
        ("selection", "release loses owner admission", "&& owns.ensures((&e,),true) && live.ensures((&e,),false)", "&& live.ensures((&e,),false)"),
        ("selection", "loses owner equality", "ensures yes == (principal@", "ensures yes ==> (principal@"),
        ("selection", "loses token target", "&& *entry == entries@[*key]", "&& true"),
        ("selection", "admits a foreign process", "&& owns.ensures((entry,),true)", "&& true"),
        ("signal_target", "loses direct signal failure", "&& process.ensures(args,Err(e))", "&& true"),
        ("signal_target", "loses successful fallback", "&& process.ensures(args,Ok::<(),E>(unit))", "&& true"),
    ]:
        yield (
            f"persistent process {name}", persistent / f"{file}.rs",
            lambda s, a=clause, b=weakened: replace_once(s, a, b), process_trace,
        )

    yield (
        "persistent process batch cleanup may skip entries", persistent.parent / "process_batch.rs",
        lambda s: replace_once(s, "ensures final(reaper).calls() == old(reaper).calls() + entries@", "ensures true"),
        process_trace,
    )

    for name, clause, weakened in [
        ("allows zero registration", "ensures allowed == (pid != 0)", "ensures true"),
        ("loses registration ownership", "final(entries)@ == old(entries)@.insert(pid,record)", "true"),
        ("leaves a removed PID", "final(entries)@ == old(entries)@.remove(pid)", "true"),
        ("may repeat a target", "ensures pids@.no_duplicates()", "ensures true"),
        ("loses creator selection", "owns.ensures((&entries@[pid].0,),pids@.contains(pid))", "entries@.contains_key(pid)"),
        ("can introduce a foreign PID", "pids@.contains(pid) ==> entries@.contains_key(pid)", "pids@.contains(pid) ==> true"),
    ]:
        yield (
            f"ephemeral process retirement {name}", persistent.parent / "tracker_registry.rs",
            lambda s, a=clause, b=weakened: replace_once(s, a, b),
            Path("verification/hosted_ephemeral_process.rs"),
        )

    for name, clause in [
        ("preserves the published foreign child", "final(entries)@ == before.restrict(before.dom().filter(|k| before[k].creator@ != principal@))"),
        ("hands the published child to cleanup", "&& removed@[i] == before[keys[i]]"),
    ]:
        yield (
            f"persistent process publication then retirement no longer {name}", process_trace,
            lambda s, a=clause: edit_function(s, "retire_principal<T>", a, "true" if not a.startswith("&&") else "&& true"),
            process_trace,
        )
