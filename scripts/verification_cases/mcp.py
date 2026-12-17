"""MCP peer dispatch, registration ownership, and broker consent proof checks."""
from pathlib import Path

from .common import replace_once


def defects():
    env_edit = Path("crates/astrid-kernel/src/kernel_router/install/env_edit.rs")
    yield (
        "Install environment may select a site secret instead of principal text",
        env_edit,
        lambda text: replace_once(text, "    if is_secret {", "    if true {"),
        env_edit,
    )
    for description, original, weakened in [
        ("restore a committed value", "if committed { Recovery::Clear", "if false { Recovery::Clear"),
        ("overwrite a divergent value", "if current_matches_staged { Some(", "if true { Some("),
    ]:
        yield (
            f"Install environment recovery may {description}",
            env_edit,
            lambda text, original=original, weakened=weakened: replace_once(
                text, "\n    " + original, "\n    " + weakened
            ),
            env_edit,
        )
    yield (
        "Install recovery may clear a prepared intent after publication changes",
        env_edit,
        lambda text: replace_once(text, "if !exact || authorized.is_none() {",
                                  "if authorized.is_none() {"),
        env_edit,
    )
    yield (
        "Install decision read-back may adopt unrelated bytes",
        env_edit,
        lambda text: replace_once(text, "if exact_candidate { DecisionReadback::Adopt }",
                                  "if true { DecisionReadback::Adopt }"),
        env_edit,
    )
    yield (
        "Install restart may retain a prepared environment without release authorization",
        env_edit,
        lambda text: replace_once(text, "else if authorized == Some(false) {\n            BootAction::Compensate",
                                  "else if authorized == Some(false) {\n            BootAction::Finish"),
        env_edit,
    )
    yield (
        "Live install route may skip its required durable environment release",
        env_edit,
        lambda text: replace_once(text, "\n    !required || authorized\n", "\n    true\n"),
        env_edit,
    )
    attempt = Path("crates/astrid-storage/src/capsule_registry/install_attempt/decision.rs")
    yield (
        "Install recovery may restore a different package publication",
        attempt,
        lambda text: replace_once(text, "if !ours { AttemptAction::Refuse }", "if false { AttemptAction::Refuse }"),
        attempt,
    )
    yield (
        "Install recovery may restore a released package",
        attempt,
        lambda text: replace_once(text, "else if released { AttemptAction::Forget }", "else if false { AttemptAction::Forget }"),
        attempt,
    )
    yield (
        "Install custody may encode a partial prior package",
        attempt,
        lambda text: replace_once(text, "        _ => None,", "        _ => Some(0),"),
        attempt,
    )
    transaction = Path("crates/astrid-kernel/src/kernel_router/install/transaction_owner.rs")
    yield (
        "Detached install may lose the exact request or its shutdown permit",
        transaction,
        lambda text: replace_once(text,
            "    Some((request, permit))\n}",
            "    None\n}"),
        transaction,
    )
    directory_budget = Path("crates/astrid-kernel/src/kernel_router/install/directory_source/budget.rs")
    for description, original, weakened in [
        ("continue past its entry limit", "if self.entries == 0 {", "if false {"),
        ("copy past its byte limit", "if measured > self.bytes {", "if false {"),
        ("accept a file with changed length", "    measured == copied\n}", "    true\n}"),
    ]:
        yield (
            f"Hosted directory snapshot may {description}",
            directory_budget,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            directory_budget,
        )
    snapshot = Path("crates/astrid-kernel/src/kernel_router/install_batch_archive/snapshot_decision.rs")
    for description, original, weakened in [
        ("read an archive over the source ceiling", "    if measured <= MAX_SOURCE_BYTES {", "    if true {"),
        ("accept a different archive length", "if measured == copied { Some(snapshot) } else { None }\n}", "Some(snapshot)\n}"),
        ("start a cancelled archive read", "if waiting { Some(read()) } else { None }", "Some(read())"),
    ]:
        yield (
            f"Kernel install source may {description}",
            snapshot,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            snapshot,
        )
    source = Path("crates/astrid-gateway/src/routes/capsules/github_archive/decision.rs")
    for description, original, weakened in [
        ("admit a release CDN as the initial URL",
         "            (Endpoint::Asset, Host::ReleaseCdn) => redirects > 0,\n            _ => false,",
         "            (Endpoint::Asset, Host::ReleaseCdn) => true,\n            _ => false,"),
        ("admit an insecure redirect",
         "    secure_origin && redirects <= MAX_REDIRECTS &&",
         "    redirects <= MAX_REDIRECTS &&"),
        ("stage an archive after a queued caller disconnects",
         "if waiting { Some(exact_archive) } else { None }",
         "Some(exact_archive)"),
    ]:
        yield (
            f"Gateway install source may {description}",
            source,
            lambda text, original=original, weakened=weakened: replace_once(
                text, original, weakened
            ),
            source,
        )
    envelope = Path("crates/astrid-events/src/event/install_envelope.rs")
    yield (
        "Deferred install may ignore the original request owner",
        envelope,
        lambda text: replace_once(
            text,
            "        && expected.subject == actual.subject && expected.owner == actual.owner" + chr(10) + "}",
            "        && expected.subject == actual.subject" + chr(10) + "}",
        ),
        envelope,
    )
    retirement = Path("crates/astrid-kernel/src/capsule_retirement/scope.rs")
    yield (
        "Shared-view cleanup may retire the whole runtime",
        retirement,
        lambda text: replace_once(text, "        RetirementTarget::View(runtime)", "        RetirementTarget::Runtime(runtime)"),
        retirement,
    )
    candidate = Path("crates/astrid-kernel/src/capsule_candidate/ownership.rs")
    yield (
        "projection custody can keep its mount and admission after taking them",
        candidate,
        lambda s: replace_once(
            s, "ensures owned == *old(slot), final(slot).is_none(),", "ensures owned == *old(slot),",
        ),
        Path("verification/hosted_process_selection.rs"),
    )
    yield (
        "A disconnected projection worker may lose the mount and shutdown admission",
        candidate,
        lambda s: replace_once(s, "        Err(returned) => Some(returned),",
                               "        Err(_returned) => None,"),
        candidate,
    )
    yield (
        "An unready projection worker may accept cleanup custody",
        candidate,
        lambda s: replace_once(s, "    if !ready {\n        return Some(owned);",
                               "    if false {\n        return Some(owned);"),
        candidate,
    )
    yield (
        "Rejected runtime registration may lose the cleanup owner",
        candidate,
        lambda text: replace_once(text, "            *slot = Some((runtime, permit));", ""),
        candidate,
    )
    publication = Path("crates/astrid-storage/src/capsule_registry/identity.rs")
    for description, original, weakened in [
        ("ignore expected archive", "self.archive.same(&other.archive)", "true"),
        ("ignore expected metadata", "&& self.metadata.same(&other.metadata)", ""),
        ("ignore expected authority", "&& self.authority.same(&other.authority)", ""),
        ("match a stale installation", "self.generation.same(other.generation) && same_installation", "self.generation.same(other.generation)"),
        ("admit a mismatched wire generation", "if self.generation.same(expected) {", "if true {"),
    ]:
        yield (
            f"Capsule install observation may {description}",
            publication,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            publication,
        )
    content = Path("crates/astrid-core/src/native_executable/package/content_policy.rs")
    for description, weakened in [
        ("accept an incomplete archive member", "extra == 0 && digest_matches"),
        ("accept trailing bytes", "remaining == 0 && digest_matches"),
        ("ignore the archive digest", "remaining == 0 && extra == 0"),
    ]:
        yield (
            f"Native MCP archived content may {description}",
            content,
            lambda text, weakened=weakened: replace_once(
                text,
                "    if remaining == 0 && extra == 0 && digest_matches {",
                f"    if {weakened} {{",
            ),
            content,
        )
    for description, weakened in [
        ("continue without a private unlinked image", "readonly"),
        ("continue without a read-only image", "links == 0"),
    ]:
        yield (
            f"Native MCP archived content may {description}",
            content,
            lambda text, weakened=weakened: replace_once(
                text, "    links == 0 && readonly", f"    {weakened}"
            ),
            content,
        )
    wrapper = Path("crates/astrid-workspace/src/sandbox/bwrap_flags.rs")
    yield (
        "Native MCP archived content may use a writable wrapper copy",
        wrapper,
        lambda text: replace_once(
            text,
            'encode("--perms"), mode, encode("--ro-bind-data"), fd, target,',
            'encode("--perms"), mode, encode("--bind-data"), fd, target,',
        ),
        wrapper,
    )
    root = Path("crates/astrid-storage/src/storage_model/root_state.rs")
    yield (
        "Native package publication may ignore the observed owner root",
        root,
        lambda text: replace_once(text, "Some(root) if self.same(root) => Some(effect()),", "Some(_) => Some(effect()),"),
        root,
    )
    yield (
        "Native package publication may ignore the authority entry",
        root,
        lambda text: replace_once(text, "            && same_entry(expected[2], observed[2])", ""),
        root,
    )
    yield (
        "Native package publication may ignore the installation identity",
        root,
        lambda text: replace_once(text, "            && same_entry(expected[3], observed[3])", ""),
        root,
    )
    yield (
        "Shared package attachment may ignore the installed viewer root",
        root,
        lambda text: replace_once(
            text, "Some(current_viewer) if self.same(current_viewer) => {", "Some(_) => {"
        ),
        root,
    )
    yield (
        "Shared package attachment may ignore the installed source root",
        root,
        lambda text: replace_once(
            text, "source.while_current(observed_source, effect)", "source.while_current(Some(source), effect)"
        ),
        root,
    )
    package_bind = Path("crates/astrid-core/src/native_executable/package/binding.rs")
    yield (
        "Native MCP registration may accept a different descriptor name",
        package_bind,
        lambda text: replace_once(text, "if names_match {\n        Ok(selected)", "if !names_match {\n        Ok(selected)"),
        package_bind,
    )
    payload = Path("crates/astrid-mcp/src/server/command/payload_policy.rs")
    yield (
        "Native MCP package handoff may replace its descriptor with a lookup",
        payload,
        lambda text: replace_once(text, "Some(pin) => bound(pin),", "Some(_) => lookup(),"),
        payload,
    )
    command_path = Path("crates/astrid-capsule/src/engine/mcp/command_path/selection.rs")
    yield (
        "Native MCP package resolution may search PATH for an explicit relative command",
        command_path,
        lambda text: replace_once(text, "Ok(None) if bare => Choice::SearchPath,", "Ok(None) if !bare => Choice::SearchPath,"),
        command_path,
    )
    yield (
        "Native MCP package resolution may search PATH after a package error",
        command_path,
        lambda text: replace_once(text, "Err(error) => Choice::Refused(error),\n    }\n}", "Err(_) => Choice::SearchPath,\n    }\n}"),
        command_path,
    )
    command_grant = Path("crates/astrid-capsule/src/engine/mcp/command_grant.rs")
    yield (
        "Native MCP command grant may admit a different executable field",
        command_grant,
        lambda text: replace_once(text, "if grants[index].as_str() == command {", "if grants[index].as_str() != command {"),
        command_grant,
    )
    yield (
        "Native MCP command grant may lose an exact executable field",
        command_grant,
        lambda text: replace_once(text, "return true;", "return false;"),
        command_grant,
    )
    image = Path("crates/astrid-daemon/src/native_launch_gate/policy.rs")
    yield (
        "Native MCP descriptor execution may skip the first attempt",
        image,
        lambda text: replace_once(
            text, "let error = exec(&target);\n    if retryable(&error) {\n        retry(target)\n    } else {\n        error\n    }",
            "retry(target)",
        ),
        image,
    )
    yield (
        "Native MCP descriptor execution may retry a terminal error",
        image,
        lambda text: replace_once(text, "if retryable(&error) {", "if !retryable(&error) {"),
        image,
    )
    readiness = Path("crates/astrid-mcp/src/process_transport/launch_release_policy.rs")
    yield (
        "Native MCP custody acknowledgment may admit the wrong byte",
        readiness,
        lambda text: replace_once(text, "if byte == LINUX_LAUNCH_READY {", "if byte != LINUX_LAUNCH_READY {"),
        readiness,
    )
    gate = Path("crates/astrid-daemon/src/native_launch_gate/policy.rs")
    yield (
        "Native MCP gate may wait for release after failing to acknowledge custody",
        gate,
        lambda text: replace_once(text, "Ok(()) => wait(target),\n        Err(error) => error,", "Ok(()) => wait(target),\n        Err(_) => wait(target),"),
        gate,
    )
    executable_identity = Path("crates/astrid-core/src/native_executable/identity.rs")
    for component in ["device", "inode"]:
        other = "inode" if component == "device" else "device"
        yield (
            f"Native MCP executable matching may ignore the {component}",
            executable_identity,
            lambda text, other=other: replace_once(
                text, "    {\n        self.device == observed.device && self.inode == observed.inode",
                f"    {{\n        self.{other} == observed.{other}",
            ),
            executable_identity,
        )
    yield (
        "Native MCP gate may invoke the payload after an identity mismatch",
        executable_identity,
        lambda text: replace_once(
            text, "Ok((actual, payload)) if self.same_file(actual) => exec(payload, args),",
            "Ok((_, payload)) => exec(payload, args),",
        ),
        executable_identity,
    )
    environment = Path("crates/astrid-core/src/env_policy/native_payload.rs")
    yield (
        "Native MCP gate may receive an unscoped payload environment name",
        environment,
        lambda text: replace_once(text, "if gated {\n        key.push_str", "if !gated {\n        key.push_str"),
        environment,
    )
    budget = Path("crates/astrid-mcp/src/catalog_budget.rs")
    for label, original, weakened in [
        ("admit zero charge", "if bytes == 0 {\n            return false;\n        }", ""),
        ("retain the old balance after an accepted charge", "self.remaining = remaining;", "let _ = remaining;"),
        ("erase the balance after a rejected charge", "let Some(remaining) = self.remaining.checked_sub(bytes) else {\n            return false;", "let Some(remaining) = self.remaining.checked_sub(bytes) else {\n            self.remaining = 0;\n            return false;"),
    ]:
        yield (
            f"Native MCP catalog budget may {label}",
            budget,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            budget,
        )
    refresh = Path("crates/astrid-mcp/src/capabilities/client/refresh_policy.rs")
    for label, original, weakened in [
        ("elect a second refresh owner", "*self = Self::Dirty;\n            false", "*self = Self::Dirty;\n            true"),
        ("lose a coalesced refresh request", "*self = Self::Dirty;\n            false", "*self = Self::Running;\n            false"),
        ("leave the coalesced request pending after consuming it", "if matches!(self, Self::Dirty) {\n            *self = Self::Running;", "if matches!(self, Self::Dirty) {\n            *self = Self::Dirty;"),
    ]:
        yield (
            f"Native MCP catalog may {label}",
            refresh,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            refresh,
        )
    receipt = Path("crates/astrid-mcp/src/server/receipt_slot.rs")
    for label, original, weakened in [
        ("commit a catalog effect after retirement", "if self.retired { Err(input) } else { Ok(effect(input)) }", "Ok(effect(input))"),
        ("publish a late receipt without sealing it", "if self.retired {\n            seal(&receipt);\n        }", ""),
        ("replace a receipt without sealing the old writer", "if let Some(prior) = &self.receipt {\n            seal(prior);\n        }", ""),
        ("forget the retirement state", "self.retired = true;", "self.retired = false;"),
        ("leave an attached receipt unsealed", "if let Some(receipt) = &self.receipt {\n            seal(receipt);\n        }", ""),
    ]:
        yield (
            f"Native MCP registration may {label}",
            receipt,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            receipt,
        )
    pipe = Path("crates/astrid-mcp/src/process_transport/pipe_policy.rs")
    for label, original, weakened in [
        ("leave the writer open after retirement", "*self = Self::Sealed;", "*self = Self::Open;"),
        ("forward a write after retirement", "Self::Sealed => closed,", "Self::Sealed => write(input),"),
    ]:
        yield (
            f"Native MCP pipe may {label}",
            pipe,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            pipe,
        )
    gate = Path("crates/astrid-daemon/src/native_launch_gate/policy.rs")
    for label, original, weakened in [
        ("dispatch on a foreign byte", "Ok(byte) if byte == release => exec(program, arguments),", "Ok(byte) if byte != release => exec(program, arguments),"),
        (
            "dispatch after a read error",
            "Ok(_) => deny(),\n        Err(error) => error,",
            "Ok(_) => deny(),\n        Err(_) => exec(program, arguments),",
        ),
    ]:
        yield (
            f"Native payload gate may {label}",
            gate,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            gate,
        )
    launch_scope = Path("crates/astrid-capsule/src/engine/mcp/launch_scope.rs")
    yield (
        "MCP native startup loses the reserved owner and prepared start",
        launch_scope,
        lambda text: replace_once(text, "principal.ensures((uid, start), result)", "true"),
        Path("verification/hosted_mcp_peer.rs"),
    )
    yield (
        "MCP native startup uses system admission for a principal runtime",
        launch_scope,
        lambda text: replace_once(text, "RuntimeScope::Principal(uid) => principal(uid, start),", "RuntimeScope::Principal(_) => system(start),"),
        launch_scope,
    )
    current_start = Path("verification/hosted_mcp_peer.rs")
    yield (
        "MCP native startup accepts a same-name replacement registration",
        current_start,
        lambda text: replace_once(text, "{ if row.0 == insertion { Some(*row) } else { None } },", "{ Some(*row) },"),
        current_start,
    )
    catalog_update = Path("crates/astrid-mcp/src/server/catalog_update.rs")
    yield (
        "MCP tool-list publication ignores its origin connection",
        catalog_update,
        lambda text: replace_once(
            text,
            "    ensures\n        match installed {\n            Some(connection) => same.ensures((connection, origin), accepted),",
            "    ensures\n        match installed {\n            Some(_) => true,",
        ),
        current_start,
    )
    yield (
        "MCP tool-list publication loses the visible catalog on refusal",
        catalog_update,
        lambda text: replace_once(text, "*final(tools) == if accepted { replacement } else { *old(tools) },", "accepted ==> *final(tools) == replacement,"),
        current_start,
    )
    handoff = Path("crates/astrid-mcp/src/process_transport/cleanup_handoff.rs")
    yield (
        "MCP native cleanup may replace its first request",
        handoff,
        lambda text: replace_once(text, "*final(pending) == if changed { Some(mode) } else { *old(pending) }", "final(pending).is_some()"),
        current_start,
    )
    yield (
        "MCP native cleanup may notify again after the first request",
        handoff,
        lambda text: replace_once(text, "changed == old(pending).is_none(),", "true,").replace("if changed { Some(mode) }", "if old(pending).is_none() { Some(mode) }"),
        current_start,
    )
    activation = Path("crates/astrid-capsule/src/engine/mcp_cleanup.rs")
    yield (
        "MCP hook admission exposes a handle during retirement",
        activation,
        lambda text: replace_once(text, "    if matches!(phase, Phase::Open(_)) && !held {", "    if !held {"),
        activation,
    )
    yield (
        "MCP hook admission exposes a handle during activation",
        activation,
        lambda text: replace_once(text, "    if matches!(phase, Phase::Open(_)) && !held {", "    if matches!(phase, Phase::Open(_)) {"),
        activation,
    )
    yield (
        "MCP hook may select the peer of a replacement registration",
        Path("crates/astrid-mcp/src/server/tool_call.rs"),
        lambda text: replace_once(text, "    if current { peer(row) } else { None }", "    peer(row)"),
        Path("crates/astrid-mcp/src/server/tool_call.rs"),
    )
    yield (
        "MCP activation cleanup may complete while the guard is held",
        activation,
        lambda text: replace_once(text, "    !held && phase.finish(work)", "    phase.finish(work)"),
        activation,
    )
    yield (
        "MCP activation cleanup may lose the release observation",
        activation,
        lambda text: replace_once(text, "ensures !*final(held),", "ensures true,"),
        current_start,
    )
    launch_observation = Path("crates/astrid-mcp/src/process_transport/registration_receipt.rs")
    yield (
        "MCP startup may record the receipt of a different transport",
        launch_observation,
        lambda text: replace_once(text, "record.ensures((&started,), out.1)", "true"),
        current_start,
    )
    yield (
        "MCP retirement may lose the exact cleanup result",
        Path("crates/astrid-capsule/src/engine/mcp_cleanup.rs"),
        lambda text: replace_once(text, "reported == if !held", "reported.is_some() == if !held").replace("{ Some(result) } else { None },", "{ true } else { false },"),
        current_start,
    )
    journal = Path("crates/astrid-storage/src/principal_state/lifecycle/native_containment/policy.rs")
    for label, original, weakened in [
        ("replace the first record byte", "    record[0] = head;", "    record[0] = 0;"),
        ("complete a truncated record", "    let tail = source.remainder()?;", "    let tail = source.remainder().unwrap_or([0; 47]);"),
        ("invent a record at EOF", "let Some(head) = source.first()? else {\n        return Ok(None);", "let Some(head) = source.first()? else {\n        return Ok(Some([0; 48]));"),
        ("stop after one accepted record", "        result?;\n        found = true;", "        result?;\n        return Ok(true);"),
        ("ignore a failed record visit", "        result?;\n        found = true;", "        let _ = result;\n        found = true;"),
        ("visit different record bytes", "let result = visitor.visit(record);", "let result = visitor.visit([0; 48]);"),
        ("hide observed records from reconciliation", "        found = true;", "        found = false;"),
        ("accept a live containment record", "            Ok(false) => Self::Live(live_error()),", "            Ok(false) => Self::Quiescent,"),
        ("accept an uncertain containment record", "            Err(error) => Self::Uncertain(error),", "            Err(_) => Self::Quiescent,"),
        ("observe different scope bytes during reconciliation", "let status = self.0.observe(record);", "let status = self.0.observe([0; 48]);"),
        ("reset after an empty scan", "    if scan_records(reader, observer)? {", "    if !scan_records(reader, observer)? {"),
        ("reset after a failed scan", "    if scan_records(reader, observer)? {", "    if scan_records(reader, observer).unwrap_or(true) {"),
        ("skip resetting a verified nonempty journal", "        committed.reset()", "        Ok(())"),
        ("stage different bytes for an old record", "let result = self.writer.write(record);", "let result = self.writer.write(self.requested);"),
        ("append a different requested record", "let wanted = staging.requested;", "let wanted = [0; 48];"),
        ("append a duplicate record or omit a fresh record", "    if staging.found {", "    if !staging.found {"),
        ("append after a failed staging scan", "    scan_records(reader, staging)?;", "    let _ = scan_records(reader, staging);"),
        ("invert the exact retirement comparison", "let out = if keep_after_retirement(&record, &self.retired) {", "let out = if !keep_after_retirement(&record, &self.retired) {"),
        ("rewrite retained scope bytes during retirement", "            self.writer.retain(record)", "            self.writer.retain(self.retired)"),
        ("write the scope selected for retirement", "            self.writer.omit(record);", "            self.writer.retain(record)?;"),
        ("select an absent scope for retirement", "    if selected.found {", "    if !selected.found {"),
        ("observe a replacement for the selected retirement scope", "    if selected.found {\n        Ok(Some(requested))", "    if selected.found {\n        Ok(Some([0; 48]))"),
    ]:
        yield (
            f"Native containment journal may {label}",
            journal,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            journal,
        )
    yield (
        "Native containment recovery may clear after a failed scan",
        journal,
        lambda text: replace_once(text, "if scanned? {", "if scanned.unwrap_or(true) {"),
        journal,
    )
    yield (
        "Native containment may rename without synchronizing staged data",
        journal,
        lambda text: replace_once(text, "    publication.sync_file()?;\n", ""),
        journal,
    )
    yield (
        "Native containment may reverse the source and target of its journal replacement",
        journal,
        lambda text: replace_once(text, "publication.rename(staged, live)?;", "publication.rename(live, staged)?;"),
        journal,
    )
    yield (
        "Native containment may acknowledge a rename without a directory barrier",
        journal,
        lambda text: replace_once(text, "    publication.sync_directory()\n", "    Ok(())\n"),
        journal,
    )
    yield (
        "Native containment may suppress a directory synchronization failure",
        journal,
        lambda text: replace_once(text, "    publication.sync_directory()\n",
                                  "    let _ = publication.sync_directory();\n    Ok(())\n"),
        journal,
    )
    yield (
        "Native containment retirement may ignore the final identity byte",
        journal,
        lambda text: replace_once(text, "    while i < 48", "    while i < 47"),
        journal,
    )
    release = Path("crates/astrid-mcp/src/process_transport/launch_release_policy.rs")
    for label, original, weakened in [
        ("write the wrong byte", "sink.write_byte(LINUX_LAUNCH_RELEASE)", "sink.write_byte(0)"),
        ("acknowledge a zero-byte write", "WriteAttempt::Returned(Ok(_)) => Err(ReleaseError::Incomplete),", "WriteAttempt::Returned(Ok(_)) => Ok(()),"),
        ("lose the terminal write error", "WriteAttempt::Returned(Err(e)) => Err(ReleaseError::Io(e)),", "WriteAttempt::Returned(Err(_)) => Err(ReleaseError::Incomplete),"),
        ("acknowledge an interrupted write", "                continue;\n", "                return Ok(());\n"),
    ]:
        yield (
            f"Native payload release may {label}",
            release,
            lambda text, original=original, weakened=weakened: replace_once(text, original, weakened),
            release,
        )
    yield (
        "Native containment may release after failed durable publication",
        release,
        lambda text: replace_once(text, "launch.publish(scope)?;", "let _ = launch.publish(scope);"),
        release,
    )
    yield (
        "Native containment may publish without binding the reaper receipt",
        release,
        lambda text: replace_once(text, "bind(scope)?;", "let _ = bind(scope);"),
        release,
    )
    yield (
        "Native MCP may release a parked payload after lifetime cancellation",
        release,
        lambda text: replace_once(text, "    if live {\n        release(process)",
                                  "    if true {\n        release(process)"),
        release,
    )
    deferred = Path("verification/hosted_mcp_peer.rs")
    yield (
        "Native MCP deferred release may use a replaced registration",
        deferred,
        lambda text: replace_once(text, "        if *row == insertion { Some(()) } else { None }",
                                  "        Some(())"),
        deferred,
    )
    scope_wire = Path("crates/astrid-mcp/src/process_transport/linux_scope_wire.rs")
    yield (
        "Native containment may encode a different namespace device",
        scope_wire,
        lambda text: replace_once(text, "wire[20..28].copy_from_slice(&fields.device);",
                                  "wire[20..28].copy_from_slice(&fields.inode);"),
        scope_wire,
    )
    yield (
        "Native containment recovery may accept the zero PID",
        scope_wire,
        lambda text: replace_once(text, "if bytes[36] >= 128\n        || bytes[36] == 0 && bytes[37] == 0 && bytes[38] == 0 && bytes[39] == 0",
                                  "if bytes[36] >= 128"),
        scope_wire,
    )
    scope = Path("crates/astrid-mcp/src/process_transport/linux_scope_policy.rs")
    for name, valid, weakened in [
        ("a mismatched PID namespace", "!namespace_matches || observed_parent != Some(expected_monitor)", "observed_parent != Some(expected_monitor)"),
        ("a different monitor", "!namespace_matches || observed_parent != Some(expected_monitor)", "!namespace_matches"),
        ("an exited reaper", "if exited(&descriptor)? {", "if !exited(&descriptor)? {"),
        ("an uncertain reaper", "if exited(&descriptor)? {", "if exited(&descriptor).unwrap_or(false) {"),
        ("different reaper start ticks", "    Ok((start_ticks, descriptor))\n}", "    Ok((0, descriptor))\n}"),
    ]:
        yield (
            f"Native containment capture may admit {name}",
            scope,
            lambda text, valid=valid, weakened=weakened: replace_once(text, valid, weakened),
            scope,
        )
    yield (
        "Native containment capture may substitute the returned pidfd",
        scope,
        lambda text: replace_once(
            text,
            "&& out == match seen {\n                    Err(error) => Err(error),\n                    Ok(true) => Err(refused),\n                    Ok(false) => Ok((start_ticks, descriptor)),",
            "&& match seen {\n                    Err(error) => out == Err(error),\n                    Ok(true) => out == Err(refused),\n                    Ok(false) => out matches Ok((ticks, _)) && ticks == start_ticks,",
        ),
        Path("verification/hosted_mcp_peer.rs"),
    )
    poll = "    if observation.poll(descriptor)? {\n        return Ok(None);\n    }\n"
    reading = "    let ticks = observation.read(pid);\n"
    yield (
        "Native containment recovery may read a PID before polling its descriptor",
        scope,
        lambda text: replace_once(text, poll + reading, reading + poll),
        scope,
    )
    for label, replacement in [
        ("omit the second poll of that descriptor", ""),
        ("treat a failed second poll as exit", poll.replace("poll(descriptor)?", "poll(descriptor).unwrap_or(true)")),
    ]:
        yield (
            f"Native containment recovery may {label}",
            scope,
            lambda text, replacement=replacement: replace_once(text, reading + poll, reading + replacement),
            scope,
        )
    for name, valid, weakened in [
        ("foreign PID namespace", "return Err(wrong_namespace);", "return Ok(true);"),
        ("live matching reaper", "Some(ticks) => Ok(ticks != recorded_ticks),", "Some(_) => Ok(true),"),
    ]:
        yield (
            f"Native containment recovery may admit with a {name}",
            scope,
            lambda text, valid=valid, weakened=weakened: replace_once(text, valid, weakened),
            scope,
        )
    supervision = Path("crates/astrid-mcp/src/server/supervision_policy.rs")
    yield (
        "MCP supervisor may admit insertion after sealing",
        supervision,
        lambda text: replace_once(text, "        *final(shutdown) == Some(completion),", "        true,"),
        current_start,
    )
    for label, exact in [
        ("detached registry", "snapshot.0@ == old(running)@"),
        ("retained child receipts", "snapshot.1@ == receipts@"),
    ]:
        yield (
            f"MCP shutdown may lose the exact {label}",
            supervision,
            lambda text, exact=exact: replace_once(text, exact, "true"),
            current_start,
        )
    yield (
        "MCP shutdown may skip a detached child under a reused name",
        supervision,
        lambda text: replace_once(text, "Some(slot) if matches(slot, receipt) => None", "Some(_) => None"),
        supervision,
    )
    yield (
        "MCP supervisor may remember a different child receipt",
        supervision,
        lambda text: replace_once(text, "final(receipts)@ == old(receipts)@.push(observed)", "final(receipts)@.len() == old(receipts)@.len() + 1"),
        current_start,
    )
    invocation = Path("crates/astrid-cli/src/commands/mcp/server/invocation.rs")
    for label, original, changed in [
        ("requested tool", "call.parts() == (name,arguments)", "call.parts().1 == arguments"),
        ("normalized arguments", "call.parts() == (name,arguments)", "call.parts().0 == name"),
        ("consent input", "ensures pair == self.parts()", "ensures true"),
        ("encoded body", "ensures exists|b:B| encode.ensures((id,self.parts().0,self.parts().1),b)", "ensures exists|b:B| true"),
        ("published envelope", "&& #[trigger] send.ensures((TOOL_CALL_TOPIC,id,b),out)", "&& (exists|other:R| #[trigger] send.ensures((TOOL_CALL_TOPIC,id,b),other))"),
        ("operation topic", '"astrid.v1.request.mcp.tool.call"', '"astrid.v1.request.mcp.tools.list"'),
    ]:
        yield (
            f"broker tool invocation loses {label}", invocation,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            Path("verification/hosted_mrtr_context.rs"),
        )
    frames = Path("crates/astrid-uplink/src/frame_segments.rs")
    for label, original, changed in [
        ("payload", "body@ == bytes@.subrange(4, consumed as int)", "body.len() == consumed - 4"),
        ("boundary", "consumed == 4 + declared(bytes@)", "consumed >= 4 + declared(bytes@)"),
        ("offered bytes", "bytes@ == self.remaining().take(bytes.len() as int),\n            bytes.len()", "true,\n            bytes.len()"),
        ("advanced bytes", "if ok { old(self).remaining().skip(count as int) }", "if ok { final(self).remaining() }"),
    ]:
        yield (
            f"broker frame round trip loses {label}", frames,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            Path("verification/hosted_mrtr_context.rs"),
        )
    redemption = Path("crates/astrid-cli/src/commands/mcp/mrtr_redemption.rs")
    for label, original, changed in [
        ("exact broker outcome", "ensures reply == outcome,", "ensures true,"),
        ("successful settlement", "final(self).settled() == (old(self).settled() || outcome.is_ok())", "final(self).settled() ==> (old(self).settled() || outcome.is_ok())"),
        ("failed settlement", "final(self).settled() == (old(self).settled() || outcome.is_ok())", "(old(self).settled() || outcome.is_ok()) ==> final(self).settled()"),
        ("settlement digest", "final(self).id() == old(self).id()", "true"),
        ("duplicate refusal", "claim.is_some() == !old(entries)@.contains_key(digest)", "!old(entries)@.contains_key(digest) ==> claim.is_some()"),
        ("digest identity", "c.id() == digest && !c.settled()", "!c.settled()"),
        ("rollback eligibility", "c.id() == digest && !c.settled()", "c.id() == digest"),
        ("committed decision", "ensures yes == self.settled()", "ensures true"),
        ("retained deadline", "final(entries)@ == old(entries)@.insert(digest,expiry)", "final(entries)@.contains_key(digest)"),
        ("cancellation rollback", "else { old(entries)@.remove(self.id()) }", "else { final(entries)@ }"),
    ]:
        yield (
            f"broker replay fence loses {label}", redemption,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            Path("verification/hosted_mrtr_context.rs"),
        )
    context = Path("crates/astrid-cli/src/commands/mcp/mrtr_context.rs")
    context_trace = Path("verification/hosted_mrtr_context.rs")
    for label, original, changed, failure in [
        ("principal bytes", "digest.absorb(principal);", "digest.absorb(tool);", context),
        ("tool bytes", "digest.absorb(tool);", "digest.absorb(arguments);", context),
        ("argument bytes", "digest.absorb(arguments);", "digest.absorb(principal);", context),
        ("transcript guarantee", "ensures final(digest).bytes() ==", "ensures principal.len() > 0 ==> final(digest).bytes() ==", context_trace),
        ("principal uniqueness", "ensures p == q, t == u, a == b,", "ensures t == u, a == b,", context_trace),
        ("tool uniqueness", "ensures p == q, t == u, a == b,", "ensures p == q, a == b,", context_trace),
        ("argument uniqueness", "ensures p == q, t == u, a == b,", "ensures p == q, t == u,", context_trace),
        ("opened consent", "open.ensures((state,context),Ok(pending)) && redeem", "true && redeem", context_trace),
        ("claimed continuation", "&& redeem.ensures((state,),Ok(guard))", "&& true", context_trace),
        ("opening refusal", "open.ensures((state,context),Err(error)) ||", "true ||", context_trace),
    ]:
        yield (
            f"broker continuation loses {label}", context,
            lambda s, a=original, b=changed: replace_once(s, a, b), failure,
        )
    tool_call = Path("crates/astrid-mcp/src/server/tool_call.rs")
    for label, field, replacement in [
        ("fixed hook", 'call.parts().0@ == "astrid_hook_intercept"@', "true"),
        ("hook payload", "encode.ensures((action,payload),call.parts().1)", "true"),
        ("requested tool", "bound.parts().1 == call.parts().0", "true"),
        ("request arguments", "bound.parts().2 == call.parts().1", "true"),
        ("registration", "servers@.contains_key(k) && k@ == requested@", "servers@.contains_key(k)"),
        ("peer", "peer.ensures((&servers@[k],),Some(bound.parts().0))", "true"),
        ("send", "ensures send.ensures(self.parts(),out)", "ensures true"),
    ]:
        yield (
            f"MCP tool binding loses {label}", tool_call,
            lambda s, a=field, b=replacement: replace_once(s, a, b),
            Path("verification/hosted_mcp_peer.rs"),
        )
    cleanup = Path("crates/astrid-capsule/src/engine/mcp_cleanup.rs")
    for label, field, replacement in [
        ("registration target", "final(self).name() == Some(target@)", "true"),
        ("worker identity", "task.name() == old(self).name()", "true"),
        ("draining target", "final(self).name() == task.name()", "true"),
        ("duplicate start", "work.is_some() == ((*old(self)) is Open)", "((*old(self)) is Open) ==> work.is_some()"),
        ("rejected registration", "!accepted ==> *final(self) == *old(self)", "!accepted ==> true"),
        ("foreign completion", "completed == ((*old(self)) is Draining", "completed <== ((*old(self)) is Draining"),
        ("completion state", "completed ==> (*final(self)) is Done", "completed ==> true"),
    ]:
        yield (
            f"MCP cleanup loses {label}", cleanup,
            lambda s, a=field, b=replacement: replace_once(s, a, b),
            Path("verification/hosted_mcp_peer.rs"),
        )
    registration = Path("crates/astrid-capsule/src/engine/mcp_registration.rs")
    for label, field, replacement in [
        ("capsule", "registration(capsule@,", "registration(Seq::empty(),"),
        ("server", "server@, match principal", "Seq::empty(), match principal"),
        ("scope", "match principal { Some(uid) => Some(uid@), None => None }, generation),", "None, generation),"),
        ("generation", "None => None }, generation),", "None => None }, 0),"),
    ]:
        yield (
            f"MCP registration substitutes the {label}", registration,
            lambda s, a=field, b=replacement: replace_once(s, a, b), registration,
        )
    yield (
        "MCP lookup loses the zero generation registration", registration,
        lambda s: replace_once(s, "ensures result@ == registration(", "ensures generation > 0 ==> result@ == registration("), registration,
    )
    yield (
        "MCP lookup loses the registry generation", registration,
        lambda s: replace_once(s, "ensures exists|c:&str, p:Option<String>|", "ensures runtime.identity().1 != 0 ==> exists|c:&str, p:Option<String>|"),
        Path("verification/hosted_mcp_peer.rs"),
    )
    yield (
        "MCP registration permits decimal suffix collisions", registration,
        lambda s: replace_once(s, "ensures n == m,", "ensures true,"),
        Path("verification/hosted_mcp_peer.rs"),
    )
    peer = Path("crates/astrid-mcp/src/server/peer_selection.rs")
    for name, original, changed in [
        ("loses the requested registration", "k@ == requested@ && peer.ensures((&servers@[k],),Some(handle))", "peer.ensures((&servers@[k],),Some(handle))"),
        ("can substitute the connected handle", "peer.ensures((&servers@[k],),Some(handle))", "true"),
        ("can misreport a disconnected server", "peer.ensures((&servers@[k],),None)", "true"),
        ("can misreport a missing server", "servers@.contains_key(k) ==> k@ != requested@", "servers@.contains_key(k) ==> true"),
    ]:
        yield (
            f"MCP peer selection {name}", peer,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            Path("verification/hosted_mcp_peer.rs"),
        )

    policy = Path("crates/astrid-capsule/src/engine/mcp/network.rs")
    command = Path("crates/astrid-mcp/src/server/stdio_policy.rs")
    consumer = Path("verification/hosted_mcp_peer.rs")
    for name, source, original, changed, error in [
        ("ignores TCP peer restrictions", policy, "domains.is_empty() && listeners.is_empty() && peers.is_empty()", "domains.is_empty() && listeners.is_empty()", policy),
        ("may admit a trusted capsule", policy, "!settings.trusted && !settings.allow_network", "!settings.allow_network", consumer),
        ("may admit unrestricted networking", policy, "!settings.trusted && !settings.allow_network", "!settings.trusted", consumer),
        ("may reject an empty manifest", policy, "None => domains.len() > 0 || listeners.len() > 0 || peers.len() > 0", "None => true", consumer),
        ("widens the sandbox network flag", command, "builder.sandboxed(program,config,allow_network)", "builder.sandboxed(program,config,true)", command),
        ("retries a sandbox error directly", command, "builder.sandboxed(program,config,allow_network)",
         "match builder.sandboxed(program,config,allow_network) { Ok(t) => Ok(t), Err(_) => Ok(builder.direct(program,config)) }", command),
    ]:
        yield (
            f"native stdio launch {name}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b), error,
        )

    prefix = Path("crates/astrid-workspace/src/sandbox/prefix_policy.rs")
    for name, source, original, changed, error in [
        ("required platform failure yields a bare child", prefix, "Err(error) => Err(error)", "Err(_) => Ok(None)", prefix),
        ("invalid paths can skip their error", prefix, "return Err(error);", "let _ = error;", prefix),
        ("unwrapped selection need not be opted out", prefix, "policy is Off && after == checked", "after == checked", consumer),
        ("platform selection may substitute a prefix", prefix, "after == checked.push(Check::Platform(*config,Ok(prefix)))", "after.len() == checked.len()+1", consumer),
        ("assembler ignores the wrapper", command, "Ok(assembler.wrapped(prefix,child))", "Ok(assembler.bare(child))", command),
        ("assembler may act after refusal", command, "out == Err(e) && after == before", "out == Err(e)", consumer),
        ("wrapped arguments can be substituted", command, "after == before.push(Assembly::Wrapped(p,*child,t))", "after.len() == before.len()+1", consumer),
    ]:
        yield (
            f"sandbox prefix {name}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b), error,
        )

    linux = Path("crates/astrid-workspace/src/sandbox/bwrap_flags.rs")
    yield (
        "Bubblewrap launch options may appear after the option terminator",
        linux,
        lambda text: replace_once(text, "    args.append(&mut selected);\n    args.push(end);",
                                  "    args.push(end);\n    args.append(&mut selected);"),
        linux,
    )
    yield (
        "Bubblewrap insertion may drop the selected gate or report operands",
        linux,
        lambda text: replace_once(text, "    args.append(&mut selected);\n", ""),
        linux,
    )
    yield (
        "Bubblewrap may mount the native gate as writable",
        linux,
        lambda text: replace_once(text, 'LaunchOption::ReadOnlyFile { fd, target } => descriptor_args(true, fd, target, encode)',
                                  'LaunchOption::ReadOnlyFile { fd, target } => descriptor_args(false, fd, target, encode)'),
        linux,
    )
    macos = Path("crates/astrid-workspace/src/sandbox/seatbelt_profile.rs")
    for name, source, original, changed, error in [
        ("Linux shares network unconditionally", linux, 'if network { args.push(encode("--share-net")); }', 'args.push(encode("--share-net"));', linux),
        ("Linux loses the option terminator", linux, 'args.push(encode("--"));', 'args.push(encode("--die-with-parent"));', linux),
        ("Linux may change a mount argument", linux, "after.take(i) == before", "true", consumer),
        ("Linux may share without the explicit option", linux, 'network ==> encode.ensures(("--share-net",),after[i+1])', "true", consumer),
        ("Seatbelt allows networking with no grant", macos, "if network { profile.push_str(NETWORK); }", "profile.push_str(NETWORK);", macos),
        ("Seatbelt omits a trailing deny", macos, "PathRule::DenyWrite.append_group(&mut profile, self.injections);", "PathRule::Literal.append_group(&mut profile, self.injections);", macos),
        ("Seatbelt loses default deny", macos, "(deny default)", "(allow default)", consumer),
    ]:
        yield (
            f"platform network policy {name}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b), error,
        )

    literal = Path("crates/astrid-workspace/src/sandbox/path_literal.rs")
    for name, source, original, changed, error in [
        ("accepts a forbidden byte", literal, "return None;", "return Some(path);", literal),
        ("may substitute the selected path", literal, "value == path", "true", consumer),
        ("drops the hidden write deny", macos, 'rule.push_str("\\"))\\n(deny file-write*', 'rule.push_str("\\"))\\n(deny file-read*', macos),
    ]:
        yield (
            f"sandbox path rule {name}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b), error,
        )

    # Change the implementation and its contract together. The caller must
    # independently distinguish an exact file from a recursive subtree.
    yield (
        "sandbox path rule changes a literal into a subtree", macos,
        lambda s: s.replace('Self::Literal => "    (literal', 'Self::Literal => "    (subpath'),
        consumer,
    )

    for name, original, changed in [
        ("moves a hidden ancestor after grants", "if grant_below { scoped.push(path); }", "if !grant_below { scoped.push(path); }"),
        ("drops an ordered entry", "self.render(paths[i])", "self.render(paths[0])"),
        ("uses read grants as write grants", "profile, self.extra_writes);", "profile, self.extra_reads);"),
        ("writes a subtree deny for injected files", "PathRule::DenyWrite.append_group", "PathRule::Hide.append_group"),
    ]:
        yield (
            f"Seatbelt path groups {name}", macos,
            lambda s, a=original, b=changed: replace_once(s, a, b), macos,
        )
    yield (
        "Seatbelt path groups widen metadata literals in contract and implementation", macos,
        lambda s: replace_once(
            replace_once(s, "PathRule::Literal.group(self.ancestors", "PathRule::Subpath.group(self.ancestors"),
            "PathRule::Literal.append_group(&mut profile, self.ancestors)",
            "PathRule::Subpath.append_group(&mut profile, self.ancestors)",
        ),
        consumer,
    )

    for name, original, changed in [
        ("reverses the root comparison", "C::below(self.writable_root, path)", "C::below(path, self.writable_root)"),
        ("skips read grants", "includes_grant::<C>(self.extra_reads, path)", "false"),
        ("uses metadata as a write grant", "includes_grant::<C>(self.extra_writes, path)", "includes_grant::<C>(self.ancestors, path)"),
        ("omits injected targets", "includes_grant::<C>(self.injections, path)", "false"),
        ("tests only the first path", "if C::below(paths[i], root)", "if C::below(paths[0], root)"),
    ]:
        yield (
            f"Seatbelt grant classification {name}", macos,
            lambda s, a=original, b=changed: replace_once(s, a, b), macos,
        )
    yield (
        "Seatbelt grant classification treats metadata as a grant in contract and implementation", macos,
        lambda s: replace_once(
            replace_once(s, "any_below::<C>(self.extra_writes@, root)", "any_below::<C>(self.ancestors@, root)"),
            "includes_grant::<C>(self.extra_writes, path)", "includes_grant::<C>(self.ancestors, path)",
        ),
        consumer,
    )
