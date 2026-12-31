"""Mutations of mount lease expiry, renewal and reply flush that must fail in a proof consumer."""

from pathlib import Path

from .common import LEASE_CALLBACK, LEASE_DEADLINE_SAMPLE, replace_once

def consumer_defects():
    yield (
        "replacement mount refusal uses the retired connection issuer",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "        gate,deadline,connection,stream,issuing,reply,stale,limit,v1,v2,writes,flushes,",
            "        gate,deadline,connection,stream,retired,reply,stale,limit,v1,v2,writes,flushes,",
        ),
    )
    yield (
        "mount connection acknowledges while another actor still holds its permit",
        Path("verification/hosted_mount_listener.rs"),
        lambda source: replace_once(
            source,
            """            crate::hosted_runtime_work::refuse_mismatched_mount_drain(
                callbacks, connections, true, true, closed,
            )""",
            """            Some(closed)""",
        ),
    )
    yield (
        "mount reply receipt drops the checked issuing lease",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "        Ok(Some(receipt)) => (Ok(Some((selected,receipt))),bytes,consumed),",
            "        Ok(Some(_receipt)) => (Ok(Some((selected,0))),bytes,consumed),",
        ),
    )
    yield (
        "mount reply encoding treats another connection as the issuer",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "    let selected = select_connection_reply(&connection,stream,BoundReply::new(issuing,reply),",
            "    let selected = select_connection_reply(&issuing,stream,BoundReply::new(issuing,reply),",
        ),
    )
    yield (
        "native mount connection accepts a reply issued to another lease",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "    if matches(connection, &bound.lease) { Some(SelectedConnectionReply::new(stream, bound)) } else { None }",
            "    let _ = matches(connection, &bound.lease);\n    Some(SelectedConnectionReply::new(stream, bound))",
        ),
    )
    yield (
        "mount refusal transport error replaces the admitted frame prefix",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "        Err(error) => (Err(Err(error)),bytes,consumed),",
            "        Err(error) => (Err(Err(error)),Ghost(Seq::new(bytes@.len(), |_:int| 255u8)),consumed),",
        ),
    )
    yield (
        "mount refusal transport error discards admitted write evidence",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "        Err(error) => (Err(Err(error)),bytes,consumed),",
            "        Err(error) => (Err(Err(error)),Ghost(Seq::empty()),consumed),",
        ),
    )
    yield (
        "ordinary encoded mount refusal acknowledges a different lease",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "        Ok(receipt) => (Ok(receipt),bytes,consumed),",
            "        Ok(receipt) => (Ok(receipt.map(|_| 0u64)),bytes,consumed),",
        ),
    )
    yield (
        "ordinary mount refusal acknowledges a denied flush",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "        Ok(false) => Ok(None),",
            "        Ok(false) => Ok(Some(frame.lease)),",
        ),
    )
    yield (
        "stale refusal flush accepts bytes observed behind a closed gate",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "        let (open,accepted) = writes[i];\n        if !open { return None; }",
            "        let (_,accepted) = writes[i];",
        ),
    )
    yield (
        "mount refusal flush treats the current deadline sample as always live",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "            { (within_idle,now) },\n"
            "            || -> (result:R) ensures flush.ensures((frame.lease,),result)",
            "            { (true,now) },\n"
            "            || -> (result:R) ensures flush.ensures((frame.lease,),result)",
        ),
    )
    yield (
        "mount refusal flush accepts an incomplete frame",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "    if !complete { return None; }\n    assert(sent@ == frame.prefix@ + frame.body@);",
            "    let _ = complete;",
        ),
    )
    yield (
        "mount refusal repeats body bytes accepted on the prior poll",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "    poll_encoded_refusal_slice(gate,deadline,frame,&suffix,within_idle,now,poll,deny)",
            "    let original = ReplyCursor::new(&frame.prefix,frame.body.as_slice()).accept_write(4).ok().unwrap();\n"
            "    poll_encoded_refusal_slice(gate,deadline,frame,&original,within_idle,now,poll,deny)",
        ),
    )
    yield (
        "mount refusal repeats the prefix bytes accepted on the prior poll",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "    poll_encoded_refusal_slice(gate,deadline,frame,&remaining,within_idle,now,poll,deny)",
            "    let original = ReplyCursor::new(&frame.prefix,frame.body.as_slice());\n"
            "    poll_encoded_refusal_slice(gate,deadline,frame,&original,within_idle,now,poll,deny)",
        ),
    )
    yield (
        "encoded stale mount refusal polls after the callback gate closes",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "    // The native actor holds the work mutex across the guarded callback.\n    let open = gate.while_open(|| ()).is_some();\n    let observed = if !open { None } else if frame.requires_live {",
            "    // The native actor holds the work mutex across the guarded callback.\n    let open = gate.while_open(|| ()).is_some();\n    let observed = if !open && frame.requires_live { None } else if frame.requires_live {",
        ),
    )
    yield (
        "read-only callback reply frames bytes for a replacement lease",
        Path("verification/hosted_mount_refusal.rs"),
        lambda source: replace_once(
            source,
            "    encode_reply_frame(BoundReply::new(lease,reply),stale,v1,v2,limit)",
            "    encode_reply_frame(BoundReply::new(0u64,reply),stale,v1,v2,limit)",
        ),
    )
    yield (
        "fixed mount refusal swaps code and message on the wire",
        Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
        lambda source: replace_once(
            source,
            "            code: code.to_owned(),\n            message: message.to_owned(),",
            "            code: message.to_owned(),\n            message: code.to_owned(),",
        ),
    )
    yield (
        "failed read-only renewal replaces the fixed stale message",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
        lambda source: replace_once(
            source,
            '    else { ("stale-lease", stale) }',
            '    else { ("stale-lease", "lease unavailable") }',
        ),
    )
    yield (
        "sampled mount renewal reports success after its deadline closed",
        LEASE_DEADLINE_SAMPLE,
        lambda source: replace_once(
            source,
            "        { replacement });\n        self.monotonic.is_some()",
            "        { replacement });\n        true",
        ),
    )
    yield (
        "read-only refusal ignores a failed renewal under an admitted permit",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
        lambda source: replace_once(
            source,
            "        Some(permit) => renew(lease, &permit),",
            "        Some(permit) => { let _ = renew(lease, &permit); true },",
        ),
    )
    yield (
        "callback admission rewrites a read-only refusal as unauthorized",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "    (id, admit(lease, live, authenticated, writable, operation))",
            "    let decision = admit(lease, live, authenticated, writable, operation);\n"
            "    (id, match decision { Admission::ReadOnly => Admission::Unauthorized, other => other })",
        ),
    )
    yield (
        "mount reply cancellation loses the already admitted byte count",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "if wake.cancelled { return (Ok(false),Ghost(sent),Ghost(i as nat)); }",
            "if wake.cancelled { return (Ok(false),Ghost(Seq::empty()),Ghost(i as nat)); }",
        ),
    )
    yield (
        "mount callback renewal may discard the admitted permit",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
        lambda text: replace_once(
            text,
            "    renew(lease, &permit);\n    Some(permit)",
            "    renew(lease, &permit);\n    None",
        ),
    )
    yield (
        "mounted reply polls through a fresh gate after its own gate sealed",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "    let observed = gate.while_open(|| -> (out:Option<Option<(Option<Result<T,u8>>,",
            "    let observed = crate::runtime_work_state::State::new().while_open(|| -> (out:Option<Option<(Option<Result<T,u8>>,",
        ),
    )
    yield (
        "mount reply clock samples a cutoff unrelated to the held lease",
        LEASE_DEADLINE_SAMPLE,
        lambda source: replace_once(
            source,
            "let (within_idle, now) = sample(self.monotonic);",
            "let (within_idle, now) = sample(None);",
        ),
    )
    yield (
        "expired mount lease may reopen a closed idle deadline",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "            final(self).monotonic == if live { old(self).monotonic } else { None },",
            "",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "sampled mount renewal installs a cutoff without a live observation",
        LEASE_DEADLINE_SAMPLE,
        lambda source: replace_once(
            source,
            "                && final(self).monotonic == if old(self).monotonic.is_some()\n"
            "                    && (ClockObservation { within_idle: reading.0, now: reading.1,\n"
            "                        expires: old(self).epoch_secs }).valid() {",
            "                && final(self).monotonic == if true {",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount liveness probe may report a sample the gate never took",
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
        lambda source: replace_once(
            source,
            "            !self.parts().0 ==> (result matches Some(value) && poll.ensures((), value)),",
            "            !self.parts().0 ==> result.is_some(),",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "withheld mount reply may surface an ungated transport result",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "    ensures result == match observed {\n        Some(value) => value,\n        None => None,\n    },",
            "    ensures true,",
        ),
        Path("verification/hosted_mount_reply_expiry.rs"),
    )
    yield (
        "sealed mount reply forgets the previously admitted short write",
        Path("verification/hosted_mount_reply_expiry.rs"),
        lambda source: replace_once(
            source,
            "let Ok(remaining) = cursor.accept_write(count as usize) else {",
            "let Ok(remaining) = cursor.accept_write(0) else {",
        ),
    )
    yield (
        "pending native mount reply poll advances the accepted byte count",
        Path("verification/hosted_mount_reply_expiry.rs"),
        lambda source: replace_once(
            source,
            "            assert(accepted_reply_bytes(progress@, (index + 1) as nat) == written);",
            "            written = written.saturating_add(1);",
        ),
    )
    yield (
        "sealed mount flush reports a completed client reply",
        Path("verification/hosted_mount_reply_sealed_flush.rs"),
        lambda source: replace_once(
            source,
            "    assert(!flushes@[0].permits());\n    result",
            "    assert(!flushes@[0].permits());\n    (Ok(true), result.1, result.2)",
        ),
    )
    yield (
        "mounted reply accepts a flush using a different deadline observation",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            " || wake.cutoff != deadline.epoch_secs",
            "",
        ),
    )
    yield (
        "mounted reply treats a pending flush as successful",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "        if let Some(completed) = ready {",
            "        if let Some(completed) = Some(ready.unwrap_or(Ok(()))) {",
        ),
    )
    yield (
        "resumed mount reply flush ignores the sampled idle cutoff",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "            wake.within_idle, wake.now,",
            "            true, wake.now,",
        ),
    )
    yield (
        "partial mount body may bypass a fresh expired observation",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(source,
            "    let later = deadline.observe_then_poll(false,expired_now,|| 2u64);",
            "    let later = deadline.observe_then_poll(true,body_now,|| 2u64);"),
    )
    yield (
        "partial mount reply may advance by a different byte count",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(source,
            "ReplyCursor::new(prefix,body).accept_write(accepted)",
            "ReplyCursor::new(prefix,body).accept_write(1)"),
    )
    yield (
        "mount stale frame may flush a nonconstant notice after expiry",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(source,
            "        storage_callback::poll_reply(requires_live,\n"
            "            || -> (marker: u64) ensures marker == 1 { 1 },",
            "        storage_callback::poll_reply(false,\n"
            "            || -> (marker: u64) ensures marker == 1 { 1 },"),
    )
    yield (
        "mount refusal flush ignores expiry",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "        deadline.observe_then_poll(false, now, flush)",
            "        deadline.observe_then_poll(true, now, flush)",
        ),
        Path("verification/hosted_mount_reply.rs"),
    )
    yield (
        "mount reply flush skips frame completion",
        Path("verification/hosted_mount_reply_sealed_flush.rs"),
        lambda source: replace_once(
            source,
            "    if !complete { return None; }\n    let result = gate.while_open(flush)?;",
            "    let result = gate.while_open(flush)?;",
        ),
        Path("verification/hosted_mount_reply.rs"),
    )
    yield (
        "mount reply can accept a count beyond the offered prefix",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "            (result matches Err(ReplyWriteError::Overrun)) == (written as int > self.offered_len()),\n"
            "            result matches Ok(cursor) ==> 0 < written as int <= self.offered_len()",
            "            result matches Ok(cursor) ==> 0 < written as int",
        ),
        Path("verification/hosted_mount_reply.rs"),
    )
