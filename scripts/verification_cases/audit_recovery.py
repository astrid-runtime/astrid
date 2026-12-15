"""Proof mutations for audit append replay and index binding."""

from pathlib import Path

from .audit_intent_cases import audit_intent_cases
from .audit_projection_cases import audit_projection_cases
from .audit_capture_cases import audit_capture_cases
from .common import replace_once


def audit_append_replay():
    guest_audit = Path("verification/hosted_guest_audit.rs")
    yield (
        "audit startup can publish the version after a failed rebuild",
        guest_audit,
        lambda s: replace_once(
            s, 'rebuilt,"audit:http_pending_meta"', 'Ok::<(),u8>(()),"audit:http_pending_meta"',
        ),
        guest_audit,
    )
    yield (
        "audit startup can ignore a failed projection",
        guest_audit,
        lambda s: replace_once(s, "after_write(index_address,recovered,", "after_write(index_address,Ok(()),"),
        guest_audit,
    )
    replay = Path("crates/astrid-audit/src/storage/replay.rs")
    consumer = Path("verification/hosted_audit_replay.rs")
    replay = Path("crates/astrid-audit/src/storage/replay.rs")
    yield (
        "audit restart projection can accept a conflicting readback", replay,
        lambda s: replace_once(s, "if installed? { Ok(()) } else { Err(conflict()) }", "if installed? { Ok(()) } else { Ok(()) }"),
        replay,
    )
    for label, old, new in [
        ("may substitute the write result", "ensures cas.ensures((self.namespace, self.key, self.expected, self.next), out)", "ensures true"),
        ("may skip conflict readback", "out.is_none() == swapped", "swapped ==> out.is_none()"),
        ("may substitute the conflict read result", "out matches Some(value) ==> read.ensures((self.namespace, self.key), value)", "true"),
        ("may confirm different bytes", "matched == (current matches", "matched <== (current matches"),
        ("may reject installed bytes", "matched == (current matches", "matched ==> (current matches"),
    ]:
        yield f"audit append replay {label}", replay, lambda s, a=old, b=new: replace_once(s, a, b), consumer

    for label, old, new in [
        ("writes another key", "cas(self.namespace, self.key, self.expected, self.next)", "cas(self.namespace, self.namespace, self.expected, self.next)"),
        ("checks the replacement as prior state", "cas(self.namespace, self.key, self.expected, self.next)", "cas(self.namespace, self.key, Some(self.next), self.next)"),
        ("reads another namespace", "Some(read(self.namespace, self.key))", "Some(read(self.key, self.key))"),
    ]:
        yield f"audit append replay {label}", replay, lambda s, a=old, b=new: replace_once(s, a, b), replay


def audit_index_binding():
    binding = Path("crates/astrid-audit/src/storage/binding.rs")
    consumer = Path("verification/hosted_audit_index.rs")
    census = Path("crates/astrid-audit/src/storage/binding/census.rs")
    yield (
        "audit index version can publish before mixed page settlement", consumer,
        lambda text: replace_once(
            text, "publish_rebuilt_pending_index(rebuilt.map(|_| ()))",
            "publish_rebuilt_pending_index(Ok(()))",
        ),
        consumer,
    )
    yield (
        "audit index can suppress a row absent from the legacy replay set", consumer,
        lambda text: replace_once(
            text, "{ legacy.contains(id) },",
            "{ true },",
        ),
        consumer,
    )
    scan = Path("verification/hosted_audit_index/checkpoint_scan.rs")
    range_proof = Path("verification/hosted_audit_index/range.rs")
    traversal = Path("verification/hosted_audit_index/traversal.rs")
    yield (
        "audit page decoder can substitute a different receipt at settlement", traversal,
        lambda text: replace_once(text, "page = key.accept(id);", "page = key.accept(0);"),
        traversal,
    )
    yield (
        "audit continuation transcript can shift its next page offsets", traversal,
        lambda text: replace_once(
            text, "==> #[trigger] following[i] == traversal_pages(keys,limit)[offset+i]",
            "==> #[trigger] following[i] == traversal_pages(keys,limit)[offset+i+1]",
        ),
        traversal,
    )
    yield (
        "audit snapshot settlement can shift the decoded row offset", traversal,
        lambda text: replace_once(
            text, "let i = j-offsets[last-1];",
            "let i = j-offsets[last-1]+1;",
        ),
        traversal,
    )
    yield (
        "audit index can publish without settling the snapshot pages", traversal,
        lambda text: replace_once(
            text, "let result = settle_all_mixed_pages(pages,writes,legacy_rows);",
            "let result = Ok(b'1');",
        ),
        traversal,
    )
    yield (
        "audit index publication can ignore a failed earlier page", traversal,
        lambda text: replace_once(text, "let _ = settled?;", "let _ = settled;"),
        traversal,
    )
    yield (
        "audit index traversal can skip a key between pages", traversal,
        lambda text: replace_once(
            text, "traversal_pages(keys.take(keys.len()-count),limit)",
            "traversal_pages(keys.take((keys.len()-count-1) as int),limit)",
        ),
        traversal,
    )
    yield (
        "audit key enumeration can skip the selected checkpoint scan", scan,
        lambda text: replace_once(
            text, "root,&start,&end,staged,owner,state,probe,read,version,validate,source,Ghost(target),present,",
            "None,&start,&end,staged,owner,state,probe,read,version,validate,source,Ghost(target),present,",
        ),
        scan,
    )
    yield (
        "audit checkpoint projection can substitute an empty result", scan,
        lambda text: replace_once(
            text, "super::range::collect_visible_audit_index_key(&keys,scope,namespace,prefix,full_prefix,Ghost(logical),decode)",
            "Ok(Vec::new())",
        ),
        scan,
    )
    yield (
        "audit checkpoint traversal can omit its selected root", scan,
        lambda text: replace_once(
            text, "scan_interval(root,start,end,fetch)", "scan_interval(None,start,end,fetch)",
        ),
        scan,
    )
    yield (
        "audit checkpoint decoder can read another owner during a durable retry", range_proof,
        lambda text: replace_once(
            text, "read_captured_audit_object(p,key,state,probe,read,Ghost(records))",
            "read_captured_audit_object(&0u64,key,state,probe,read,Ghost(records))",
        ),
        range_proof,
    )
    yield (
        "audit durable read can discard its selected record", range_proof,
        lambda text: replace_once(
            text, "crate::read_admission::owned_read(shared)",
            "crate::read_admission::owned_read(Ok(None))",
        ),
        range_proof,
    )
    yield (
        "audit checkpoint lookup can substitute a foreign owner", range_proof,
        lambda text: replace_once(
            text, "crate::checkpoint_record::owner_page(staged,owner,page,version,load,",
            "crate::checkpoint_record::owner_page(staged,&0u64,page,version,load,",
        ),
        range_proof,
    )
    yield (
        "audit native scan can capture another owner's header", range_proof,
        lambda text: replace_once(
            text, "crate::root_capture::with_header(owner,capture,read)",
            "crate::root_capture::with_header(0,capture,read)",
        ),
        range_proof,
    )
    yield (
        "audit native range can ignore the recovered overlay", range_proof,
        lambda text: replace_once(
            text, "apply_snapshot(overlay,&start,&end,&mut keys);",
            "apply_snapshot(None,&start,&end,&mut keys);",
        ),
        range_proof,
    )
    yield (
        "audit native text collection can strip the wrong storage scope", range_proof,
        lambda text: replace_once(
            text, "collect_text(keys,strip,decode,", "collect_text(keys,0,decode,",
        ),
        range_proof,
    )
    yield (
        "audit scope projection can omit matching retained keys", range_proof,
        lambda text: replace_once(
            text, "crate::audit_binding::project_system_page(keys,namespace,full_prefix)",
            "crate::audit_binding::project_system_page(Vec::new(),namespace,full_prefix)",
        ),
        range_proof,
    )
    yield (
        "audit scope can lose the first byte of a matching logical key", range_proof,
        lambda text: replace_once(
            text, "key,namespace.spec_bytes(),full_prefix.spec_bytes()) == Some(suffix),",
            "key,namespace.spec_bytes(),full_prefix.spec_bytes()) == Some(suffix.skip(1)),",
        ),
        range_proof,
    )
    yield (
        "audit index loop can disregard a failed row acknowledgement", consumer,
        lambda text: replace_once(
            text, "let acknowledged = pending.acknowledge(observed);",
            "let acknowledged = pending.acknowledge(Ok::<(),u8>(()));",
        ),
        consumer,
    )
    page = Path("crates/astrid-audit/src/storage/binding/rebuild_page.rs")
    session_page = Path("crates/astrid-audit/src/storage/binding/session_page.rs")
    yield (
        "audit session key can pass the wrong suffix to receipt decoding", session_page,
        lambda text: replace_once(text, "bytes.split_at(start);", "bytes.split_at(at);"),
        session_page,
    )
    yield (
        "audit page can return while a persisted row is still pending", session_page,
        lambda text: replace_once(
            text, "SessionPageStep::Key(SessionPageKey { page:self,key })",
            "SessionPageStep::Complete(self.rows)",
        ),
        session_page,
    )
    yield (
        "audit rebuild read can substitute the fixed page budget", page,
        lambda text: replace_once(text, "read(session,cursor,REBUILD_PAGE_LIMIT)", "read(session,cursor,0)"),
        page,
    )
    yield (
        "audit index can silently stop despite a settled continuation cursor", page,
        lambda text: replace_once(text, "Some(read(session,key))", "None"),
        page,
    )
    yield (
        "audit index can resume a page after a failed write", page,
        lambda text: replace_once(text, "        result?;", "        let _ = result;"),
        page,
    )
    yield (
        "audit index rebuild can enumerate after a failed clear", consumer,
        lambda text: replace_once(
            text, "after_write((),cleared,", "after_write((),Ok::<(),u8>(()),",
        ),
        consumer,
    )
    yield (
        "audit index rebuild can advance past a failed row", consumer,
        lambda text: replace_once(
            text, "after = rebuild_audit_row(row,updated);",
            "after = rebuild_audit_row(row,Ok(()));",
        ),
        consumer,
    )
    yield (
        "audit index rebuild can apply an already replayed receipt", binding,
        lambda text: replace_once(
            text, "if seen(&entry) { None } else { Some(entry) }",
            "if seen(&entry) { Some(entry) } else { Some(entry) }",
        ),
        binding,
    )
    yield (
        "audit index rebuild can suppress a receipt after a failed legacy update", consumer,
        lambda text: replace_once(
            text, "after_write(legacy,legacy_result,", "after_write(legacy,Ok::<(),u8>(()),",
        ),
        consumer,
    )
    yield (
        "audit index rebuild can reset the cursor when requesting the next page", consumer,
        lambda text: replace_once(
            text, "pending_rebuild_read(session,cursor,", "pending_rebuild_read(session,None,",
        ),
        consumer,
    )
    yield (
        "audit index page can select a different session prefix", binding,
        lambda text: replace_once(
            text, 'let prefix = system_key(session,"");', 'let prefix = system_key("","");',
        ),
        binding,
    )
    yield (
        "audit index row can substitute its persisted cursor", binding,
        lambda text: replace_once(
            text, "cursor == key\n            && read.ensures", "read.ensures",
        ),
        consumer,
    )
    yield (
        "audit index continuation can include the already processed key", consumer,
        lambda text: replace_once(
            text, "== crate::kv_page::page(keys.take(processed),None,limit),",
            "== crate::kv_page::page(keys.take(processed+1),None,limit),",
        ),
        consumer,
    )
    yield (
        "audit index continuation can omit its next unprocessed key", consumer,
        lambda text: replace_once(
            text, "==> #[trigger] crate::kv_page::page(keys,Some(cursor),limit)[i] == keys[remaining-1-i],",
            "==> #[trigger] crate::kv_page::page(keys,Some(cursor),limit)[i] == keys[remaining-2-i],",
        ),
        consumer,
    )
    yield (
        "audit index can advance past one extra row after applying a page", consumer,
        lambda text: replace_once(
            text, "let next_remaining = remaining-count;\n        0 <= next_remaining",
            "let next_remaining = remaining-count-1;\n        0 <= next_remaining",
        ),
        consumer,
    )
    yield (
        "audit index continuation can report exhaustion with one row remaining", consumer,
        lambda text: replace_once(
            text, "== (remaining == 0),", "== (remaining <= 1),",
        ),
        consumer,
    )
    yield (
        "audit session census can pass the index suffix to the session decoder", census,
        lambda text: replace_once(
            text, "let prefix = key.split_at(index).0;", "let prefix = key.split_at(index).1;",
        ),
        binding,
    )
    yield (
        "audit session census can decode a substitute canonical session", census,
        lambda text: replace_once(
            text, "let out = astrid_core::uuid_text::decode_compatible(text,legacy);",
            "let out = Ok([0u8;16]);",
        ),
        binding,
    )
    yield (
        "audit session census can omit the chain-head index", census,
        lambda text: replace_once(
            text, "    collect_census_source(heads,&mut sessions,&decode);", "",
        ),
        binding,
    )
    yield (
        "audit session census can read the same namespace for every source", census,
        lambda text: replace_once(
            text, "    SESSION_CENSUS_NAMESPACES[index]\n", "    SESSION_CENSUS_NAMESPACES[0]\n",
        ),
        binding,
    )
    yield (
        "audit legacy census can discard successfully decoded IDs", consumer,
        lambda text: replace_once(text, "Some(ids) => Ok(ids),", "Some(_ids) => Ok(Vec::new()),"),
        consumer,
    )
    yield (
        "audit legacy replay can omit an addressed receipt", binding,
        lambda text: replace_once(text, "    Ok(found?.map(apply))", "    Ok(None)"),
        binding,
    )
    yield (
        "audit legacy replay can omit a successfully applied receipt from its replay set", binding,
        lambda text: replace_once(text, "    replayed.insert(id);", "    let _ = id;"),
        binding,
    )
    yield (
        "audit legacy census can address a different session",
        consumer,
        lambda text: replace_once(
            text, 'intent_address("audit:session_index",key,',
            'intent_address("audit:session_index","other-session",',
        ),
        consumer,
    )
    batch_commit = Path("crates/astrid-audit/src/log/batch_commit.rs")
    yield (
        "hosted audit batch budget can omit the shared operation overhead", batch_commit,
        lambda text: replace_once(text, "let available = maximum - overhead;", "let available = maximum;"),
        batch_commit,
    )
    admission = Path("crates/astrid-kernel/src/audit_sink/admission_state.rs")
    yield (
        "hosted restart can accept an oversized audit page", admission,
        lambda text: replace_once(text, "if page.len() > limit { Err(oversize()) } else { Ok(page) }", "Ok(page)"),
        admission,
    )
    yield (
        "hosted restart can settle against a different append count", admission,
        lambda text: replace_once(
            text, "reconcile_page(results,self.count,self.cursor,wrong)",
            "reconcile_page(results,0,self.cursor,wrong)",
        ),
        admission,
    )
    yield (
        "hosted restart can read with an unacknowledged cursor", admission,
        lambda text: replace_once(text, "    read(after,limit)", "    read(None,limit)"),
        admission,
    )
    yield (
        "hosted restart can release its producer log while receipts remain", admission,
        lambda text: replace_once(
            text, "if remaining == 0 { Ok(Self(log)) } else { Err(pending) }", "Ok(Self(log))",
        ),
        admission,
    )
    yield (
        "audit batch can acknowledge a refused storage apply", batch_commit,
        lambda text: replace_once(
            text, "Ok(atomic_acknowledgements(count,applied(result?)))",
            "let _ = applied(result?); Ok(atomic_acknowledgements(count,true))",
        ),
        batch_commit,
    )
    hosted_audit = Path("verification/hosted_guest_audit.rs")
    yield (
        "audit restart can advance after its changed root was refused", hosted_audit,
        lambda text: replace_once(
            text, "else { return Err(1); };\n    assert(acks.len() == responses.len());",
            "else { return Ok(Some(0)); };\n    assert(acks.len() == responses.len());",
        ),
        hosted_audit,
    )
    yield (
        "audit restart can validate a different root commit",
        hosted_audit,
        lambda text: replace_once(
            text, "validate(prior,commit,receipt)", "validate(prior,receipt.commit,receipt)",
        ),
        hosted_audit,
    )
    yield (
        "audit restart can ignore a failed durable frontier",
        hosted_audit,
        lambda text: replace_once(
            text, "{ frontier });", "{ Ok(()) });",
        ),
        hosted_audit,
    )
    exact = "out == if self.matches(at) { Ok(row) } else { Err(()) }"
    for label, weakened in [
        ("may substitute an admitted row", "out.is_ok() == self.matches(at)"),
        ("may bypass the entry identity", f"(({exact}) || (self is Entry && out == Ok(row)))"),
        ("may bypass the session identity", f"(({exact}) || (self is Session && out == Ok(row)))"),
    ]:
        yield (
            f"audit index {label}", binding,
            lambda text, replacement=weakened: replace_once(text, exact, replacement), consumer,
        )


def audit_admission_consumers():
    yield (
        "delta root acknowledgement may validate a different commit",
        Path("verification/hosted_kv_root_publication.rs"),
        lambda text: replace_once(
            text, "validate(prior,commit.commit,receipt)", "validate(prior,receipt.commit,receipt)",
        ),
    )
    yield (
        "tree delta staging may discard the selected predecessor",
        Path("crates/astrid-storage/src/kv/tree/delta_writer.rs"),
        lambda text: replace_once(
            text, "let r = match record(version,previous.head,previous.depth,previous.bytes,rows,totals) {",
            "let r = match record(version,None,previous.depth,previous.bytes,rows,totals) {",
        ),
    )
    yield (
        "tree delta staging may finish with an unconsumed replacement",
        Path("crates/astrid-storage/src/kv/tree/context/replacement.rs"),
        lambda text: replace_once(
            text, "            DeltaStep::Stage(DeltaRow { batch:self,replacement })",
            "            DeltaStep::Complete(self.rows)",
        ),
    )
    yield (
        "tree batch may acknowledge a nonempty replacement vector without publication",
        Path("crates/astrid-storage/src/kv/tree/mutation_ack.rs"),
        lambda text: replace_once(text, "let changed = !mutations.is_empty();", "let changed = false;"),
    )
    yield (
        "tree batch may ignore a failed condition",
        Path("crates/astrid-storage/src/kv/tree/context/replacement.rs"),
        lambda text: replace_once(text, "        matched &= equal;", "        matched |= equal;"),
    )
    yield (
        "tree batch may omit a changed pending deletion",
        Path("crates/astrid-storage/src/kv/tree/context/replacement.rs"),
        lambda text: replace_once(
            text, "Ok(Some(Self::observed(key,previous,value)))", "Ok(None)",
        ),
    )
    yield (
        "scoped audit translation may omit the final batch item",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "    while index < items.len()", "    while index < items.len().saturating_sub(1)",
        ),
    )
    yield (
        "scoped audit batch translation may discard the logical namespace",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "build(AUDIT_SYSTEM_NAMESPACE,system_key(namespace,key),payload)",
            'build(AUDIT_SYSTEM_NAMESPACE,system_key("",key),payload)',
        ),
    )
    yield (
        "pending audit deletion may dispatch to a different namespace",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "PendingMutation::Delete(key) => delete(NS_HTTP_PENDING,key),",
            'PendingMutation::Delete(key) => delete("audit:entries",key),',
        ),
    )
    yield (
        "pending audit retirement ignores a mismatched request identity",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "if id == target && linked(row) { Some(target) } else { None }",
            "if linked(row) { Some(target) } else { None }",
        ),
    )
    yield (
        "HTTP restart may omit a prepared response from the batch",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(text, "Ok(response) => responses.push(response),", "Ok(_) => (),"),
    )
    yield (
        "pending audit enumeration may finish before consuming the page",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "            PendingPageStep::Lookup(PendingPageLookup { page: self, key })",
            "            PendingPageStep::Complete(self.rows)",
        ),
    )
    yield (
        "pending audit lookup may retain a different receipt ID",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "if actual.as_slice() != expected.as_slice() {",
            "if actual.as_slice() != actual.as_slice() {",
        ),
    )
    yield (
        "scoped audit page may ignore its requested prefix",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "!in_namespace || !in_prefix || !key.is_char_boundary(namespace.len())",
            "!in_namespace || !key.is_char_boundary(namespace.len())",
        ),
    )
    yield (
        "HTTP recovery may advance from the first receipt instead of the last",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(text, "Some(select(&page[index]))", "Some(select(&page[0]))"),
    )
    yield (
        "HTTP restart response may omit its original request receipt",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(text, "id:Some(self.id),", "id:None,"),
    )
    yield (
        "HTTP audit recovery may discard a recorded UID for an older format",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(text,
            "if !format_preserves_uid && uid.is_some() { return Err(format_error()); }",
            "if false { return Err(format_error()); }"),
    )
    yield (
        "native audit producers may start after reconciliation failed",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(text,
            "        reconciled?;",
            "        let _ = reconciled;"),
    )
    yield (
        "HTTP audit restart may advance without completing the append batch",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(text,
            "BatchOutcome::Failed(error) => Err(error),",
            "BatchOutcome::Failed(_) => Ok(Some(cursor)),"),
    )
    yield (
        "audit admission can be settled after abandonment",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(
            text, "        } else { None },", "        } else { next },",
        ),
        Path("verification/hosted_guest_audit.rs"),
    )
    yield (
        "audit batch releases admissions despite failed appends",
        Path("crates/astrid-kernel/src/audit_sink/admission_state.rs"),
        lambda text: replace_once(
            text,
            "(outcome is Complete) == (results@.len() == expected\n"
            "            && forall|i: int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),",
            "(outcome is Complete) ==> results@.len() == expected,",
        ),
        Path("verification/hosted_guest_audit.rs"),
    )
    yield (
        "audit log may publish ids after incomplete storage acknowledgement",
        Path("crates/astrid-audit/src/log/batch_commit.rs"),
        lambda text: replace_once(
            text,
            "    ensures committed == (acknowledgements@.len() == expected\n"
            "        && forall|i: int| 0 <= i < acknowledgements@.len() ==> #[trigger] acknowledgements@[i]),",
            "    ensures true,",
        ),
        Path("verification/hosted_guest_audit.rs"),
    )
    yield (
        "audit receipt may name a different signed entry",
        Path("crates/astrid-audit/src/log/batch_commit.rs"),
        lambda text: replace_once(
            text,
            "            && project.ensures((entries@[i],), id)),",
            "            && true),",
        ),
        Path("verification/hosted_guest_audit.rs"),
    )
    yield (
        "audit storage row may use a different entry key",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "key.ensures((row,), k) && encode.ensures", "encode.ensures",
        ),
        Path("verification/hosted_audit_index.rs"),
    )
    yield (
        "audit principal readback may return a different signed row",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "retained == row && accept.ensures", "accept.ensures"),
        Path("verification/hosted_audit_index.rs"),
    )
    yield (
        "audit intent may replay a different recorded head",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "head matches Some(result) && apply.ensures((row,), result)", "head.is_some()",
        ),
        Path("verification/hosted_audit_index.rs"),
    )
    yield (
        "audit replay mutation loses admission to its conditional projection",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text, "head matches Some(result) && apply.ensures((row,), result)", "head.is_some()",
        ),
        Path("verification/hosted_audit_replay.rs"),
    )


def audit_storage_consumers():
    yield from audit_append_replay()
    yield from audit_index_binding()


def audit_durability_consumers():
    """Check audit intent ordering and storage recovery consumers."""
    yield from audit_intent_cases()
    yield from audit_projection_cases()
    yield from audit_capture_cases()
