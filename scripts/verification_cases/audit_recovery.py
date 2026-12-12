"""Proof mutations for audit append replay and index binding."""

from pathlib import Path

from .common import replace_once


def audit_append_replay():
    replay = Path("crates/astrid-audit/src/storage/replay.rs")
    consumer = Path("verification/hosted_audit_replay.rs")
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
            "(outcome is Complete) ==> (results@.len() == expected\n"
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
    yield (
        "audit replay starts head publication after a failed commit marker",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "    written?;", "    let _ = written;"),
    )
    yield (
        "audit replay decodes unrelated intent bytes",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "Some(bytes) => Ok(Some(decode(&bytes)?)),", "Some(_) => Ok(Some(decode(&Vec::new())?)),"),
    )
    yield (
        "audit intent read substitutes its key",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "    observe(namespace, key)", "    observe(namespace, namespace)"),
    )
    yield (
        "audit intent write substitutes its address",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "let work = intent_address(namespace, key,", "let work = intent_address(namespace, namespace,"),
    )
    yield (
        "audit first publication loses its completed intent binding",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "(Ok(row), Ok(work)) => publish.ensures((row,), work),", "(Ok(_), Ok(_)) => true,"),
        Path("verification/hosted_audit_replay.rs"),
    )
    yield (
        "audit marker loses its successful head swap binding",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "(Ok(true), Ok(work)) => mark.ensures((key,), work),", "(Ok(true), Ok(_)) => true,"),
        Path("verification/hosted_audit_replay.rs"),
    )
    yield (
        "audit address loses the host-only storage namespace",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, 'AUDIT_SYSTEM_NAMESPACE: &str = "system:control:audit";', 'AUDIT_SYSTEM_NAMESPACE: &str = "system:control:other";'),
        Path("verification/hosted_audit_replay.rs"),
    )
    yield (
        "audit write loses the original payload binding",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "        write.1 == value,", "        true,"),
        Path("verification/hosted_audit_replay.rs"),
    )
    yield (
        "audit tree replacement loses the composite address",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(text, "let address = crate::encoding::composite(scope.as_bytes(), encoded.as_str().as_bytes());\n    let expected_bytes", "let address = crate::encoding::composite(scope.as_bytes(), scope.as_bytes());\n    let expected_bytes"),
    )
    yield (
        "audit tree acknowledgment ignores the publication result",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(text, "ensures out == committed,\n        { committed },", "ensures out == Ok(true),\n        { Ok(true) },"),
    )
    yield (
        "KV root receipt accepts a crossed immutable commit",
        Path("crates/astrid-storage/src/kv/tree/commit_receipt.rs"),
        lambda text: replace_once(text, "if !root.commit.same(&commit) {", "if false {"),
    )
    yield (
        "WAL replay ignores validation of the acknowledged KV receipt",
        Path("verification/hosted_committed_wal_root.rs"),
        lambda text: replace_once(text, "let Ok(acknowledged) = crate::kv_commit_receipt::validate(prior, commit, receipt_root) else {", "let Ok(acknowledged) = Ok::<_, ()>(receipt_root) else {"),
    )
    yield (
        "audit readback ignores the recovered root",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(text, "crate::hot_lookup::at_root(recovered, Some(requested), &address,\n        |physical:", "crate::hot_lookup::at_root(Some(requested), Some(requested), &address,\n        |physical:"),
    )
    yield (
        "audit projection read ignores the recovered overlay",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(text, "Some(crate::related_selection::read_projected(overlay, key.as_slice(),", "Some(crate::related_selection::read_projected(&crate::overlay::OverlayMap::empty(), key.as_slice(),"),
    )
    yield (
        "audit delta readback returns unrelated bytes",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(text, "    ensures out == value,\n{\n    value\n}", "    ensures out == value,\n{\n    None\n}"),
    )
    yield (
        "audit spill replay substitutes the declared length",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(text, "{object,length}, plain, chunked, load, chunk,", "{object,length:0}, plain, chunked, load, chunk,"),
    )
    yield (
        "chunked audit recovery drops the admitted content descriptor",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda text: replace_once(text, "&& #[trigger] read.ensures((admitted,), out)),", "),"),
        Path("verification/hosted_spill_record.rs"),
    )
    yield (
        "content traversal drops the selected storage object binding",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(text, "Ok(record) => load.ensures((object,),Ok(Some(record))),", "Ok(_) => true,"),
        Path("verification/hosted_chunk_tree_range.rs"),
    )
    yield (
        "chunk batch substitutes the selected source object",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(text, "source::load(staged,&owner,id,crate::record_source::shared,engine)", "source::load(staged,&owner,ObjectId::new([0;32]),crate::record_source::shared,engine)"),
    )
    yield (
        "completed chunk range returns a different buffer",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(text, "complete_range(expected, bytes.len(), bytes.clone(),", "complete_range(expected, bytes.len(), Vec::new(),"),
    )
    yield (
        "chunk recursion loses the paired visit and record",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(text, "ensures visit.ensures((pair.0,pair.1),out),", "ensures true,"),
        Path("verification/hosted_chunk_tree_range.rs"),
    )
    yield (
        "chunk recursion treats every child as the end of the file",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(text, "parent_ends && position.saturating_add(1)==children", "parent_ends"),
    )
    yield (
        "chunk recursion reports success with an unvisited child",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(text, "        assert(pair == pairs@[n]);", "        if pair.0.index == 0 { return Ok(state); }\n        assert(pair == pairs@[n]);"),
    )
    yield (
        "chunk range drops the bytes accumulated by earlier siblings",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "        let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);\n"
            "        assert(output.snapshot() == chunk_range::Output::Bytes(prefix));\n"
            "        chunk_range::emit(&chunk,v.base,from,to,&mut output)?;",
            "        bytes = Vec::new();\n"
            "        let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);\n"
            "        assert(output.snapshot() == chunk_range::Output::Bytes(prefix));\n"
            "        chunk_range::emit(&chunk,v.base,from,to,&mut output)?;",
        ),
    )
    yield (
        "chunk tree decodes the length from the chunk count field",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "u64::from_le_bytes(super::file_wire::fixed(bytes,at)),",
            "u64::from_le_bytes(super::file_wire::fixed(bytes,at.saturating_add(8))),",
        ),
    )
    yield (
        "chunk tree admits a header with a different total length",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "if total != logical || total_chunks != chunks { return Err(ChildError::Totals); }",
            "if total_chunks != chunks { return Err(ChildError::Totals); }",
        ),
    )
    yield (
        "chunk range selection no longer guarantees the requested overlap",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "        out matches Some(plan) ==> start <= end ==> covered(plan@,start,end) ==\n"
            "            clip(base as int+length(children@),start,end)-clip(base as int,start,end),",
            "        true,",
        ),
        Path("verification/hosted_chunk_tree_range.rs"),
    )
    yield (
        "leaf range drops the reconstructed buffer before returning",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    Ok(bytes.clone())\n}\n\n/// Lift the child reconstruction contract",
            "    Ok(Vec::new())\n}\n\n/// Lift the child reconstruction contract",
        ),
    )
    yield (
        "inner range skips its decoded children",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    let out = append_siblings(pairs,Vec::new(),append,child_bytes);",
            "    let out = append_siblings(Vec::new(),Vec::new(),append,child_bytes);",
        ),
    )
    yield (
        "nested chunk range omits the child induction step",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "            nested_extent(below,pair.0,pair.1,levels,reached,start,end);",
            "            assert(level_steps(levels(below,pair.0,pair.1),levels,start,end));",
        ),
    )
    yield (
        "chunk recursion keeps the parent depth",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    Some(Child { visit,record,depth,ends_file })",
            "    Some(Child { visit,record,depth:parent_depth,ends_file })",
        ),
    )
    yield (
        "native range gate replaces the measured extent with the requested extent",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "super::file_wire::complete_range(expected,written,result,mismatch)",
            "super::file_wire::complete_range(expected,expected,result,mismatch)",
        ),
    )
    yield (
        "owner-scoped range releases an unrelated buffer",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    Ok(bytes.clone())\n}\n\n/// Use the staged record or the captured authenticated index",
            "    Ok(Vec::new())\n}\n\n/// Use the staged record or the captured authenticated index",
        ),
    )
    yield (
        "indexed leaf returns a buffer unrelated to the authenticated frame",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    let out = bytes.clone();\n    assert(out@ == payload_slice(visit,owned.contents().2,start,end));",
            "    let out = Vec::new();\n    assert(out@ == payload_slice(visit,owned.contents().2,start,end));",
        ),
    )
    yield (
        "pending leaf substitutes its captured generation for the current one",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "                captured_owner,key,generation,current,pending,index,current_pending,current_index,",
            "                captured_owner,key,generation,generation,pending,index,current_pending,current_index,",
        ),
    )
    yield (
        "warm leaf lookup substitutes the stored key for the requested key",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "            cache_owner,*captured_owner,cache_key,key,cached,lifecycle,recovery,tick,projection,",
            "            cache_owner,*captured_owner,cache_key,cache_key,cached,lifecycle,recovery,tick,projection,",
        ),
    )
    yield (
        "retained leaf accepts the recorded owner as the requester",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "        resident_owner,requester,resident_key,request,resident,lifecycle,recovery,0,0,",
            "        resident_owner,resident_owner,resident_key,request,resident,lifecycle,recovery,0,0,",
        ),
    )
    yield (
        "retained leaf releases a range with no extent check",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    chunk_range::RangeOutput::complete(&output,expected_extent,(),\n"
            "        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;",
            "",
        ),
    )
    yield (
        "authenticated chunk batch drops per-child frame provenance",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    load_bound_visits(plan,read,Ghost(|id:ObjectId,r:ObjectRecord|\n"
            "        authentic_child(id,r,place@,image@,scheme,identify@)))",
            "    load_bound_visits(plan,read,Ghost(|_id:ObjectId,_r:ObjectRecord| true))",
        ),
    )
    yield (
        "indexed chunk batch reads a different object ID",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "        assert(!pending@.contains_key(key));\n"
            "        let Ok(attempt) = crate::hosted_batch_slots::captured_index_selects_the_authenticated_record(\n"
            "            captured_owner,key,generation,pending,index,reader,format,hash,identify,",
            "        assert(!pending@.contains_key(key));\n"
            "        let Ok(attempt) = crate::hosted_batch_slots::captured_index_selects_the_authenticated_record(\n"
            "            captured_owner,ObjectId::new([0;32]),generation,pending,index,reader,format,hash,identify,",
        ),
    )
    yield (
        "mixed chunk batch bypasses the staged record",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    let result = crate::record_source::load(staged,owner,id,copy,engine)?;",
            "    let result = crate::record_source::load(&std::collections::BTreeMap::new(),owner,id,copy,engine)?;",
        ),
    )
    yield (
        "pending chunk batch skips the current-generation comparison",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "                captured_owner,key,generation,current,pending,index,\n"
            "                current_pending,current_index,",
            "                captured_owner,key,generation,generation,pending,index,\n"
            "                current_pending,current_index,",
        ),
    )
    yield (
        "warm chunk batch uses the stored key in place of the requested key",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "                *cache_owner,*captured_owner,*cache_key,key,std::sync::Arc::clone(cached),lifecycle,recovery,0,0,",
            "                *cache_owner,*captured_owner,*cache_key,*cache_key,std::sync::Arc::clone(cached),lifecycle,recovery,0,0,",
        ),
    )
    yield (
        "mixed leaf range replaces the released buffer",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    let released = bytes.clone();\n    assert(released@ == admitted_leaf_bytes(rows@,start,end));",
            "    let released = Vec::new();\n    assert(released@ == admitted_leaf_bytes(rows@,start,end));",
        ),
    )
    yield (
        "mixed inner range omits its authenticated child batch",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    let bytes = append_siblings(rows,Vec::new(),append,child_bytes)?;",
            "    let bytes = append_siblings(Vec::new(),Vec::new(),append,child_bytes)?;",
        ),
    )
    yield (
        "recursive child handoff drops its output contract",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "            && #[trigger] step.ensures((state,node),out)",
            "",
        ),
        Path("verification/hosted_chunk_tree_range.rs"),
    )
    yield (
        "native leaf emission observes a different payload",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "let observed = observe(bytes);", "let observed = observe(&[]);"),
    )
    yield (
        "final chunk profile accepts a zero-length final leaf",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "lower = lower.checked_add(1).ok_or(ProfileError::Overflow)?;",
            "lower = lower.checked_add(0).ok_or(ProfileError::Overflow)?;",
        ),
    )
    yield (
        "native leaf admission bypasses the file profile",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "        match profile_bounds(length,count,bounds.0,bounds.1,ends_file) {",
            "        match Ok::<(),ProfileError>(()) {",
        ),
    )
    yield (
        "native leaf reports a range failure instead of the admission refusal",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "        Err(error) => Err(error),\n    }\n}\n\n/// Run the boundary observer",
            "        Err(_error) => Ok(Err(Error::Outside)),\n    }\n}\n\n/// Run the boundary observer",
        ),
    )
    yield (
        "native inner-node admission ignores the declared maximum chunk size",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "super::chunk_range::profile_bounds(len,count_at_child,bounds.0,bounds.1,last)",
            "super::chunk_range::profile_bounds(len,count_at_child,bounds.0,u32::MAX,last)",
        ),
    )
    yield (
        "native child selection drops the precise wire position contract",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            " && visit_position(children@,base,plan@[i]) &&",
            " &&",
        ),
        Path("verification/hosted_chunk_tree_range.rs"),
    )
    yield (
        "native tree batch drops the binding between a visit and its returned record",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "                rows@[i] == Some(pairs@[i].1)),",
            "                true),",
        ),
        Path("verification/hosted_chunk_tree_range.rs"),
    )
    yield (
        "native KV tree batch bypasses the staged record",
        Path("crates/astrid-storage/src/kv/tree/record_source.rs"),
        lambda text: replace_once(
            text,
            "load(staged,owner,id,shared,",
            "load(&BTreeMap::new(),owner,id,shared,",
        ),
    )
    yield (
        "projection batch skips publishing a fetched record",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "        publish(batch,owner,id,record,put);",
            "        if false { publish(batch,owner,id,record,put); }",
        ),
    )
    yield (
        "projection batch admits a retired generation",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "if self.generation == current { Some(BatchPublication",
            "if self.generation <= current { Some(BatchPublication",
        ),
    )
    yield (
        "projection batch substitutes the pending record key",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "            records.push((id,record));",
            "            records.push((ObjectId::new([0;32]),record));",
        ),
    )
    yield (
        "projection capture stops before inspecting all missing keys",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "        let observed = pending(id);",
            "        if records.is_empty() { return CapturedMisses { pending:records, locations }; }\n"
            "        let observed = pending(id);",
        ),
    )
    yield (
        "projection merge ignores the first pending record",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "        indexed.insert(id,record);",
            "        if indexed.contains_key(&id) { indexed.insert(id,record); }",
        ),
    )
    yield (
        "indexed collector replaces the requested key",
        Path("crates/astrid-storage/src/engine/durable/format/indexed_frame.rs"),
        lambda text: replace_once(
            text,
            "    records.insert(id,record);",
            "    records.insert(ObjectId::new([0;32]),record);",
        ),
    )
    yield (
        "indexed span proof drops the preserved record binding",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "            states.last()@.contains_key(row.0) &&\n"
            "                exists|p:&'a [u8]| #[trigger] decode.ensures((row.0,row.1),Ok((states.last()@[row.0],p)))",
            "            states.last()@.contains_key(row.0)",
        ),
    )
    yield (
        "physical indexed collection substitutes the positional base",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "        let records = collect_indexed_span(table,rows,span,base,format,hash,identify)?;",
            "        let records = collect_indexed_span(table,rows,span,0,format,hash,identify)?;",
        ),
    )
    yield (
        "physical indexed dispatch discards records from earlier spans",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "{ collect_physical_span(prior,part,media,base,n,format,hash,identify) };",
            "{ collect_physical_span(IndexedTable::new(),part,media,base,n,format,hash,identify) };",
        ),
    )
    yield (
        "projection capture duplicates an indexed request",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "                locations.push((id,at));",
            "                locations.push((id,at));\n"
            "                if let Some(again) = index(id) { locations.push((id,again)); }",
        ),
    )
    yield (
        "projection collection admits a record outside the captured keys",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            replace_once(
                text,
                "P:Fn(crate::ObjectId)->Option<crate::ObjectRecord>, X:Fn(crate::ObjectId)->Option<frame::ArenaLocation>,\n"
                "    requires vstd::std_specs::btree::btree_map_inv(missing),",
                "P:Fn(crate::ObjectId)->Option<crate::ObjectRecord>+Copy, X:Fn(crate::ObjectId)->Option<frame::ArenaLocation>,\n"
                "    requires vstd::std_specs::btree::btree_map_inv(missing),",
            ),
            "    Some(table)\n}\n\n/// Publish the exact collected table",
            "    let stray_id = crate::ObjectId::new([0;32]);\n"
            "    if let Some(stray_record) = pending(stray_id) {\n"
            "        crate::indexed_frame::collect_record(&mut table,stray_id,stray_record);\n"
            "    }\n"
            "    Some(table)\n}\n\n/// Publish the exact collected table",
        ),
    )
    yield (
        "projection collection drops available records from its result",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "    Some(table)\n}\n\n/// Publish the exact collected table",
            "    Some(IndexedTable::new())\n}\n\n}",
        ),
    )
    yield (
        "projection publication ignores the current generation",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "    let permit = read.confirm(generations.2)?;",
            "    let permit = read.confirm(generations.0)?;",
        ),
    )
    yield (
        "projection publication conversion skips a map entry",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "        let record = map.remove(&id).expect(\"the first key belongs to this map\");",
            "        if rows.is_empty() { return rows; }\n"
            "        let record = map.remove(&id).expect(\"the first key belongs to this map\");",
        ),
    )
    yield (
        "projection publication skips cache retention of the fetched record",
        Path("crates/astrid-storage/src/engine/durable/batch_slots.rs"),
        lambda text: replace_once(
            text,
            "    retain(Arc::clone(&shared));",
            "    if false { retain(Arc::clone(&shared)); }",
        ),
    )
    yield (
        "collected table publication skips map conversion",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "    let loaded = crate::batch_slots::publication_rows(table,Ghost(collected));",
            "    let loaded = Vec::new();",
        ),
    )
    yield (
        "projection read replaces the complete publication with missing slots",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "    let rows = publish_collected_table(batch,owner,ids,table,generations,retain,Ghost(hot))?;",
            "    let rows = vec![None;ids.len()];",
        ),
    )
    yield (
        "projection tree reads the same substituted ID in all selected positions",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "        projection_read(&ids,owner,lookup,pending,index,retain,media,target,generations,format,hash,identify,hot).ok_or(())",
            "        let other = vec![crate::ObjectId::new([0;32]);ids.len()];\n"
            "        projection_read(&other,owner,lookup,pending,index,retain,media,target,generations,format,hash,identify,hot).ok_or(())",
        ),
    )
    yield (
        "recursive range publication discards the assembled buffer",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    chunk_range::RangeOutput::complete(&output,expected,(),|| chunk_range::Error::Outside)?;\n    Ok(bytes)",
            "    chunk_range::RangeOutput::complete(&output,expected,(),|| chunk_range::Error::Outside)?;\n    Ok(Vec::new())",
        ),
    )
    yield (
        "projection tree releases bytes without the selected child contributions",
        Path("verification/hosted_indexed_collection.rs"),
        lambda text: replace_once(
            text,
            "    Some(bytes)\n}\n\n}",
            "    Some(Vec::new())\n}\n\n}",
        ),
    )
    yield (
        "terminal recursive child ignores its end-of-file status",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "append_leaf(&node.record,version,node.shape,bounds,",
            "append_leaf(&node.record,version,child_range::RangeShape { ends_file:true, ..node.shape },bounds,",
        ),
    )
    yield (
        "recursive byte proof omits the descendant relation",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "            nested_bytes(below,pair.0,pair.1,levels,reached,start,end);",
            "            assert(level_steps(levels(below,pair.0,pair.1),levels,start,end));",
        ),
    )
    yield (
        "recursive descent accepts an out-of-range child",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    if parent_depth == 0 || visit.index >= children { return None; }",
            "    if parent_depth == 0 { return None; }",
        ),
    )
    yield (
        "recursive range dispatch treats a terminal tree as an inner node",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "            if depth == 0 { RangeKind::TerminalTree } else { RangeKind::Inner }",
            "            RangeKind::Inner",
        ),
    )
    yield (
        "recursive range dispatch sends inner nodes to the leaf worker",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "        RangeKind::Inner => inner(node,state),",
            "        RangeKind::Inner => leaf(node,state),",
        ),
    )
    yield (
        "ordered recursive handoff rejects every admitted child",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    let result = step(state,node);",
            "    let result = if true { return Err(reject()); } else { step(state,node) };",
        ),
    )
    yield (
        "native recursive node discards the selected base offset",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "            base_offset:self.visit.base,",
            "            base_offset:0,",
        ),
    )
    yield (
        "native leaf admission ignores the checked final-child flag",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "Self::admit(record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth,bounds,shape.ends_file)",
            "Self::admit(record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth,bounds,true)",
        ),
    )
    yield (
        "terminal dispatch skips the selected leaf and returns the prior bytes",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    child_range::dispatch_range(node,prior,kind,leaf,inner,reject)",
            "    Ok(prior)",
        ),
    )
    yield (
        "inner range admission discards the node final-child flag",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "        let last = shape.ends_file && index.saturating_add(1) == count;",
            "        let last = index.saturating_add(1) == count;",
        ),
    )
    yield (
        "inner range planning discards the selected positions",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    Ok((count,plan))",
            "    Ok((count,Vec::new()))",
        ),
    )
    yield (
        "inner batch loading discards the admitted fetch plan",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    let pairs = match load(&plan,read) {",
            "    let pairs = match load(&[],read) {",
        ),
    )
    yield (
        "inner node append drops the loaded child sequence",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "let bytes = append_loaded_children(loaded,initial,",
            "let bytes = append_loaded_children(Vec::new(),initial,",
        ),
    )
    yield (
        "range worker dispatch returns the prefix without visiting the node",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    let out = child_range::dispatch_range(node,initial,kind,leaf,inner,reject);",
            "    let out = Ok(initial.clone());",
        ),
    )
    yield (
        "recursive append attributes child bytes to the parent depth",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    let child_depth = context.0.saturating_sub(1);",
            "    let child_depth = context.0;",
        ),
    )
    yield (
        "inner planning uses zero instead of the admitted node base",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    let plan = select(&rows,base,range.0,range.1).ok_or(PlanError::Overflow)?;",
            "    let plan = select(&rows,0,range.0,range.1).ok_or(PlanError::Overflow)?;",
        ),
    )
    yield (
        "deterministic inner reconstruction substitutes an empty child sequence",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    let expected = sourced_children(node.record,node.base_offset,range,source);",
            "    let expected = Seq::empty();",
        ),
    )
    yield (
        "executable recursive range skips a selected child",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "                    append_sourced_range(next,state,version,limits,range,read,source)",
            "                    Ok(state)",
        ),
    )
    yield (
        "shared visit pull skips a loaded child",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    iter.next()\n}",
            "    let _ = iter.next();\n    iter.next()\n}",
        ),
    )
    yield (
        "record copies can change recursive range bytes",
        Path("verification/hosted_chunk_tree_range.rs"),
        lambda text: replace_once(
            text,
            "    requires left.same_contents(&right),",
            "    requires true,",
        ),
    )
    yield (
        "recursive KV source ignores a staged record",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "            let shared = crate::record_source::load(staged,&owner,id,\n                crate::record_source::shared,engine)?;",
            "            let shared = match engine(&owner,id) { Ok(Some(r)) => r, Ok(None) => return Err(crate::record_source::Error::Missing(id)), Err(e) => return Err(crate::record_source::Error::Source(e)) };",
        ),
    )
    yield (
        "decoded record stability uses unrelated frame bytes",
        Path("verification/hosted_journal_history.rs"),
        lambda text: replace_once(
            text,
            "    crate::verified_record::same_decoded_record(body,40,scheme,left,right);",
            "    crate::verified_record::same_decoded_record(Seq::empty(),40,scheme,left,right);",
        ),
    )
    yield (
        "captured source compares indexed records against an unrelated frame",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "        crate::verified_record::same_decoded_record(body,40,scheme,a,b);",
            "        crate::verified_record::same_decoded_record(Seq::empty(),40,scheme,a,b);",
        ),
    )
    yield (
        "captured recursion selects representatives for a different ID",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    let source = Ghost(|id:ObjectId| choose|r:ObjectRecord| #[trigger] admits(id,r));",
            "    let source = Ghost(|_id:ObjectId| choose|r:ObjectRecord| #[trigger] admits(node.object,r));",
        ),
    )
    yield (
        "concrete recursive reader substitutes a different requested object",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "        captured_object(id,owner,generation,current,staged,warm,lifecycle,recovery,\n",
            "        captured_object(ObjectId::new([0;32]),owner,generation,current,staged,warm,lifecycle,recovery,\n",
        ),
    )
    yield (
        "spilled audit intent decoding substitutes unrelated bytes",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "    let result = crate::audit_binding::decode_intent(Some(bytes),decode);",
            "    let result = crate::audit_binding::decode_intent(Some(Vec::new()),decode);",
        ),
    )
    yield (
        "audit spill reconstruction changes the full-file start offset",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "                    node,initial,version,limits,(from,size),read,source)",
            "                    node,initial,version,limits,(1,size),read,source)",
        ),
    )
    yield (
        "audit spill loads the descriptor again in place of its owning root",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "            let record = crate::file_wire::load_member(root,fetch,|_| reject)?;",
            "            let record = crate::file_wire::load_member(file,fetch,|_| reject)?;",
        ),
    )
    yield (
        "loaded audit spill substitutes the file descriptor for the root record",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "            { Ok(record) })?;",
            "            { Ok(descriptor) })?;",
        ),
    )
    yield (
        "canonical chunk depth adds a tier for an already fitting count",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    while capacity < chunks",
            "    while capacity <= chunks",
        ),
    )
    yield (
        "KV profile matcher accepts a different gear seed",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(
            text,
            "    min == V1_MINIMUM && avg == V1_AVERAGE && max == V1_MAXIMUM && seed == V1_SEED\n}\n\npub(super) struct Header",
            "    min == V1_MINIMUM && avg == V1_AVERAGE && max == V1_MAXIMUM\n}\n\npub(super) struct Header",
        ),
    )
    yield (
        "audit row decoding discards the recovered point read",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "        crate::audit_binding::decode_intent_read(opened,|error:u8| -> (mapped:u8) ensures mapped == error, { error },decode)",
            "        let _ = opened?;\n        crate::audit_binding::decode_intent(None,decode)",
        ),
    )
    yield (
        "audit checkpoint descent substitutes an empty physical key",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "            match crate::checkpoint_descent::lookup_with_state(current,requested,key,load) {",
            "            match crate::checkpoint_descent::lookup_with_state(current,requested,&[],load) {",
        ),
    )
    yield (
        "checkpoint descent drops the returned context guarantee",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_descent.rs"),
        lambda text: replace_once(
            text,
            "&& finished_at(initial,r,key@,read,last,slot),",
            "&& finished_at(initial,r,key@,read,last,None),",
        ),
    )
    yield (
        "audit checkpoint resolution replaces a selected value with empty bytes",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "                Ok(value) => Ok(value),\n                Err(crate::spill_record::ResolveError::Source(error))",
            "                Ok(_) => Ok(Vec::new()),\n                Err(crate::spill_record::ResolveError::Source(error))",
        ),
    )
    yield (
        "chunked audit checkpoint passes a different spill length",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "reconstruct_chunked_slot(wrapper,length,maximum,file_version,load,read,errors.2,source)",
            "reconstruct_chunked_slot(wrapper,1,maximum,file_version,load,read,errors.2,source)",
        ),
    )
    yield (
        "captured audit projection bypasses its selected checkpoint tree",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "                state,projection.tree,load_page,versions.0,versions.1,versions.2,maximum,",
            "                state,Some(requested.commit),load_page,versions.0,versions.1,versions.2,maximum,",
        ),
    )
    yield (
        "audit graph bypasses the owning KV component",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "            match crate::header_graph::read_kv(principal,root,graph_version,graph_read) {\n                Ok(value) => Ok(value),",
            "            match crate::header_graph::read_kv(principal,root,graph_version,graph_read) {\n                Ok((graph,_)) => Ok((graph,None)),",
        ),
    )
    yield (
        "audit projection replay substitutes a different component head",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "        { replay_audit_projection(owner,id,delta,measure,start,values,translate) };",
            "        { replay_audit_projection(owner,crate::ObjectId::new([0;32]),delta,measure,start,values,translate) };",
        ),
    )
    yield (
        "audit projection replay decodes a different record id",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "read_replayed_projection_record(p,id,point.0,point.1,point.2,delta_version,check,storage)",
            "read_replayed_projection_record(p,crate::ObjectId::new([0;32]),point.0,point.1,point.2,delta_version,check,storage)",
        ),
    )
    yield (
        "durable point retry reads a different object",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda text: replace_once(
            text,
            "let (after_read,attempt) = read(after_probe,owner,id)?;",
            "let (after_read,attempt) = read(after_probe,owner,ObjectId::new([0;32]))?;",
        ),
    )
    yield (
        "audit projection retry fetches a different record id",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "crate::read_admission::read_until_current(p,key,state,probe,read)",
            "crate::read_admission::read_until_current(p,crate::ObjectId::new([0;32]),state,probe,read)",
        ),
    )
    yield (
        "captured projection decodes a different storage record",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::projection_record::read_at(owner,id,version,crate::projection_record::ROOT_LABEL,load,check)",
            "crate::projection_record::read_at(owner,ObjectId::new([0;32]),version,crate::projection_record::ROOT_LABEL,load,check)",
        ),
    )
    yield (
        "captured projection chain substitutes its starting head",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "let result = replay_audit_projection(owner,id,fetch,measure,start,values,translate);",
            "let result = replay_audit_projection(owner,ObjectId::new([0;32]),fetch,measure,start,values,translate);",
        ),
    )
    yield (
        "audit intent decodes from a substituted projection",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "replay_captured_projection(head,owner,version,check,graph,source,",
            "replay_captured_projection(ObjectId::new([0;32]),owner,version,check,graph,source,",
        ),
    )
    yield (
        "audit checkpoint descent loads a different captured page",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "let record = graph(owner,id)?;",
            "let record = graph(owner,ObjectId::new([0;32]))?;",
        ),
    )
    yield (
        "audit spill fetch substitutes a different object",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "let out = load_collected_record(id,records);",
            "let out = load_collected_record(ObjectId::new([0;32]),records);",
        ),
    )
    yield (
        "checkpoint accounting adds the child's logical bytes to quota",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_totals.rs"),
        lambda text: replace_once(
            text,
            "self.quota_bytes.checked_add(child.quota_bytes).ok_or(TotalOverflow::QuotaBytes)?",
            "self.quota_bytes.checked_add(child.logical_bytes).ok_or(TotalOverflow::QuotaBytes)?",
        ),
    )
    yield (
        "checkpoint validation ignores the advertised child quota",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "&& pointer.totals.quota_bytes == totals.quota_bytes",
            "&& pointer.totals.logical_bytes == totals.logical_bytes",
        ),
    )
    yield (
        "checkpoint validation consumes a different child summary",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "take_validated(computed,pointer.object)",
            "take_validated(computed,ObjectId::new([0;32]))",
        ),
    )
    yield (
        "checkpoint validation schedules a different child address",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "let child = children[remaining].object;",
            "let child = parent;",
        ),
    )
    yield (
        "checkpoint expansion loads a different scheduled page",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "let (next,page) = match load(state,object) {",
            "let (next,page) = match load(state,ObjectId::new([0;32])) {",
        ),
    )
    yield (
        "checkpoint completion publishes under a different address",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "remaining.insert(object,summary);",
            "remaining.insert(ObjectId::new([0;32]),summary);",
        ),
    )
    yield (
        "checkpoint cache substitutes a successful hit from another address",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_cache.rs"),
        lambda text: replace_once(
            text,
            "if let Some(h) = self.pages.get(&id) {return Ok(owned(h));}",
            "if let Some(h) = self.pages.get(&ObjectId::new([0;32])) {return Ok(owned(h));}",
        ),
    )
    yield (
        "checkpoint validation completes a different page than it expanded",
        Path("verification/hosted_checkpoint_leaf_record.rs"),
        lambda text: replace_once(
            text,
            "let (_,done) = complete_validation(&mut marks,BTreeMap::new(),cache,id,complete,check)?;",
            "let (_,done) = complete_validation(&mut marks,BTreeMap::new(),cache,crate::ObjectId::new([0;32]),complete,check)?;",
        ),
    )
    yield (
        "checkpoint validation emits the child summaries in reverse order",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "rows.push(summary);",
            "rows.insert(0, summary);",
        ),
    )
    yield (
        "checkpoint branch admits overlapping child ranges",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "if i > 0 && !encoding::bytewise_less(&children[i.saturating_sub(1)].maximum_key,&child.minimum_key) {",
            "if i > 0 && false {",
        ),
    )
    yield (
        "checkpoint parent uses its first child's upper bound",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "maximum_key:last.maximum_key.clone()",
            "maximum_key:first.maximum_key.clone()",
        ),
    )
    yield (
        "checkpoint leaf omits the recorded value check",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "let observed = check(slot);",
            "let observed = Ok(());",
        ),
    )
    yield (
        "checkpoint page validation returns a different leaf summary",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "Node::Leaf(leaf) => match summarize_leaf(leaf,check) {\n            Ok(summary) => Ok(summary),",
            "Node::Leaf(leaf) => match summarize_leaf(leaf,check) {\n            Ok(mut summary) => { summary.level = 1; Ok(summary) },",
        ),
    )
    yield (
        "checkpoint traversal returns a different root summary",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "match take_validated(&mut computed,root) {",
            "match take_validated(&mut computed,ObjectId::new([0;32])) {",
        ),
    )
    yield (
        "checkpoint traversal forgets the earlier child completions",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "history = earlier.push(step);",
            "history = Seq::empty().push(step);",
        ),
    )
    yield (
        "checkpoint traversal reports a different verified root",
        Path("crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"),
        lambda text: replace_once(
            text,
            "let result = validate_postorder(state,root,load,validate);",
            "let result = validate_postorder(state,ObjectId::new([0;32]),load,validate);",
        ),
    )
    yield (
        "audit checkpoint measurement uses a different root",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "validate_checkpoint((),root,page,check,translate)",
            "validate_checkpoint((),ObjectId::new([0;32]),page,check,translate)",
        ),
    )
    yield (
        "audit checkpoint page loader decodes under a different address",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::checkpoint_record::read(id,&record,version,validate)",
            "crate::checkpoint_record::read(ObjectId::new([0;32]),&record,version,validate)",
        ),
    )
    yield (
        "audit checkpoint measurement skips all spilled-value checks",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "check_captured_value(slot,versions,maximum,load,read,errors.2,spill_source,captured_values)",
            "Ok(())",
        ),
    )
    yield (
        "audit recursive spill returns bytes without checking declared length",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "crate::file_wire::complete_range(expected,bytes.len(),(bytes,()),",
            "crate::file_wire::complete_range(expected,expected,(bytes,()),",
        ),
    )
    yield (
        "audit replay resolves a replacement without reading its slot",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "let bytes = resolve_replay_value(slot,versions,maximum,load,read,errors.2,spill_source)?;",
            "let bytes = Vec::new();",
        ),
    )
    yield (
        "audit projection drops the production replay batch history",
        Path("crates/astrid-storage/src/kv/tree/projection_recovery.rs"),
        lambda text: replace_once(
            text,
            "&& recovered_batches(owner,head,load,measure,start,read_values.0,read_values.1,pair),",
            ",",
        ),
        Path("verification/hosted_audit_replay.rs"),
    )
    yield (
        "captured replay drops the history tied to its selected chain",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            """&& (exists|m:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>>|
            #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals
            && #[trigger] crate::projection_recovery::chain_batches(owner,id,chain,m,start,values.0,values.1,history,(projection,()))),""",
            """&& (exists|m:crate::projection_recovery::Measured<(),()>|
            #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals),""",
        ),
    )
    yield (
        "audit replay row proof substitutes an empty byte pair",
        Path("crates/astrid-storage/src/kv/tree/overlay/batch.rs"),
        lambda text: replace_once(
            text,
            "    let pair = choose|pair:(Bytes,Bytes)| #[trigger] installed(before,tree,row,lookup,value,next,pair);",
            "    let pair: (Bytes,Bytes) = (None,None);",
        ),
        Path("crates/astrid-storage/src/kv/tree/overlay/batch.rs"),
    )
    yield (
        "captured audit replay uses plain spill bytes from the wrong field",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::spill_record::valid_payload(&record,versions.0,length) && bytes == record.contents().2\n            },\n    }\n}\n\nproof fn bind_captured_slot",
            "crate::spill_record::valid_payload(&record,versions.0,length) && bytes == Seq::<u8>::empty()\n            },\n    }\n}\n\nproof fn bind_captured_slot",
        ),
    )
    yield (
        "captured audit lookup starts at a substituted checkpoint root",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::checkpoint_descent::lookup((),tree,key.as_slice(),page)",
            "crate::checkpoint_descent::lookup((),Some(ObjectId::new([0;32])),key.as_slice(),page)",
        ),
    )
    yield (
        "captured checkpoint branch substitutes a value-reference label",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::checkpoint_reference::wire(crate::checkpoint_reference::Relation::Child,i as usize),",
            "crate::checkpoint_reference::wire(crate::checkpoint_reference::Relation::Value,i as usize),",
        ),
    )
    yield (
        "captured checkpoint leaf reads the key prefix as its key",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "row.key@ == bytes.subrange(path[i].0 as int+4,body)",
            "row.key@ == bytes.subrange(path[i].0 as int,body)",
        ),
    )
    yield (
        "captured checkpoint measurement requires a wire record for a different page",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "checkpoint_wire_body(record,page))\n                &&& match &page.node",
            "checkpoint_wire_body(record,page) && page.object != id)\n                &&& match &page.node",
        ),
    )
    yield (
        "captured audit decoder samples the recovered root for a different owner",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "let recovered = crate::root_transition::published(recovered_roots,owner);",
            "let recovered = crate::root_transition::published(recovered_roots,&0u64);",
        ),
    )
    yield (
        "captured audit decoder skips the current generation check",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "read.confirm(current).is_some()",
            "read.confirm(captured).is_some()",
        ),
    )
    yield (
        "guarded recovery snapshot materializes a different arena generation",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "let records = materialize(guard,root,generation)?;",
            "let records = materialize(guard,root,0)?;",
        ),
    )
    yield (
        "guarded audit closure materializes a root outside the selected owner",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::closure_load::materialize(view.records,root.commit)",
            "crate::closure_load::materialize(view.records,ObjectId::new([0;32]))",
        ),
    )
    yield (
        "captured replay discards the checkpoint slot before resolving it",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::related_selection::resolve_lookup(slot,resolve_slot)?;",
            "crate::related_selection::resolve_lookup(Ok(None),resolve_slot)?;",
        ),
    )
    yield (
        "audit decoder substitutes bytes for a selected overlay value",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "        crate::audit_binding::decode_intent_read(opened,|error:u8| -> (mapped:u8) ensures mapped == error, { error },decode)",
            "        let bytes = opened?.map(|_| Vec::new());\n        crate::audit_binding::decode_intent(bytes,decode)",
        ),
    )
    yield (
        "audit checkpoint handoff discards the reconstructed byte witness",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(
            text,
            "&& checkpoint_spill_bytes(slot,bytes,plain,chunked,maximum,load,source@)\n                    ))",
            "&& true\n                    ))",
        ),
    )
    yield (
        "durable retry admits a second authoritative recovery",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda text: replace_once(
            text,
            "        if self.entered { return false; }",
            "        if self.entered { return true; }",
        ),
    )
    yield (
        "fresh retry reuses the old arena index",
        Path("verification/hosted_batch_slots.rs"),
        lambda text: replace_once(
            text,
            "let placement = if generation == fresh {newer} else {older};",
            "let placement = older;",
        ),
    )
    yield (
        "fresh retry reuses the stale pending table",
        Path("verification/hosted_batch_slots.rs"),
        lambda text: replace_once(
            text,
            "if generation == fresh {newer} else {older},index,members,index)",
            "older,index,members,index)",
        ),
    )
    yield (
        "guarded retention substitutes the sampled generation",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda text: replace_once(
            text,
            "Ok(keep(acquired?,principal,id,generation,record))",
            "Ok(keep(acquired?,principal,id,0,record))",
        ),
    )
    yield (
        "durable guard captures a different object",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda text: replace_once(
            text,
            "Ok(select(acquired?,id))",
            "Ok(select(acquired?,ObjectId::new([0;32])))",
        ),
    )
    yield (
        "durable retry drops its completed snapshot history",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda text: replace_once(
            text,
            "                    steps = next;",
            "                    steps = Seq::empty();",
        ),
    )
    yield (
        "captured durable retry reads a different object address",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "read_until_current(captured_owner,key,(),probe,read)",
            "read_until_current(captured_owner,ObjectId::new([0;32]),(),probe,read)",
        ),
    )
    yield (
        "full content traversal loads a different root record",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(
            text,
            "    let record = load(object)?;",
            "    let record = load(ObjectId::new([0;32]))?;",
        ),
    )
    yield (
        "content cut scan retains the hash before processing the second byte",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "        CutPair::Continue(second_hash)", "        CutPair::Continue(first_hash)"),
    )
    yield (
        "neighbor dispatch descends to the parent object instead of the selected child",
        Path("crates/astrid-storage/src/content_dag/neighbor_lookup.rs"),
        lambda text: replace_once(text, "OffsetPosition {object:child.visit.object,shape:child.shape,base:child.visit.base,path:child.path}",
            "OffsetPosition {object,shape:child.shape,base:child.visit.base,path:child.path}"),
    )
    yield (
        "left boundary checks bytes from the wrong chunk",
        Path("crates/astrid-storage/src/content_dag/boundary.rs"),
        lambda text: replace_once(text, "check_new_edge(edge,false,&left.bytes,right,profile,error)",
            "check_new_edge(edge,false,right,right,profile,error)"),
    )
    yield (
        "right boundary evidence may claim a different requested offset",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "check_successor(edge,known,offset,retained,profile,load,invalid)",
            "check_successor(edge,known,0,retained,profile,load,invalid)"),
    )
    yield (
        "left boundary may check an offset other than the byte before the first chunk",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "Some(offset) => check(offset,&first.prefix,&first.path)",
            "Some(_offset) => check(first.start,&first.prefix,&first.path)"),
    )
    yield (
        "last boundary may compute the next offset from a different chunk",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "let end = last.end().ok_or(overflow)?;",
            "let end = last.start;"),
    )
    yield (
        "publication may discard the retained first chunk before checking its boundary",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "output,expected,(),first,last,check_first,check_last,",
            "output,expected,(),crate::chunk_range::FirstChunk::retain(0,&[],Vec::new()),last,check_first,check_last,"),
    )
    yield (
        "validated range publication may discard the observed boundary window",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "output,expected,Some(state),validate,mismatch,publish,empty",
            "output,expected,None,validate,mismatch,publish,empty"),
    )
    yield (
        "range publication may validate only the final chunk observation",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "match observe_range(chunks,profile)",
            "match observe_range(chunks.get(chunks.len().saturating_sub(1)..).unwrap_or(&[]),profile)"),
    )
    yield (
        "guarded audit decoding may substitute the capture generation at projection replay",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text, "maximum,fanout,&p,generation,c,hash,identify,digest)",
            "maximum,fanout,&p,c.current,c,hash,identify,digest)"),
    )
    yield (
        "guarded audit recovery may substitute the captured arena generation",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text, "let out = decode(owner,root,generation,records);",
            "let out = decode(owner,root,0,records);"),
    )
    yield (
        "audit replay may measure a different checkpoint root",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text, "super::projection::measure_checkpoint(tree,page,check_value,5u8)",
            "super::projection::measure_checkpoint(None,page,check_value,5u8)"),
    )
    yield (
        "audit replay may look up a different prior checkpoint key",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text,
            "crate::checkpoint_descent::lookup((),tree,key.as_slice(),page)",
            "crate::checkpoint_descent::lookup((),tree,&[],page)"),
    )
    yield (
        "audit replay may use bytes from a different value slot",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text,
            "bytes@,record@,source@),\n    {\n        let bytes = resolve_captured_slot(slot,",
            "bytes@,record@,source@),\n    {\n"
            "        let bytes = resolve_captured_slot(&crate::checkpoint_value::ValueSlot::Inline(Vec::new()),"),
    )
    yield (
        "an absent audit component may create a nonempty projection",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text, "overlay:crate::overlay::OverlayMap::empty(),depth:0,delta_bytes:0,",
            "overlay:crate::overlay::OverlayMap::empty(),depth:1,delta_bytes:0,"),
    )
    yield (
        "captured audit projection may replay a different component",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text,
            "super::projection::replay_captured_projection(head,p,version,check,load,source,",
            "super::projection::replay_captured_projection(ObjectId::new([0;32]),p,version,check,load,source,"),
    )
    yield (
        "captured indexed read retains an obsolete generation",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(text,
            "captured_owner,key,(generation,current),owned,current_index,current_pending,",
            "captured_owner,key,(current,current),owned,current_index,current_pending,"),
    )
    yield (
        "audit graph read loses the selected storage address",
        Path("crates/astrid-storage/src/storage_model/header_graph.rs"),
        lambda text: replace_once(text,
            "Ok(record) => load.ensures((owner,id),Ok(Some(record))),",
            "Ok(record) => exists|other:ObjectId| #[trigger] load.ensures((owner,other),Ok(Some(record))),"),
        Path("verification/hosted_indexed_audit_projection.rs"),
    )
    yield (
        "captured audit recovery may read its graph at a different commit",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text,
            "crate::header_graph::read_kv(p,root,graph_version,load)",
            "crate::header_graph::read_kv(p,crate::RootState { commit:ObjectId::new([0;32]),..root },graph_version,load)"),
    )
    yield (
        "captured audit recovery may bypass the recovered-root gate",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text,
            "if !crate::hot_lookup::same_root(recovered,Some(requested)) { return Err(4u8); }",
            "let _ = crate::hot_lookup::same_root(recovered,Some(requested));"),
    )
    yield (
        "captured audit recovery may load a different checkpoint page",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "let record = match captured_object(id,owner,generation,current,",
            "let record = match captured_object(ObjectId::new([0;32]),owner,generation,current,"),
    )
    yield (
        "captured audit recovery may read a different checkpoint key",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text,
            "namespace,key,requested,recovered,overlay,(),tree,load_page,resolve,decode,4u8,5u8",
            'namespace,"",requested,recovered,overlay,(),tree,load_page,resolve,decode,4u8,5u8'),
    )
    yield (
        "checkpoint slot resolution may load a different spill address",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text,
            "let load = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)\n"
            "        ensures out matches Ok(wrapper) ==> (record@)(id,wrapper),\n"
            "    {\n"
            "        match captured_object(id,owner",
            "let load = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)\n"
            "        ensures out matches Ok(wrapper) ==> (record@)(id,wrapper),\n"
            "    {\n"
            "        match captured_object(ObjectId::new([0;32]),owner"),
    )
    yield (
        "audit spill recovery may decode bytes outside the validated read",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "    let out = decode(&data.bytes);",
            "    let out = decode(&Vec::new());"),
    )
    yield (
        "captured range may return bytes without validating its reconstructed window",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text,
            "    publish_indexed_window(&output,expected,&result.leaves,object,shape,version,profile,\n"
            "        fanout,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,current_pending,\n"
            "        current_index,reader,format,hash,identify,digest)?;",
            "    let _ = (output,expected);"),
    )
    yield (
        "captured range reconstruction may open a different root address",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "crate::file_wire::load_member(id,read,|id:ObjectId|",
            "crate::file_wire::load_member(ObjectId::new([0;32]),read,|id:ObjectId|"),
    )
    yield (
        "recursive range traversal may skip all selected inner children",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "append_observed_children(loaded,initial,node.object",
            "append_observed_children(Vec::new(),initial,node.object"),
    )
    yield (
        "recursive range traversal may skip its selected terminal record",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "let out = append_observed_leaf(initial,node,version,limits.2,range);",
            "let out: Result<ObservedRange,Error> = Ok(initial);"),
    )
    yield (
        "range recursion may drop a successfully observed leaf",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "    leaves.push(leaf);",
            "    let _ = leaf;"),
    )
    yield (
        "range recursion may record another child position",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "push_tree_step(path,parent,pair.0.index,context.2)",
            "push_tree_step(path,parent,0,context.2)"),
    )
    yield (
        "range leaf observation may retain a different payload from the one emitted",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "LoadedChunk::retain(location.0,location.1,payload,path)",
            "LoadedChunk::retain(location.0,location.1,&[],path)"),
    )
    yield (
        "range observation may retain a different chunk start",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "advance_window(first,before,current.object,current.start,bytes,path,check)",
            "advance_window(first,before,current.object,0,bytes,path,check)"),
    )
    yield (
        "captured range publication may check the wrong side of the first chunk",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "{ verify(offset,bytes,path,false) }",
            "{ verify(offset,bytes,path,true) }"),
    )
    yield (
        "captured boundary checks the wrong side of the retained path",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "chunk_range::neighbor_edge(path,successor)",
            "chunk_range::neighbor_edge(path,!successor)"),
    )
    yield (
        "captured boundary checks the cache for an unrelated edge",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "let cached = known(edge.0,edge.1);",
            "let cached = known(edge.0,0);"),
    )
    yield (
        "left boundary evidence may claim a different requested offset",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "check_predecessor(edge,known,offset,retained,profile,load,",
            "check_predecessor(edge,known,0,retained,profile,load,"),
    )
    yield (
        "right boundary checks a prefix from the wrong chunk",
        Path("crates/astrid-storage/src/content_dag/boundary.rs"),
        lambda text: replace_once(text, "let prefix = neighbor_prefix(&right.bytes);",
            "let prefix = neighbor_prefix(left);"),
    )
    yield (
        "captured neighbor walk uses a different storage address",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text, "let result = captured_object(id,p,generation",
            "let result = captured_object(ObjectId::new([0;32]),p,generation"),
    )
    yield (
        "captured neighbor walk reads a different owner",
        Path("verification/hosted_neighbor_lookup.rs"),
        lambda text: replace_once(text, "{ read(owner,id) }", "{ read(&0u64,id) }"),
    )
    yield (
        "neighbor walk changes the target before dispatching a loaded node",
        Path("crates/astrid-storage/src/content_dag/neighbor_lookup.rs"),
        lambda text: replace_once(text, "        let action = step(current,target,record)?;",
            "        let action = step(current,0,record)?;"),
    )
    yield (
        "neighbor descent looks up the subtree base instead of the requested byte",
        Path("crates/astrid-storage/src/content_dag/neighbor_lookup.rs"),
        lambda text: replace_once(text, "at_offset(children,location.0,location.1)?",
            "at_offset(children,location.0,location.0)?"),
    )
    yield (
        "neighbor leaf admits the byte immediately after its payload",
        Path("crates/astrid-storage/src/content_dag/neighbor_lookup.rs"),
        lambda text: replace_once(text, "    if target < base || target >= end { return Err(OffsetLeafError::Outside); }",
            "    if target < base || target > end { return Err(OffsetLeafError::Outside); }"),
    )
    yield (
        "neighbor descent substitutes the parent extent for the selected child",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(text, "RangeShape { logical_bytes:visit.length,chunk_count:visit.chunks,tree_depth,profile:parent.profile,ends_file }",
            "RangeShape { logical_bytes:parent.logical_bytes,chunk_count:visit.chunks,tree_depth,profile:parent.profile,ends_file }"),
    )
    yield (
        "neighbor descent records a different child position",
        Path("crates/astrid-storage/src/content_dag/neighbor_lookup.rs"),
        lambda text: replace_once(text, "    next.push(TreeStep { tree,child_index,child_count });",
            "    next.push(TreeStep { tree,child_index:0,child_count });"),
    )
    yield (
        "neighbor lookup accepts a byte at the previous child end",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(text, "        if cursor <= target && target < end {",
            "        if cursor <= target && target <= end {"),
    )
    yield (
        "content range checks a different first chunk observation",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "    let checked = check_first(state,first)?;",
            "    let checked = check_first(state,FirstChunk::retain(0,&[],Vec::new()))?;"),
    )
    yield (
        "content window advances after a rejected adjacent observation",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "        check(prior,start,bytes,&path)?;", "        let _ = check(prior,start,bytes,&path);"),
    )
    yield (
        "content traversal loses the first observed chunk offset",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "        Self { start,prefix,path }", "        Self { start:0,prefix,path }"),
    )
    yield (
        "content boundary credits the successor slot as the predecessor edge",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "            Some(step.child_index.saturating_sub(1))", "            Some(step.child_index)"),
    )
    yield (
        "content traversal keeps only a prefix of the admitted chunk",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "        retained.extend_from_slice(bytes);",
            "        retained.extend_from_slice(neighbor_prefix(bytes));"),
    )
    yield (
        "content traversal validates a contiguous edge using the wrong chunk prefix",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "let prefix = neighbor_prefix(right.1);", "let prefix = neighbor_prefix(left.1);"),
    )
    yield (
        "content traversal credits the right child as the left edge",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "return AdjacentEdge::Found(prior.tree,prior.child_index,Ghost(at as int));",
            "return AdjacentEdge::Found(prior.tree,next.child_index,Ghost(at as int));"),
    )
    yield (
        "audit spill reconstruction substitutes a different opened extent",
        Path("verification/hosted_audit_replay.rs"),
        lambda text: replace_once(text, "        { descriptor.1 }", "        { 0 }"),
    )
    yield (
        "selected spill admits the descriptor under a different declared length",
        Path("crates/astrid-storage/src/kv/tree/spill_record.rs"),
        lambda text: replace_once(text, "open_value(file,declared,open,describe,mismatch)",
            "open_value(file,0,open,describe,mismatch)"),
    )
    yield (
        "full content read replaces the validated traversal buffer",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(text, "    Ok(bytes)\n}\n\n/// Return the buffer written", "    Ok(Vec::new())\n}\n\n/// Return the buffer written"),
    )
    yield (
        "content range admits a request past the opened file extent",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(text, "    if end <= logical_bytes { Some(end) } else { None }", "    Some(end)"),
    )
    yield (
        "content range drops the successfully validated delta",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "            Ok(delta)\n        } else {\n            assert(state.is_none());",
            "            Ok(empty)\n        } else {\n            assert(state.is_none());"),
    )
    yield (
        "production content range accepts a rejected final chunk",
        Path("crates/astrid-storage/src/content_dag/boundary.rs"),
        lambda text: replace_once(text, "            else { Err(invalid) }", "            else { Ok(None) }"),
    )
    yield (
        "production content boundary discards the stored gear seed",
        Path("crates/astrid-storage/src/content_dag/boundary.rs"),
        lambda text: replace_once(text, "maximum as usize),masks,seed)", "maximum as usize),masks,0)"),
    )
    yield (
        "content boundary scans the left chunk in place of the right prefix",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "        scan_cut_bytes(a,b,table,sizes,masks,seed)",
            "        scan_cut_bytes(a,a,table,sizes,masks,seed)"),
    )
    yield (
        "content cut scan caps the input at the average instead of the maximum",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "left.saturating_add(right).min(maximum)", "left.saturating_add(right).min(average)"),
    )
    yield (
        "content cut scan uses the strict mask for both phases",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "table[bits.saturating_sub(1)]", "table[bits.saturating_add(1)]"),
    )
    yield (
        "content cut scan uses the wrong gear table entry",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "    table[byte as usize]", "    table[0]"),
    )
    yield (
        "content cut scan resets the hash between the two masks",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "    match scan_cut_phase(index,remaining/2,hash,masks.1,seed,gear,Ghost(read)) {",
            "    match scan_cut_phase(index,remaining/2,0,masks.1,seed,gear,Ghost(read)) {",
        ),
    )
    yield (
        "content cut phase reuses the initial hash after a nonmatching pair",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "                current = next;\n                index += 1;",
            "                current = hash;\n                index += 1;"),
    )
    yield (
        "content cut validation discards the following bytes",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "cut(left,right) == left.len()", "cut(left,&[]) == left.len()"),
    )
    yield (
        "left content boundary selects the first chunk instead of its predecessor",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "    start.checked_sub(1)", "    Some(start)"),
    )
    yield (
        "content boundary records an edge without checking it",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(text, "    validate()?;\n    Ok(Some(edge))", "    Ok(Some(edge))"),
    )
    yield (
        "content boundary reads past the adjacent chunk start",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "if end < logical_bytes { RightBoundary::Neighbor(end) }\n    else if",
            "if end < logical_bytes { RightBoundary::Neighbor(end.saturating_add(1)) }\n    else if",
        ),
    )
    yield (
        "content release skips final boundary validation",
        Path("crates/astrid-storage/src/content_dag/chunk_range.rs"),
        lambda text: replace_once(
            text,
            "Some(window) => Some(validate(window)?),",
            "Some(window) => Some(window),",
        ),
    )
    yield (
        "content traversal starts with unrelated bytes",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(
            text,
            "    read(Vec::new())",
            "    read(vec![0u8])",
        ),
    )
    yield (
        "captured audit decoder discards the point reader result",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "crate::audit_binding::decode_intent_read(observed,",
            "crate::audit_binding::decode_intent_read(Ok(Some(Vec::new())),",
        ),
    )
    yield (
        "native audit intent read treats a storage failure as an absent intent",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text,
            "Ok(bytes) => decode_intent(bytes, decode),\n        Err(error) => Err(map(error)),",
            "Ok(bytes) => decode_intent(bytes, decode),\n        Err(_error) => Ok(None),",
        ),
    )
    yield (
        "native audit replay compares the decoded entry against itself",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(
            text,
            "replay_head(row,head,same,|selected:Id|",
            "replay_head(row,Some(row),same,|selected:Id|",
        ),
    )
    yield (
        "live closure expansion skips the retained record",
        Path("crates/astrid-storage/src/engine/durable/closure_load.rs"),
        lambda text: replace_once(
            text,
            "walk::schedule(record.references(),stack);\n    records.insert(id,record);",
            "walk::schedule(record.references(),stack);",
        ),
    )
    yield (
        "live closure expansion loads a different record address",
        Path("crates/astrid-storage/src/engine/durable/closure_load.rs"),
        lambda text: replace_once(
            text,
            "let record = load(id)?;\n    retain_expanded(id,record,records,stack);",
            "let record = load(ObjectId::new([0;32]))?;\n    retain_expanded(id,record,records,stack);",
        ),
    )
    yield (
        "captured closure walk loses the exact expanded record set",
        Path("crates/astrid-storage/src/engine/durable/closure_walk.rs"),
        lambda text: replace_once(
            text,
            "final(source).expanded() == old(source).expanded().union(seen@.difference(cached@))",
            "final(source).expanded().subset_of(old(source).expanded().union(seen@.difference(cached@)))",
        ),
        Path("crates/astrid-storage/src/engine/durable/closure_load.rs"),
    )
    yield (
        "captured closure loader reads a different object address",
        Path("verification/hosted_chunk_range_sources.rs"),
        lambda text: replace_once(
            text,
            "    { load(id)?.ok_or(reject) };\n    proof {",
            "    { load(ObjectId::new([0;32]))?.ok_or(reject) };\n    proof {",
        ),
    )
