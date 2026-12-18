"""Audit intent ordering and content traversal mutation cases."""

from pathlib import Path

from .common import replace_once


def audit_intent_cases():
    yield (
        "audit page continuation may omit its namespace",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text,
            "{ system_key(namespace,cursor) });",
            "{ system_key(cursor,namespace) });"),
    )
    yield (
        "pending index may retain a receipt of the wrong kind",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text,
            "Some(retained) => retained == row && accept.ensures((&row,), true),",
            "Some(retained) => retained == row,"),
        Path("verification/hosted_audit_index.rs"),
    )
    yield (
        "pending audit page may return an unchecked receipt",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text,
            "        check(entry)?;",
            "        if index != 0 { check(entry)?; }"),
    )
    yield (
        "audit rebuild cursor may advance after a failed row update",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text,
            "    applied?;\n    Ok(Some(cursor))",
            "    let _ = applied;\n    Ok(Some(cursor))"),
    )
    yield (
        "audit rebuild cursor may come from a different row",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text,
            "ensures out.0 == row.0 && apply.ensures((row.1,),out.1),",
            "ensures apply.ensures((row.1,),out.1),"),
        Path("verification/hosted_audit_index.rs"),
    )
    yield (
        "audit index readiness may publish after a failed rebuild",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text, "    rebuilt?;","    let _ = rebuilt;"),
    )
    yield (
        "audit startup may accept an unrecognized pending index version",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text,
            "Some(bytes) => if bytes@ == seq![supported] { out == Ok(true) }\n            else { out matches Err(error) && unsupported.ensures((),error) },",
            "Some(bytes) => bytes@ == seq![supported] ==> out == Ok(true),"),
        Path("verification/hosted_audit_replay.rs"),
    )
    yield (
        "startup replay loses the intent decoded from the addressed bytes",
        Path("crates/astrid-audit/src/storage/binding.rs"),
        lambda text: replace_once(text,
            "Ok(Some(intent)) => decode.ensures((&bytes,),Ok(intent.row())),",
            "Ok(Some(_)) => true,"),
        Path("verification/hosted_audit_replay.rs"),
    )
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
        Path("verification/hosted_chunk_range_append.rs"),
        lambda text: replace_once(text, "complete_range(expected, bytes.len(), bytes.clone(),", "complete_range(expected, bytes.len(), Vec::new(),"),
    )
    yield (
        "chunk recursion loses the paired visit and record",
        Path("crates/astrid-storage/src/content_dag/child_range.rs"),
        lambda text: replace_once(text, "ensures visit.ensures((pair.0,pair.1),out),", "ensures true,"),
        Path("verification/hosted_chunk_range_append.rs"),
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
        Path("verification/hosted_chunk_range_leaf_reads.rs"),
        lambda text: replace_once(
            text,
            "    Ok(bytes.clone())\n}\n\n/// Use the staged record or the captured authenticated index",
            "    Ok(Vec::new())\n}\n\n/// Use the staged record or the captured authenticated index",
        ),
    )
    yield (
        "indexed leaf returns a buffer unrelated to the authenticated frame",
        Path("verification/hosted_chunk_range_leaf_reads.rs"),
        lambda text: replace_once(
            text,
            "    let out = bytes.clone();\n    assert(out@ == payload_slice(visit,owned.contents().2,start,end));",
            "    let out = Vec::new();\n    assert(out@ == payload_slice(visit,owned.contents().2,start,end));",
        ),
    )
    yield (
        "pending leaf substitutes its captured generation for the current one",
        Path("verification/hosted_chunk_range_leaf_reads.rs"),
        lambda text: replace_once(
            text,
            "                captured_owner,key,generation,current,pending,index,current_pending,current_index,",
            "                captured_owner,key,generation,generation,pending,index,current_pending,current_index,",
        ),
    )
    yield (
        "warm leaf lookup substitutes the stored key for the requested key",
        Path("verification/hosted_chunk_range_leaf_reads.rs"),
        lambda text: replace_once(
            text,
            "            cache_owner,*captured_owner,cache_key,key,cached,lifecycle,recovery,tick,projection,",
            "            cache_owner,*captured_owner,cache_key,cache_key,cached,lifecycle,recovery,tick,projection,",
        ),
    )
    yield (
        "retained leaf accepts the recorded owner as the requester",
        Path("verification/hosted_chunk_range_leaf_reads.rs"),
        lambda text: replace_once(
            text,
            "        resident_owner,requester,resident_key,request,resident,lifecycle,recovery,0,0,",
            "        resident_owner,resident_owner,resident_key,request,resident,lifecycle,recovery,0,0,",
        ),
    )
    yield (
        "retained leaf releases a range with no extent check",
        Path("verification/hosted_chunk_range_leaf_reads.rs"),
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
        Path("verification/hosted_chunk_range_append.rs"),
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
            "    Some(IndexedTable::new())\n}\n\n/// Publish the exact collected table",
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
        Path("verification/hosted_chunk_range_append.rs"),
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
        Path("verification/hosted_chunk_range_append.rs"),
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
