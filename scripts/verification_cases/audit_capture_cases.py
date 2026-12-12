"""Audit capture, placement, and replay mutation cases."""

from pathlib import Path

from .common import replace_once


def audit_capture_cases():
    yield (
        "captured replay discards the checkpoint slot before resolving it",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "crate::related_selection::resolve_lookup(slot,resolve_slot)?;",
            "crate::related_selection::resolve_lookup(Ok(None),resolve_slot)?;",
        ),
    )
    yield (
        "audit decoder substitutes bytes for a selected overlay value",
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "        crate::audit_binding::decode_intent_read(opened,|error:u8| -> (mapped:u8) ensures mapped == error, { error },decode)",
            "        let bytes = opened?.map(|_| Vec::new());\n        crate::audit_binding::decode_intent(bytes,decode)",
        ),
    )
    yield (
        "audit checkpoint handoff discards the reconstructed byte witness",
        Path("verification/hosted_audit_recovery_row.rs"),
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
        "checkpoint audit read may discard a present overlay value",
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(text,
            "&&& (out == Ok(None) ==> !(overlay.value_at(address) matches Some(Some(_))))",
            "&&& true"),
        Path("verification/hosted_indexed_neighbor.rs"),
    )
    yield (
        "guarded audit absence may discard the checkpoint evidence",
        Path("verification/hosted_indexed_neighbor.rs"),
        lambda text: replace_once(text,
            "Some(root) => captured_checkpoint_slot(owner,root,address,None,version,source),",
            "Some(_) => true,"),
        Path("verification/hosted_indexed_audit_projection.rs"),
    )
    yield (
        "guarded audit recovery may report absence without an acquired root",
        Path("verification/hosted_indexed_audit_projection.rs"),
        lambda text: replace_once(text,
            "let Some((root,generation,records)) = captured else { return Err(4u8); };",
            "let Some((root,generation,records)) = captured else { return Ok(None); };"),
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
        Path("verification/hosted_audit_projection_capture.rs"),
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
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "    { load(id)?.ok_or(reject) };\n    proof {",
            "    { load(ObjectId::new([0;32]))?.ok_or(reject) };\n    proof {",
        ),
    )
