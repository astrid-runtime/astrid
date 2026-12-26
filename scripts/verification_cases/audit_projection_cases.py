"""Audit projection and checkpoint record mutation cases."""

from pathlib import Path

from .common import replace_once


def audit_projection_cases():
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
        Path("verification/hosted_chunk_range_append.rs"),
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
        Path("verification/hosted_chunk_range_append.rs"),
        lambda text: replace_once(
            text,
            "let bytes = append_loaded_children(loaded,initial,",
            "let bytes = append_loaded_children(Vec::new(),initial,",
        ),
    )
    yield (
        "range worker dispatch returns the prefix without visiting the node",
        Path("verification/hosted_chunk_range_append.rs"),
        lambda text: replace_once(
            text,
            "    let out = child_range::dispatch_range(node,initial,kind,leaf,inner,reject);",
            "    let out = Ok(initial.clone());",
        ),
    )
    yield (
        "recursive append attributes child bytes to the parent depth",
        Path("verification/hosted_chunk_range_append.rs"),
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
        Path("verification/hosted_chunk_range_append.rs"),
        lambda text: replace_once(
            text,
            "    let expected = sourced_children(node.record,node.base_offset,range,source);",
            "    let expected = Seq::empty();",
        ),
    )
    yield (
        "executable recursive range skips a selected child",
        Path("verification/hosted_chunk_range_append.rs"),
        lambda text: replace_once(
            text,
            "                    append_sourced_range_observed(next,state,version,limits,range,read,observe,source)",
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
        Path("verification/hosted_chunk_range_append.rs"),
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
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "        crate::audit_binding::decode_intent_read(opened,|error:u8| -> (mapped:u8) ensures mapped == error, { error },decode)",
            "        let _ = opened?;\n        crate::audit_binding::decode_intent(None,decode)",
        ),
    )
    yield (
        "audit checkpoint descent substitutes an empty physical key",
        Path("verification/hosted_audit_recovery_row.rs"),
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
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "                Ok(value) => Ok(value),\n                Err(crate::spill_record::ResolveError::Source(error))",
            "                Ok(_) => Ok(Vec::new()),\n                Err(crate::spill_record::ResolveError::Source(error))",
        ),
    )
    yield (
        "chunked audit checkpoint passes a different spill length",
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "reconstruct_chunked_slot(wrapper,length,maximum,file_version,load,read,errors.2,source)",
            "reconstruct_chunked_slot(wrapper,1,maximum,file_version,load,read,errors.2,source)",
        ),
    )
    yield (
        "captured audit projection bypasses its selected checkpoint tree",
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "                state,projection.tree,load_page,versions.0,versions.1,versions.2,maximum,",
            "                state,Some(requested.commit),load_page,versions.0,versions.1,versions.2,maximum,",
        ),
    )
    yield (
        "audit graph bypasses the owning KV component",
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "            match crate::header_graph::read_kv(principal,root,graph_version,graph_read) {\n                Ok(value) => Ok(value),",
            "            match crate::header_graph::read_kv(principal,root,graph_version,graph_read) {\n                Ok((graph,_)) => Ok((graph,None)),",
        ),
    )
    yield (
        "audit projection replay substitutes a different component head",
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "        { replay_audit_projection(owner,id,delta,measure,start,values,translate) };",
            "        { replay_audit_projection(owner,crate::ObjectId::new([0;32]),delta,measure,start,values,translate) };",
        ),
    )
    yield (
        "audit projection replay decodes a different record id",
        Path("verification/hosted_audit_recovery_row.rs"),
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
        Path("verification/hosted_audit_recovery_row.rs"),
        lambda text: replace_once(
            text,
            "crate::read_admission::read_until_current(p,key,state,probe,read)",
            "crate::read_admission::read_until_current(p,crate::ObjectId::new([0;32]),state,probe,read)",
        ),
    )
    yield (
        "captured projection decodes a different storage record",
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            "crate::projection_record::read_at(owner,id,version,crate::projection_record::ROOT_LABEL,load,check)",
            "crate::projection_record::read_at(owner,ObjectId::new([0;32]),version,crate::projection_record::ROOT_LABEL,load,check)",
        ),
    )
    yield (
        "captured projection chain substitutes its starting head",
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            "let result = replay_audit_projection(owner,id,fetch,measure,start,values,translate);",
            "let result = replay_audit_projection(owner,ObjectId::new([0;32]),fetch,measure,start,values,translate);",
        ),
    )
    yield (
        "audit intent decodes from a substituted projection",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "replay_captured_projection(head,owner,version,check,graph,source,",
            "replay_captured_projection(ObjectId::new([0;32]),owner,version,check,graph,source,",
        ),
    )
    yield (
        "audit checkpoint descent loads a different captured page",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "let record = graph(owner,id)?;",
            "let record = graph(owner,ObjectId::new([0;32]))?;",
        ),
    )
    yield (
        "audit spill fetch substitutes a different object",
        Path("verification/hosted_audit_projection_capture.rs"),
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
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            "validate_checkpoint((),root,page,check,translate)",
            "validate_checkpoint((),ObjectId::new([0;32]),page,check,translate)",
        ),
    )
    yield (
        "audit checkpoint page loader decodes under a different address",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "crate::checkpoint_record::read(id,&record,version,validate)",
            "crate::checkpoint_record::read(ObjectId::new([0;32]),&record,version,validate)",
        ),
    )
    yield (
        "audit checkpoint measurement skips all spilled-value checks",
        Path("verification/hosted_audit_projection_capture.rs"),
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
        Path("verification/hosted_audit_projection_capture.rs"),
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
        Path("verification/hosted_audit_recovery_row.rs"),
    )
    yield (
        "captured replay drops the history tied to its selected chain",
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            """&& (exists|m:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>>|
            #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals
            && #[trigger] crate::projection_recovery::chain_batches(owner,id,chain,m,start,values.0,values.1,history,(projection,()))),""",
            """&& (exists|m:crate::projection_recovery::Measured<(),()>|
            #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals),""",
        ),
        Path("verification/hosted_audit_projection_capture.rs"),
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
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            "crate::spill_record::valid_payload(&record,versions.0,length) && bytes == record.contents().2\n            },\n    }\n}\n\nproof fn bind_captured_slot",
            "crate::spill_record::valid_payload(&record,versions.0,length) && bytes == Seq::<u8>::empty()\n            },\n    }\n}\n\nproof fn bind_captured_slot",
        ),
    )
    yield (
        "captured audit lookup starts at a substituted checkpoint root",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "crate::checkpoint_descent::lookup((),tree,key.as_slice(),page)",
            "crate::checkpoint_descent::lookup((),Some(ObjectId::new([0;32])),key.as_slice(),page)",
        ),
    )
    yield (
        "captured checkpoint branch substitutes a value-reference label",
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            "crate::checkpoint_reference::wire(crate::checkpoint_reference::Relation::Child,i as usize),",
            "crate::checkpoint_reference::wire(crate::checkpoint_reference::Relation::Value,i as usize),",
        ),
    )
    yield (
        "captured checkpoint leaf reads the key prefix as its key",
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            "row.key@ == bytes.subrange(path[i].0 as int+4,body)",
            "row.key@ == bytes.subrange(path[i].0 as int,body)",
        ),
    )
    yield (
        "captured checkpoint measurement requires a wire record for a different page",
        Path("verification/hosted_audit_projection_replay.rs"),
        lambda text: replace_once(
            text,
            "checkpoint_wire_body(record,page))\n                &&& match &page.node",
            "checkpoint_wire_body(record,page) && page.object != id)\n                &&& match &page.node",
        ),
    )
    yield (
        "captured audit decoder samples the recovered root for a different owner",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "let recovered = crate::root_transition::published(recovered_roots,owner);",
            "let recovered = crate::root_transition::published(recovered_roots,&0u64);",
        ),
    )
    yield (
        "captured audit decoder skips the current generation check",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "read.confirm(current).is_some()",
            "read.confirm(captured).is_some()",
        ),
    )
    yield (
        "guarded recovery snapshot materializes a different arena generation",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "let records = materialize(guard,root,generation)?;",
            "let records = materialize(guard,root,0)?;",
        ),
    )
    yield (
        "guarded audit closure materializes a root outside the selected owner",
        Path("verification/hosted_audit_projection_capture.rs"),
        lambda text: replace_once(
            text,
            "crate::closure_load::materialize(view.records,root.commit)",
            "crate::closure_load::materialize(view.records,ObjectId::new([0;32]))",
        ),
    )
