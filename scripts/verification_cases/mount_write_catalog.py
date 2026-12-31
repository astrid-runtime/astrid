"""Mutations of mounted write receipts and content catalog validation."""

from pathlib import Path

from .common import replace_once


def consumer_defects():
    yield (
        "mount replay accepts journal bytes detached from the selected startup frame",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "            && calls[i].1 == body,",
            "            ,",
        ),
    )
    yield (
        "mount replay ignores the decoded owner's retained root",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "    match loaded.roots.get(&key) {",
            "    match None::<&crate::RootState> {",
        ),
    )
    yield (
        "mount recovery drops the committed transition when the reply waiter is interrupted",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "    let replay = if selected == row.0 {",
            "    let replay = if selected == row.0 && !interrupted {",
        ),
    )
    yield (
        "mount response framing drops the dispatch lease identity",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "lease == bound.binding().0\n        && live == bound.binding().1.needs_live_lease(stale_message)",
            "live == bound.binding().1.needs_live_lease(stale_message)",
        ),
        Path("verification/hosted_mount_refusal.rs"),
    )
    yield (
        "mount frame marks a successful reply exempt from the lease check",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "    let live = reply.requires_live_lease(stale_message);",
            "    let live = false;",
        ),
    )
    yield (
        "cancelled mount reply substitutes unrelated bytes for accepted progress",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "        if wake.cancelled { return (Ok(false),Ghost(sent),Ghost(i as nat)); }",
            "        if wake.cancelled { return (Ok(false),Ghost(Seq::new(1, |_:int| 255u8)),Ghost(i as nat)); }",
        ),
    )
    yield (
        "mounted reply swallows a transport flush error",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "                Err(error) => return (Err(error),Ghost(sent),Ghost(writes.len() as nat)),\n            };\n            assert(value == ());",
            "                Err(_) => (),\n            };\n            assert(value == ());",
        ),
    )
    yield (
        "mounted reply prepares success after its receipt waiter is interrupted",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "poll_mount_receipt(selected,row,interrupted)",
            "poll_mount_receipt(selected,row,false)",
        ),
    )
    yield (
        "mounted committed reply bypasses the selected serializer",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "    let body = match reply.serialize_with(v1,v2) {",
            "    let body = match Ok::<Vec<u8>,E>(Vec::new()) {",
        ),
    )
    yield (
        "mounted committed reply flushes an incomplete frame",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "    if !complete { return None; }\n    let ack = crate::lease_model::replay::poll_committed_mount_reply(",
            "    let ack = crate::lease_model::replay::poll_committed_mount_reply(",
        ),
    )
    yield (
        "mounted committed reply ignores the sampled lease expiry",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "        gate,lease,request,outcome,live,stale_message,",
            "        gate,lease,request,outcome,true,stale_message,",
        ),
    )
    yield (
        "mounted receipt poll accepts another submission",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "    if selected == row.0 {",
            "    if true {",
        ),
    )
    yield (
        "mounted group acknowledgement reads the first submission instead of the selected one",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "    let row = done[submission.0];",
            "    let row = done[0];",
        ),
    )
    yield (
        "mounted group acknowledgement substitutes the frontier error",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "        Err(error) => return (row.0,Err(error)),",
            "        Err(_) => return (row.0,Err(0)),",
        ),
    )
    yield (
        "mounted write replay reuses the queued permit as fresh",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "ensures out == fresh,\n        { fresh },",
            "ensures out == Some(retained),\n        { Some(retained) },",
        ),
    )
    yield (
        "mount replay substitutes the predecessor for the acknowledged root",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "prior,receipt,Some(root));",
            "prior,receipt,Some(prior));",
        ),
    )
    yield (
        "mount append drops a successful publication receipt",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "    Ok(Some(acknowledge_write(Ok(root),length,acknowledge)?))",
            "    Ok(None)",
        ),
    )
    yield (
        "mount acknowledgement changes the written length",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "    Ok(acknowledge(root,length))",
            "    Ok(acknowledge(root,0))",
        ),
    )
    yield (
        "content acknowledgement substitutes the committed object count",
        Path("crates/astrid-storage/src/engine/commit_outcome.rs"),
        lambda source: replace_once(
            source,
            "        finish(self.root,self.objects_inserted)",
            "        finish(self.root,0)",
        ),
    )
    yield (
        "mount filesystem completion omits dirty accounting",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "    class.finish(result,account)",
            "    result",
        ),
    )
    yield (
        "mount replacement emits zeroes over a patch span",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "ReplacementSpan::Patch(start,count) => (count, ReplacementChunk::Patch(patch_bytes(data,start,count))),",
            "ReplacementSpan::Patch(_start,count) => (count, ReplacementChunk::Zero(count)),",
        ),
    )
    yield (
        "mount replacement publishes at a different offset",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"),
        lambda source: replace_once(
            source,
            "    publish(path,old,new,offset,data)",
            "    publish(path,old,new,0,data)",
        ),
    )
    yield (
        "catalog write proceeds after the held object changes",
        Path("crates/astrid-storage/src/content/store/commit_candidate.rs"),
        lambda source: replace_once(
            source,
            "    if held.is_some() && !RootState::matches_entry(held,observed) { return Err(CatalogWriteConflict); }\n",
            "",
        ),
    )
    yield (
        "catalog retry reuses the stale snapshot",
        Path("verification/hosted_catalog_charge/captured_source.rs"),
        lambda source: replace_once(
            source,
            "return if fresh { Err(254u8) } else { Ok((true,Attempt::Retry)) };",
            "return if fresh { Err(254u8) } else { Ok((false,Attempt::Retry)) };",
        ),
    )
    yield (
        "catalog arena retention checks captured membership",
        Path("verification/hosted_catalog_charge/captured_source.rs"),
        lambda source: replace_once(
            source,
            "                        p,key,generations,shared,current_index,current_pending,",
            "                        p,key,generations,shared,index,current_pending,",
        ),
    )
    yield (
        "catalog publication bypasses root recheck",
        Path("crates/astrid-storage/src/kv/tree/memo_admission.rs"),
        lambda source: replace_once(
            source,
            "        if self.admits_root(observed,owner,expected,sample) {",
            "        if true {",
        ),
    )
    yield (
        "catalog checked branch action changes the decoded left child",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "        Some(true) => Ok(CheckedEnter::Branch((left,right,bit))),",
            "        Some(true) => Ok(CheckedEnter::Branch((right,right,bit))),",
        ),
    )
    yield (
        "catalog enter checks the record for a different visit",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    match check(root) {",
            "    match check(CatalogRoot::from_summary(ObjectId::new([0;32]),root.summary)) {",
        ),
    )
    yield (
        "catalog driver records the leaf under a different object",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "        record_validation(&mut self.results,root.object,range);",
            "        record_validation(&mut self.results,ObjectId::new([0;32]),range);",
        ),
    )
    yield (
        "catalog root traversal seeds a different object",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    pending.push(CatalogVisit::Enter(root,None));",
            "    pending.push(CatalogVisit::Enter(CatalogRoot::from_summary(ObjectId::new([0;32]),root.summary),None));",
        ),
    )
    yield (
        "catalog load-and-check uses a different pending ID",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference/node.rs"),
        lambda source: replace_once(
            source,
            "    let (state,record) = match load(state,root.object) {",
            "    let (state,record) = match load(state,ObjectId::new([0;32])) {",
        ),
    )
    yield (
        "catalog node entry validates a different owning file",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference/node.rs"),
        lambda source: replace_once(
            source,
            "            match check_leaf_entry(root.summary,&name,file,logical,file_check) {",
            "            match check_leaf_entry(root.summary,&name,ObjectId::new([0;32]),logical,file_check) {",
        ),
    )
    yield (
        "catalog name admission accepts text with different bytes",
        Path("crates/astrid-storage/src/content/name.rs"),
        lambda source: replace_once(
            source,
            "        if decoded != bytes {\n            return Err(ContentNameError::InvalidUtf8);\n        }\n        assert(decoded@ =~= bytes@);\n",
            "",
        ),
    )
    yield (
        "catalog node dispatch skips the typed record check",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference/node.rs"),
        lambda source: replace_once(
            source,
            "    if !catalog_node_type(record,version) { return Err(NodeDecodeError::Type); }\n",
            "",
        ),
    )
    yield (
        "scheduled leaf records an unchecked parent summary",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    if !summary.matches(expected) { return Err(LeafEntryError::Summary); }\n",
            "",
        ),
    )
    yield (
        "catalog leaf decode ignores its record logical length",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    if record.logical_bytes() != logical { return Err(LeafDecodeError::LogicalLength); }\n",
            "",
        ),
    )
    yield (
        "catalog branch decodes the right summary from the left field",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    let right_summary = decode_summary(bytes,33).ok_or(BranchDecodeError::Overflow)?;",
            "    let right_summary = decode_summary(bytes,9).ok_or(BranchDecodeError::Overflow)?;",
        ),
    )
    yield (
        "catalog branch admits a different parent summary",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "    Some(CatalogSummary::join(left,right)?.matches(parent))",
            "    let _ = CatalogSummary::join(left,right)?;\n    Some(true)",
        ),
    )
    yield (
        "recorded catalog branch schedules unrelated exit children",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "        ValidationVisit::Exit(parent.object,(left,right,bit)),",
            "        ValidationVisit::Exit(parent.object,(right,right,bit)),",
        ),
    )
    yield (
        "catalog node decode ignores the recorded format version",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "        && record.format_version().get() == version.get()\n",
            "",
        ),
    )
    yield (
        "catalog summary decodes entry count from the quota word",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "        entries: u64::from_le_bytes(entries),",
            "        entries: u64::from_le_bytes(quota),",
        ),
    )
    yield (
        "catalog cache probe changes the captured record key",
        Path("verification/hosted_catalog_charge/captured_source.rs"),
        lambda source: replace_once(
            source,
            "                *cache_owner,*p,*cache_key,key,Arc::clone(cached),lifecycle,recovery,0,0,",
            "                *cache_owner,*p,*cache_key,*cache_key,Arc::clone(cached),lifecycle,recovery,0,0,",
        ),
    )
    yield (
        "cold catalog traversal reads a different retained object",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "            recovered,reader,index,owner,id,format,hash,identify,",
            "            recovered,reader,index,owner,crate::ObjectId::new([0;32]),format,hash,identify,",
        ),
    )
    yield (
        "required catalog record uses a different object ID",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    match load(owner,object)? {",
            "    match load(owner,ObjectId::new([0;32]))? {",
        ),
    )
    yield (
        "catalog branch exit records a different parent",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    record_validation(results,parent,joined);",
            "    record_validation(results,ObjectId::new([0;32]),joined);",
        ),
    )
    yield (
        "catalog leaf trace records the checked range under a different node",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "    crate::catalog_leaf_reference::record_validation(results,root.object,range);",
            "    crate::catalog_leaf_reference::record_validation(results,crate::ObjectId::new([0;32]),range);",
        ),
    )
    yield (
        "catalog branch trace enrolls a different node",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "    if !crate::catalog_leaf_reference::enter_node(seen,root.object) { return false; }",
            "    if !crate::catalog_leaf_reference::enter_node(seen,crate::ObjectId::new([0;32])) { return false; }",
        ),
    )
    yield (
        "catalog traversal treats a failed visit as completion",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "            return Err(error);\n        }\n        proof {",
            "            return Ok(());\n        }\n        proof {",
        ),
    )
    yield (
        "catalog traversal dispatch changes the exit object",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "ValidationVisit::Exit(parent,children) => match state.finish_branch(parent,children)",
            "ValidationVisit::Exit(parent,children) => match state.finish_branch(ObjectId::new([0;32]),children)",
        ),
    )
    yield (
        "catalog validation skips a pending visit",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    stack.pop()",
            "    let _ = stack.pop();\n    stack.pop()",
        ),
    )
    yield (
        "catalog validation publishes a leaf despite a file check error",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "    check(file,length)?;",
            "    let _ = check(file,length);",
        ),
    )
    yield (
        "catalog leaf accounting bypasses the named file length check",
        Path("verification/hosted_catalog_charge/leaf_visit.rs"),
        lambda source: replace_once(
            source,
            "            match file_wire::check_length(id,len,file_version,file,profile) {\n                Ok(()) => Ok(()),\n                Err(_) => Err(missing),\n            }",
            "            Ok(())",
        ),
    )
    yield (
        "catalog leaf range returns the wrong quota accounting",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "    Ok(ValidatedRange {summary,min:duplicate(name),max:duplicate(name)})",
            "    Ok(ValidatedRange {summary: CatalogSummary { entries: 0, ..summary },min:duplicate(name),max:duplicate(name)})",
        ),
    )
    yield (
        "catalog parent range uses the inner child endpoints",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "            min: left.min,\n            max: right.max,",
            "            min: right.min,\n            max: left.max,",
        ),
    )
    yield (
        "catalog validation records a result under a different node",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    let _ = results.insert(id,result);",
            "    let _ = results.insert(ObjectId::new([0;32]),result);",
        ),
    )
    yield (
        "catalog validation consumes a different completed node",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    results.remove(&id)",
            "    results.remove(&ObjectId::new([0;32]))",
        ),
    )
    yield (
        "catalog validation reenters a previously seen node",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    seen.insert(id)",
            "    { let _ = seen.insert(id); true }",
        ),
    )
    yield (
        "catalog validation schedules a branch before its children",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    stack.push(exit);\n    stack.push(right);\n    stack.push(left);",
            "    stack.push(right);\n    stack.push(left);\n    stack.push(exit);",
        ),
    )
    yield (
        "catalog split skips the first set bit of a difference byte",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "            return Some(i);",
            "            return Some(i.saturating_add(1));",
        ),
    )
    yield (
        "catalog split skips the first differing byte",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "        if xor != 0 { return Some((i,xor)); }",
            "        if xor != 0 { return Some((i.saturating_add(1),xor)); }",
        ),
    )
    yield (
        "catalog branch validation accepts a noncanonical split",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    ordered && !left[0] && !left[1] && right[0] && right[1] && first_difference == split",
            "    ordered && !left[0] && !left[1] && right[0] && right[1]",
        ),
    )
    yield (
        "catalog branch exit bypasses the checked partition",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    if !check_catalog_partition(bit,&l,&r).ok_or(BranchExitError::Overflow)? {",
            "    if false {",
        ),
    )
    yield (
        "catalog routing validation substitutes a bit within the byte",
        Path("crates/astrid-storage/src/content/name.rs"),
        lambda source: replace_once(
            source,
            "        Some(self.catalog_branch(byte_index,within))",
            "        Some(self.catalog_branch(byte_index,0))",
        ),
    )
    yield (
        "catalog validation ignores the right child summary",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "    expected_left.matches(actual_left) && expected_right.matches(actual_right)",
            "    expected_left.matches(actual_left)",
        ),
    )
    yield (
        "catalog final validation ignores pending visits",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    if !pending.is_empty() { return Err(RootValidationError::Incomplete); }\n",
            "",
        ),
    )
    yield (
        "catalog validation accepts an unfinished traversal",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "        if remaining_empty && summary.matches(self.summary) {",
            "        if summary.matches(self.summary) {",
        ),
    )
    yield (
        "decoded catalog root substitutes an object identity",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "        Self { object, summary }",
            "        Self { object: crate::storage_model::ObjectId::new([0;32]), summary }",
        ),
    )
    yield (
        "catalog validation cache accepts a different root",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "    crate::storage_model::RootState::matches_entry(Some(expected), observed)",
            "    observed.is_some()",
        ),
    )
    yield (
        "catalog validation ignores the exact entry count",
        Path("crates/astrid-storage/src/content/catalog/summary.rs"),
        lambda source: replace_once(
            source,
            "            && self.entries == other.entries",
            "",
        ),
    )
    yield (
        "cold file lookup starts outside the recovered catalog",
        Path("verification/hosted_workspace_references.rs"),
        lambda source: replace_once(
            source,
            "    let out = crate::hosted_catalog_charge::catalog_lookup_from_scoped_records(owner,root,name,fetch,decode);",
            "    let out = crate::hosted_catalog_charge::catalog_lookup_from_scoped_records(owner,ObjectId::new([0;32]),name,fetch,decode);",
        ),
    )
    yield (
        "cold catalog uses recovered commit references instead of state references",
        Path("verification/hosted_workspace_references.rs"),
        lambda source: replace_once(
            source,
            "    let out = crate::hosted_header_components::catalog_from_state(owner,root,&graph.state,catalog,charge);",
            "    let out = crate::hosted_header_components::catalog_from_state(owner,root,&graph.commit,catalog,charge);",
        ),
    )
    yield (
        "cold header graph loads a different arena object",
        Path("verification/cold_file_content/pooled/header.rs"),
        lambda source: replace_once(source,
            "pooled::cold_read_retained(recovered,reader,index,p,id,format,hash,identify,resources)",
            "pooled::cold_read_retained(recovered,reader,index,p,ObjectId::new([0;32]),format,hash,identify,resources)"),
    )
    yield (
        "cold arena retry reads a different row",
        Path("verification/recovered_roots/pooled.rs"),
        lambda source: replace_once(
            source,
            "            recovered,reader,index,p,object,current,current,format,hash,identify,resources,",
            "            recovered,reader,index,p,ObjectId::new([0;32]),current,current,format,hash,identify,resources,",
        ),
    )
    yield (
        "retained read retry loop addresses a different object",
        Path("verification/hosted_recovered_roots.rs"),
        lambda source: replace_once(
            source,
            "    crate::read_admission::read_until_current(owner,id,state,probe,read)",
            "    crate::read_admission::read_until_current(owner,ObjectId::new([0;32]),state,probe,read)",
        ),
    )
    yield (
        "cold arena snapshot captures a different object",
        Path("verification/recovered_roots/pooled.rs"),
        lambda source: replace_once(
            source,
            "                crate::overlay_object::read_snapshot(&pending,guard,generation,object)",
            "                crate::overlay_object::read_snapshot(&pending,guard,generation,ObjectId::new([0;32]))",
        ),
    )
    yield (
        "retained snapshot bypasses the retention generation",
        Path("verification/recovered_roots/pooled.rs"),
        lambda source: replace_once(
            source,
            "            _owner,object,(generation,current),record,index,&pending,",
            "            _owner,object,(generation,generation),record,index,&pending,",
        ),
    )
    yield (
        "retained arena read discards the requested generation",
        Path("verification/recovered_roots/pooled.rs"),
        lambda source: replace_once(
            source,
            "    let out = crate::indexed_frame::read_current_pooled(reader,generation,(id,loc),format,hash,identify,resources);",
            "    let out = crate::indexed_frame::read_current_pooled(reader,reader.generation,(id,loc),format,hash,identify,resources);",
        ),
    )
    yield (
        "cold graph loads a different retained record",
        Path("verification/hosted_workspace_references.rs"),
        lambda source: replace_once(
            source,
            "        let record = recovered.records.get(&id).ok_or(())?;",
            "        let record = recovered.records.get(&ObjectId::new([0;32])).ok_or(())?;",
        ),
    )
    yield (
        "journal-backed cold header drops the recovered root map",
        Path("verification/hosted_workspace_references.rs"),
        lambda source: replace_once(
            source,
            "    cold_recovered_header(&recovered.roots,owner,decode)",
            "    cold_recovered_header(&std::collections::BTreeMap::new(),owner,decode)",
        ),
    )
    yield (
        "cold header decode ignores the recovered owner root",
        Path("verification/hosted_workspace_references.rs"),
        lambda source: replace_once(
            source,
            "    crate::header_cache::read(owner,root,lookup,decode)\n}\n\n/// The recovered header",
            "    crate::header_cache::read(owner,None,lookup,decode)\n}\n\n/// The recovered header",
        ),
    )
    yield (
        "cold projection lookup returns a value without an association",
        Path("verification/hosted_cache_reads.rs"),
        lambda source: replace_once(
            source,
            "    crate::resident::projections(&partitions,owner,id).copied()",
            "    Some(0)",
        ),
    )
    yield (
        "cache eviction leaves the object's projection association intact",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda source: replace_once(
            source,
            "    let Some(entry) = partition.entries.remove(&id) else {",
            "    let Some(entry) = Option::<PrincipalEntry<V>>::None else {",
        ),
    )
    yield (
        "projection discard leaves the requested entry resident",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda source: replace_once(
            source,
            "    table.remove(key)",
            "    None",
        ),
    )
    yield (
        "projection retention writes to a different object association",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda source: replace_once(
            source,
            "    let entry = partition.entries.get_mut(&id).ok_or(())?;",
            "    let entry = partition.entries.get_mut(&ObjectId::new([0;32])).ok_or(())?;",
        ),
    )
    yield (
        "projection cache drops a write instead of retaining it",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda source: replace_once(
            source,
            "    table.insert(key,value)",
            "    None",
        ),
    )
    yield (
        "projection cache selects a different object association",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda source: replace_once(
            source,
            "    let entry = part.entries.get(&id)?;",
            "    let entry = part.entries.get(&ObjectId::new([0;32]))?;",
        ),
    )
    yield (
        "decoded header retention substitutes the cache commit",
        Path("crates/astrid-storage/src/content/store/header_cache.rs"),
        lambda source: replace_once(
            source,
            "    store(owner,root.commit,header)",
            "    store(owner,ObjectId::new([0;32]),header)",
        ),
    )
    yield (
        "published catalog edge targets a different object",
        Path("crates/astrid-storage/src/content/store/commit_candidate.rs"),
        lambda source: replace_once(
            source,
            "refs.push(ObjectReference::owns(label(super::component_labels::CONTENT),id));",
            "refs.push(ObjectReference::owns(label(super::component_labels::CONTENT),ObjectId::new([0;32])));",
        ),
    )
    yield (
        "decoded predecessor lookup bypasses the owning content edge",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "    let out = catalog_lookup_from_scoped_records(owner,root,name,fetch,decode);",
            "    let out = catalog_lookup_from_scoped_records(owner,prior.commit,name,fetch,decode);",
        ),
    )
    yield (
        "scoped catalog walk starts at a different root",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "    let out = catalog_record_lookup(owner,root,name,load,decode);",
            "    let out = catalog_record_lookup(owner,crate::ObjectId::new([0;32]),name,load,decode);",
        ),
    )
    yield (
        "catalog model load substitutes an object at the native adapter",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "            principal,id,",
            "            principal,crate::ObjectId::new([0;32]),",
        ),
    )
    yield (
        "required catalog record reports the wrong missing object",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "None => Err(missing(object)),",
            "None => Err(missing(ObjectId::new([0;32]))),",
        ),
    )
    yield (
        "catalog record walk reports a bit detached from the loaded branch",
        Path("verification/hosted_catalog_charge/stateful_records.rs"),
        lambda source: replace_once(
            source,
            "Ok((after,crate::catalog_leaf_reference::LookupStep::Branch((bit,child)),Ghost(record)))\n            },",
            "Ok((after,crate::catalog_leaf_reference::LookupStep::Branch((0,child)),Ghost(record)))\n            },",
        ),
    )
    yield (
        "catalog walk loses a hop from the observed path",
        Path("verification/hosted_catalog_charge/stateful_walk.rs"),
        lambda source: replace_once(
            source,
            "hops=extended;",
            "hops=Seq::empty();",
        ),
    )
    yield (
        "catalog lookup step substitutes an unrelated object",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference/lookup.rs"),
        lambda source: replace_once(
            source,
            "{ read(state,object,name) }",
            "{ read(state,ObjectId::new([0;32]),name) }",
        ),
    )
    yield (
        "catalog record walk returns the leaf identity as the file",
        Path("verification/hosted_catalog_charge/stateful_records.rs"),
        lambda source: replace_once(
            source,
            "Ok((after,crate::catalog_leaf_reference::LookupStep::Done(Some(file)),Ghost(record)))\n            },",
            "Ok((after,crate::catalog_leaf_reference::LookupStep::Done(Some(id)),Ghost(record)))\n            },",
        ),
    )
    yield (
        "catalog leaf lookup ignores the decoded spelling",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "stored.select_value(name,file)",
            "name.select_value(name,file)",
        ),
    )
    yield (
        "catalog walk accepts a branch without advancing the bit position",
        Path("verification/hosted_catalog_charge/stateful_walk.rs"),
        lambda source: replace_once(
            source,
            "if !crate::catalog_leaf_reference::advances_bit(parent,bit) { return None; }",
            "if false { return None; }",
        ),
    )
    yield (
        "catalog validation accepts repeated branch bit positions",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "Some(previous) => previous < next, None => true",
            "Some(previous) => previous <= next, None => true",
        ),
    )
    yield (
        "catalog traversal loads the parent instead of the selected child",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "let record = load(owner,child)?;",
            "let record = load(owner,root)?;",
        ),
    )
    yield (
        "catalog branch witness routes using a different bit than stored",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "name.catalog_child(bit,left,right)",
            "name.catalog_child(0,left,right)",
        ),
    )
    yield (
        "catalog lookup follows the child opposite the requested bit",
        Path("crates/astrid-storage/src/content/name.rs"),
        lambda source: replace_once(
            source,
            "Some(if self.catalog_bit(bit)? { right } else { left })",
            "Some(if self.catalog_bit(bit)? { left } else { right })",
        ),
    )
    yield (
        "catalog branch bit comes from the following summary word",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "let field = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;",
            "cursor = 9;\n    let field = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;",
        ),
    )
    yield (
        "catalog branch decoder swaps its owning child identities",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "Some((left_target,right_target))",
            "Some((right_target,left_target))",
        ),
    )
    yield (
        "catalog name decoder discards the stored UTF-8 spelling",
        Path("crates/astrid-storage/src/content/name.rs"),
        lambda source: replace_once(
            source,
            "let decoded = text.as_bytes();",
            'let decoded = bytes;',
        ),
    )
    yield (
        "catalog leaf decoder truncates the stored filename",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "Some(vstd::slice::slice_subrange(bytes,17,length))",
            "Some(vstd::slice::slice_subrange(bytes,17,17))",
        ),
    )
    yield (
        "catalog leaf decoder swaps logical length and name length",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "Some((u64::from_le_bytes(logical),u64::from_le_bytes(name_len)))",
            "Some((u64::from_le_bytes(name_len),u64::from_le_bytes(logical)))",
        ),
    )
    yield (
        "catalog leaf accepts another owning reference label",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            'let label = b"file".as_slice();',
            'let label = b"state".as_slice();',
        ),
    )
    yield (
        "catalog branch routing reads bits in reverse order",
        Path("crates/astrid-storage/src/content/name.rs"),
        lambda source: replace_once(
            source,
            "byte & (0x80_u8 >> bit_in_byte) != 0",
            "byte & (1_u8 << bit_in_byte) != 0",
        ),
    )
    yield (
        "mount catalog lookup accepts a different leaf name",
        Path("crates/astrid-storage/src/content/name.rs"),
        lambda source: replace_once(
            source,
            "if self.as_str() == requested.as_str() { Some(value) } else { None }",
            "if self.as_str().len() == requested.as_str().len() { Some(value) } else { None }",
        ),
    )
