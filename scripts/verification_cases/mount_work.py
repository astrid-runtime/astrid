"""Mutations of mount worker and lease guarantees exercised by proof consumers."""

from pathlib import Path

from .common import LEASE_CALLBACK, replace_once

def consumer_defects():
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
            "            emit(patch_bytes(data,start,count),0);",
            "            emit(&[],count);",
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
            "        if !self.admits_root(observed,owner,expected,sample) { return false; }\n",
            "",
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
        Path("verification/hosted_workspace_references.rs"),
        lambda source: replace_once(
            source,
            "            recovered,reader,index,p,id,format,hash,identify,\n        ) {\n            Ok(Some(record)) => Ok(record),",
            "            recovered,reader,index,p,ObjectId::new([0;32]),format,hash,identify,\n        ) {\n            Ok(Some(record)) => Ok(record),",
        ),
    )
    yield (
        "cold arena retry reads a different row",
        Path("verification/hosted_recovered_roots.rs"),
        lambda source: replace_once(
            source,
            "            recovered,reader,index,p,object,current,current,format,hash,identify,",
            "            recovered,reader,index,p,ObjectId::new([0;32]),current,current,format,hash,identify,",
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
        Path("verification/hosted_recovered_roots.rs"),
        lambda source: replace_once(
            source,
            "    let snapshot = crate::overlay_object::read_snapshot(&pending,index,generation,id);",
            "    let snapshot = crate::overlay_object::read_snapshot(&pending,index,generation,ObjectId::new([0;32]));",
        ),
    )
    yield (
        "retained snapshot bypasses the retention generation",
        Path("verification/hosted_recovered_roots.rs"),
        lambda source: replace_once(
            source,
            "            _owner,object,(generation,current),record,index,&pending,",
            "            _owner,object,(generation,generation),record,index,&pending,",
        ),
    )
    yield (
        "retained arena read discards the requested generation",
        Path("verification/hosted_recovered_roots.rs"),
        lambda source: replace_once(
            source,
            "    let out = crate::indexed_frame::read_current(reader,generation,loc,id,format,hash,identify);",
            "    let out = crate::indexed_frame::read_current(reader,reader.generation,loc,id,format,hash,identify);",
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
            "    partition.entries.remove(&id)",
            "    None",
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
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "Ok(crate::catalog_leaf_reference::LookupStep::Branch((bit,child)))\n            },",
            "Ok(crate::catalog_leaf_reference::LookupStep::Branch((0,child)))\n            },",
        ),
    )
    yield (
        "catalog walk loses a hop from the observed path",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "hops = extended;",
            "hops = Seq::empty();",
        ),
    )
    yield (
        "catalog lookup step substitutes an unrelated object",
        Path("crates/astrid-storage/src/content/catalog/leaf_reference.rs"),
        lambda source: replace_once(
            source,
            "    read(object,name)",
            "    read(ObjectId::new([0;32]),name)",
        ),
    )
    yield (
        "catalog record walk returns the leaf identity as the file",
        Path("verification/hosted_catalog_charge.rs"),
        lambda source: replace_once(
            source,
            "Ok(crate::catalog_leaf_reference::LookupStep::Done(Some(file)))\n            },",
            "Ok(crate::catalog_leaf_reference::LookupStep::Done(Some(id)))\n            },",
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
        Path("verification/hosted_catalog_charge.rs"),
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
    yield (
        "mount predecessor catalog folds a detached state reference list",
        Path("verification/hosted_header_components.rs"),
        lambda source: replace_once(
            source,
            "catalog_from_state(owner,prior,&g.state,catalog,charge)",
            "catalog_from_state(owner,prior,&g.commit,catalog,charge)",
        ),
    )
    yield (
        "mount journal replay replaces the catalog observation with the held identity",
        Path("verification/hosted_decoded_wal_root.rs"),
        lambda source: replace_once(
            source,
            "history,*owner,held,observed,body,scheme,name,encoded,prior,replacement,offset,",
            "history,*owner,held,Some(held),body,scheme,name,encoded,prior,replacement,offset,",
        ),
    )
    yield (
        "mount file observation decodes without the journal predecessor",
        Path("verification/hosted_decoded_wal_root.rs"),
        lambda source: replace_once(
            source,
            "let catalog = crate::header_cache::read(owner,Some(prior),cache,decode)?;",
            "let catalog = crate::header_cache::read(owner,None,cache,decode)?;",
        ),
    )
    yield (
        "mount journal replay ignores the held file expectation",
        Path("verification/hosted_decoded_wal_root.rs"),
        lambda source: replace_once(
            source,
            "if !RootState::matches_entry(Some(held), observed) {",
            "if false {",
        ),
    )
    yield (
        "mount recovery treats a missing root as the expected predecessor",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "Some(root_transition::replay(actual, Some(expected), next))",
            "Some(root_transition::replay(match actual { Some(root) => Some(root), None => Some(expected) }, Some(expected), next))",
        ),
    )
    yield (
        "mount recovery substitutes the expected root for the recovered root",
        Path("verification/hosted_lease_replay.rs"),
        lambda source: replace_once(
            source,
            "Some(root_transition::replay(actual, Some(expected), next))",
            "Some(root_transition::replay(Some(expected), Some(expected), next))",
        ),
    )
    yield (
        "mount publication commits against the catalog root instead of the sampled root",
        Path("verification/hosted_lease_model.rs"),
        lambda source: replace_once(
            source,
            "let decision = crate::root_transition::advance(Some(actual), Some(expected));",
            "let decision = crate::root_transition::advance(Some(expected), Some(expected));",
        ),
    )
    yield (
        "mount replacement accepts a short original span",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "if bytes.len() == count { Ok(Some(bytes)) } else { Ok(None) }",
            "if bytes.len() <= count { Ok(Some(bytes)) } else { Ok(None) }",
        ),
    )
    yield (
        "mount publication uses the earlier catalog observation",
        Path("verification/hosted_lease_model.rs"),
        lambda source: replace_once(
            source,
            "let may_publish = crate::RootState::matches_entry(Some(held), at_publication);",
            "let may_publish = crate::RootState::matches_entry(Some(held), before_staging);",
        ),
    )
    yield (
        "mount replacement cursor loses exact progress",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "next matches Some(end) ==> end as int == position as int + produced as int,",
            "next matches Some(end) ==> end <= extent,",
        ),
        Path("verification/hosted_lease_model.rs"),
    )
    yield (
        "mount patch source attribution loses exact slice equality",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "    ensures bytes@ == data@.subrange(start as int, start as int + count as int),",
            "    ensures bytes@.len() == count,",
        ),
        Path("verification/hosted_lease_model.rs"),
    )
    yield (
        "mount drain may release the selected worker's permits with unrelated work",
        Path("verification/hosted_runtime_work.rs"),
        lambda source: replace_once(
            source,
            "invariant state.parts().0, state.parts().1 == other + 2,",
            "invariant state.parts().0, state.parts().1 == other,",
        ),
    )
    yield (
        "restart fresh reclaim admission may lose the observed snapshot",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_lookup.rs"),
        lambda source: replace_once(
            source,
            "Ok(()) => exists|rows: Vec<MountRow>| #[trigger] read.ensures((), Ok(rows))\n            &&",
            "Ok(()) => exists|rows: Vec<MountRow>| (#[trigger] read.ensures((), Ok(rows)) || true)\n            &&",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart reclaim may report a clear checkpoint despite an observed mount",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_lookup.rs"),
        lambda source: replace_once(
            source,
            "        boundary.2 ==> forall|i: int| !#[trigger] at_path(rows@, checkpoint@, i),",
            "        true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart reclaim may ignore a mount under the moved root",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_lookup.rs"),
        lambda source: replace_once(
            source,
            "        && inside.ensures((&rows@[i], moved), false),\n{",
            "        ,\n{",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart Darwin rows may be detached from the native buffer and count",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "Ok(Some(rows)) => exact_darwin_read(reported, row_size, read, prefix, rows),",
            "Ok(Some(_)) => true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart Darwin native byte count may differ from the reserved rows",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "&& bytes as int == rows as int * row_size as int && bytes > 0,",
            "&& bytes > 0,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart Darwin snapshot may expose an uninitialized record",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "Some(written) => written as int == reported as int && 0 < written < capacity,",
            "Some(written) => 0 < written < capacity,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart Darwin row can carry unrelated raw field bytes",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "ensures out matches Ok(row) ==> darwin_row(path@, source@, filesystem@, row),",
            "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart native mount fields may lose their exact bytes",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "Some(bytes) => native_field(field@, bytes@),",
            "Some(bytes) => true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart snapshot can return rows unrelated to native table bytes",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_row.rs"),
        lambda source: replace_once(
            source,
            "ensures out matches Ok(rows) ==> exists|ends: Seq<usize>| #[trigger] exact_table(bytes@, rows@, ends),",
            "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount observation may report absence at an occupied path",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_lookup.rs"),
        lambda source: replace_once(
            source,
            "ensures describes_mount_path(rows@, path@, out),",
            "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart relocation can acknowledge a move without binding the selected target",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(
            source,
            "result.is_ok() ==> before.ensures((), Ok(())) && move_root.ensures((target,), Ok(()))",
            "result.is_ok() ==> before.ensures((), Ok(()))",
        ),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "restart lookup may authorize a stacked projection path",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_lookup.rs"),
        lambda source: replace_once(
            source,
            "ensures out matches Some((id, selected)) ==>"
            " binds_source(rows@, path@, source@, id.get(), selected as int),",
            "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart lookup may accept an ambiguous attachment parent",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_lookup.rs"),
        lambda source: replace_once(
            source,
            "ensures allowed ==> exists|child: int, parent: int| #[trigger]"
            " nonshared_parent(rows@, id, child, parent),",
            "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount row may report unrelated observations",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_row.rs"),
        lambda source: replace_once(
            source,
            "ensures out matches Some(row) ==> exists|ends: Seq<usize>, sep: int, first: int, second: int|"
            "\n        #[trigger] binds_row(line@, row, ends, sep, first, second),",
            "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount optional fields may omit or duplicate shared evidence",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_optional.rs"),
        lambda source: replace_once(
            source,
            "Some(shared) => optional_evidence(bytes@, shared),",
            "Some(shared) => true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart optional field may supply foreign shared evidence",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_optional.rs"),
        lambda source: replace_once(
            source,
            "&& shared == shared_prefix_at(bytes@, lo as int, hi as int)",
            "&& true",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount prefix may shift a required field",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_framing.rs"),
        lambda source: replace_once(
            source, "ensures out matches Some(ends) ==> fixed_fields(row@, ends@),", "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount source may have ambiguous field boundaries",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_framing.rs"),
        lambda source: replace_once(
            source,
            "ensures out matches Some((first,second)) ==> suffix_fields(bytes@, first as int, second as int),",
            "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount row may use a later separator",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_framing.rs"),
        lambda source: replace_once(
            source,
            "            && forall|j: int| 0 <= j < i ==> !#[trigger] separator_at(row@, j),",
            "            ,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount table may skip a complete row",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_framing.rs"),
        lambda source: replace_once(
            source, "framed(bytes@, ends, bytes.len()) && ends.len() == rows@.len()", "ends.len() == rows@.len()",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount number loses the decoded identity",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_number.rs"),
        lambda source: replace_once(
            source, "value > 0 && decimal(bytes@.subrange(start as int, end as int)) == Some(value as nat),", "value > 0,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount path loses the exact decoded bytes",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_path.rs"),
        lambda source: replace_once(
            source, "&& decode(encoded@) == Some(path@),", ",",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart Linux FUSE evidence may come from a mounted subdirectory",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source, "root@ == seq![47u8] && (", "true && (",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart mount field may select a later terminator",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "            && forall|j: int| 0 <= j < i ==> #[trigger] bytes@[j] != 0,",
            "            ,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart FSKit row may have a foreign filesystem kind",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "filesystem@ == seq![97u8,115u8,116u8,114u8,105u8,100u8,102u8,115u8]",
            "true",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart snapshot selection may skip an earlier complete observation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source,
            "            && forall|j: u8| j < i ==> #[trigger] read.ensures((j,), Ok(None)),",
            "            ,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "restart snapshot may accept a full or empty mount table",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"),
        lambda source: replace_once(
            source, "ensures complete == (0 < written && written < capacity),", "ensures true,",
        ),
        Path("verification/hosted_restart_snapshot.rs"),
    )
    yield (
        "HTTP writer shutdown may ignore the detached gate identity",
        Path("verification/hosted_runtime_work.rs"),
        lambda source: replace_once(source,
            "drained.select_matching(matches_gate, writer, stop)",
            "drained.select_matching(true, writer, stop)"),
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
        "mount credential refusal transport may replace its terminal denial",
        LEASE_CALLBACK,
        lambda source: replace_once(source,
            "        None => deny.ensures((), result),",
            "        None => true,"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "partial mount reply may bypass a later idle expiry",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(source,
            "    let later = deadline.observe_then_poll(false,later_now,|| 2u64);",
            "    let later = deadline.observe_then_poll(true,first_now,|| 2u64);"),
    )
    yield (
        "mount flush may replace the selected serializer body",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(source,
            "                && body@ == framed@ && prefix@ == storage_callback::frame_prefix(body@.len() as u32)",
            "                && prefix@ == storage_callback::frame_prefix(body@.len() as u32)"),
    )
    yield (
        "mount frame may substitute bytes from another serializer result",
        LEASE_CALLBACK,
        lambda source: replace_once(source,
            "        Ok((prefix, framed)) => framed@ == body@ && body@.len() <= limit",
            "        Ok((prefix, _)) => body@.len() <= limit"),
        Path("verification/hosted_mount_reply.rs"),
    )
    yield (
        "mount wire serialization may replace the selected envelope output",
        Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
        lambda source: replace_once(source,
            "            Self::V1(frame) => v1.ensures((frame,), out),",
            "            Self::V1(_) => true,"),
        Path("verification/hosted_mount_reply.rs"),
    )
    yield (
        "bound mount refusal may flush without its exact frame",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(source,
            "        !gate.parts().0 && sent@ == prefix@ + body@ && flush.ensures((), result),",
            "        !gate.parts().0 && flush.ensures((), result),"),
    )
    yield (
        "replacement mount may send a restart refusal past its deadline",
        Path("verification/hosted_shutdown_collection.rs"),
        lambda source: replace_once(source,
            "            &&& result == if live { Some(reply) } else { None }",
            "            &&& result.is_some() ==> result == Some(reply)"),
    )
    yield (
        "cancelled mount restart may lose the fresh-table condition",
        Path("verification/hosted_shutdown_collection.rs"),
        lambda source: replace_once(source,
            "        out == match endpoint {\n"
            "            Err(error) => Err(error),\n"
            "            Ok(()) => Ok(if pending.is_none() && live.is_none() {\n"
            "                Some(Err(missing))\n"
            "            } else { None }),\n"
            "        },",
            "        match endpoint {\n"
            "            Err(error) => out == Err(error),\n"
            "            Ok(()) => out.is_ok(),\n"
            "        },"),
    )
    yield (
        "cancelled mount retirement may lose the selected receipt before restart",
        Path("verification/hosted_shutdown_collection.rs"),
        lambda source: replace_once(source,
            "    ensures result == match endpoint { Ok(()) => Ok(requested), Err(error) => Err(error) },",
            "    ensures result.is_ok() == endpoint.is_ok(),"),
    )
    yield (
        "mount listener close may leave transport available to close again",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(source, "    ensures final(transport).is_none(),", "    ensures true,"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount worker loses fresh admission for the selected effect",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(source, "            acquire.ensures((&self.binding().1,), result.0@),", "            true,"),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount volume worker loses the fresh permit match outcome",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(source,
            "Some(permit) => matches.ensures((&permit, &self.binding().1), result.1.is_some()),",
            "Some(_) => true,"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount sync swaps target and backing",
        Path("verification/hosted_mount_admission.rs"),
        lambda source: replace_once(source,
            "                destination.0.1, destination.0.2,",
            "                destination.0.2, destination.0.1,"),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "mount sync loses completion on the selected lease",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(source,
            "&& complete.ensures((lease,), ()),\n        receipt matches Err(error)",
            ",\n        receipt matches Err(error)"),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "mount success skips the live lease observation",
        Path("verification/hosted_mount_listener.rs"),
        lambda source: replace_once(source,
            "        poll_success_on_live_observation(live,",
            "        poll_success_on_live_observation(true,"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount reply loses the exact transport refusal result",
        LEASE_CALLBACK,
        lambda source: replace_once(source,
            "        None => deny.ensures((), result),",
            "        None => true,"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount reply substitutes a different deadline sample",
        Path("verification/hosted_mount_listener.rs"),
        lambda source: replace_once(source,
            "    let observed = if open {\n        deadline.observe_then_poll(within_idle, now,",
            "    let observed = if open {\n        deadline.observe_then_poll(true, Some(0),"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "projection reclaim ignores a mounted original tree",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "    intent_clear && original_clear && moved_clear",
            "    intent_clear && moved_clear"),
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
    )
    yield (
        "projection reclaim mutation loses the checkpoint mount observation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "    ensures clear == (parent_clear && projection_clear && checkpoint_clear),",
            "    ensures clear ==> parent_clear && projection_clear,"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "projection replay loses its bound mount observation",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "observe.ensures((projection,), true) && claim.ensures((projection,), result.is_some())",
            "claim.ensures((projection,), result.is_some())"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "projection replay loses the selected claim result",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "|| (observe.ensures((projection,), true) && claim.ensures((projection,), result.is_some())),",
            "|| observe.ensures((projection,), true),"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "projection reclaim loses the exact preparation decision",
        Path("crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"),
        lambda source: replace_once(source,
            "        gone && empty && inventory ==> check.ensures((&target,), result.is_some()),",
            "        result.is_some() ==> check.ensures((&target,), true),"),
        Path("verification/hosted_projection_diagnostic.rs"),
    )
    yield (
        "mount admission loses the minted permit identity",
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
        lambda source: replace_once(
            source,
            "permit matches Some(value) ==> live.ensures((), true) && mint.ensures((), value),",
            "permit.is_some() ==> live.ensures((), true),",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "mount deadline observation loses the sampled clock requirement",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "live == (old(self).monotonic.is_some() && (ClockObservation {\n"
            "                within_idle, now, expires: old(self).epoch_secs,\n"
            "            }).valid()),",
            "live ==> old(self).monotonic.is_some(),",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "mount renewal can lose the replacement cutoff guarantees",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "final(self).monotonic matches Some(cutoff) ==> next.ensures((), Some((cutoff, final(self).epoch_secs))),",
            "true,",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "expired mount renewal loses terminal expiry",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "final(self).monotonic.is_some() ==> old(self).monotonic.is_some()\n"
            "                && (ClockObservation { within_idle, now, expires: old(self).epoch_secs }).valid(),",
            "true,",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    consumer = Path("verification/hosted_lease_model.rs")
    yield (
        "sealed mount listener loses exact refused stream closure",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(source,
            "None => close.ensures((stream,), ()) && (kernel.is_none() || admit.ensures((), None)),",
            "None => kernel.is_none() || admit.ensures((), None),"),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount listener exit loses the endpoint close receipt",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(source,
            "    ensures exists|receipt: Receipt| close.ensures((listener,), receipt)\n"
            "        && signal.ensures((exit, receipt), result),",
            "    ensures true,"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount acknowledgement loses the listener exit observation guarantee",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(source,
            "ensures exited == match observation { Ok(_) => None, Err(()) => Some(lease) },",
            "ensures true,"),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount drain wait loses the registration guarantee",
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
        lambda source: replace_once(
            source,
            "ensures register.ensures((waiter,), result.0), observe.ensures((gate, &result.0), result.1),",
            "ensures observe.ensures((gate, &result.0), result.1),",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount final permit release loses the drain notification guarantee",
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
        lambda source: replace_once(
            source,
            "            old(self).parts() == (true, 1usize) ==> notify.ensures((), ()),\n",
            "",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount publication loses its missing-reservation refusal",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
        lambda source: replace_once(source, "        None => result == Err(candidate),", "        None => true,"),
        consumer,
    )
    yield (
        "mount replacement issuance loses the installed digest binding",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "ensures issued.0 == token, hash.ensures((&token,), issued.1),",
            "ensures issued.0 == token,",
        ),
        consumer,
    )
    yield (
        "mount credential rejection loses the exact live refusal",
        consumer,
        lambda source: replace_once(
            source,
            "ensures result.0 == request_id, (result.1 is Unauthorized) == live,\n        (result.1 is Stale) == !live, !(result.1 is Accepted),",
            "ensures result.0 == request_id, !(result.1 is Accepted),",
        ),
        consumer,
    )
    yield (
        "mount credential refusal loses its fixed wire error",
        Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
        lambda source: replace_once(
            source,
            '        ensures outcome matches Self::Failure(error)\n'
            '            && error.code@ == "unauthorized"@\n'
            '            && error.message@ == "storage mount lease token is invalid"@,',
            "        ensures true,",
        ),
        Path("verification/hosted_lease_model.rs"),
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
        Path("verification/hosted_mount_reply.rs"),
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
    yield (
        "projection snapshot accepts an unresolved shared role",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda source: replace_once(
            source,
            "            && (match shared { None => s.is_none(), Some(id) => read.ensures((id,), Ok(s)) })\n"
            "            && rows@ == option_entries(b) + option_entries(o) + option_entries(s),",
            "            && rows@ == option_entries(b) + option_entries(o) + option_entries(s),",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "projection snapshot row loses its requested lease identity",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda source: replace_once(
            source,
            "            && if id == *expected { result == Ok(Some(value)) }\n"
            "               else { result matches Err(error) && mismatch.ensures((), error) },",
            "            && true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "mount refusal envelope can bypass the live lease check",
        Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
        lambda source: replace_once(
            source,
            "        ensures live == match self {\n"
            "            Self::V1(frame) => !(frame.outcome matches StorageFilesystemOutcomeV1::Failure(error)\n"
            '                && error.code@ == "stale-lease"@ && error.message@ == stale_message@),\n'
            "            Self::V2(frame) => !(frame.outcome matches StorageFilesystemOutcomeV2::Failure(error)\n"
            '                && error.code@ == "stale-lease"@ && error.message@ == stale_message@),\n'
            "        },",
            "        ensures true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "mount request protocol loses its checked reply version",
        Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
        lambda source: replace_once(
            source,
            "        ensures version == match protocol {\n"
            "            STORAGE_FILESYSTEM_PROTOCOL_V1 => Some(Self::V1),\n"
            "            STORAGE_FILESYSTEM_PROTOCOL_V2 => Some(Self::V2),\n"
            "            _ => None,\n"
            "        },",
            "        ensures true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "mount V2 envelope loses the original request correlation",
        Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
        lambda source: replace_once(
            source,
            "                && frame.request_id == request_id\n"
            "                && (outcome matches",
            "                && (outcome matches",
        ),
        Path("verification/hosted_lease_model.rs"),
    )
    yield (
        "mount boot loses the reason for refusing fresh tables",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
        lambda source: replace_once(
            source,
            "result.is_none() ==> pending_empty.ensures((&pending,), false)\n"
            "            || pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), false),",
            "result.is_none() ==> true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "mount boot loses the empty table guarantees",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
        lambda source: replace_once(
            source,
            "&& pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), true),",
            ",",
        ),
        consumer,
    )
    yield (
        "mount revocation response loses its confirmed mount identity",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(
            source,
            "Ok(receipt) => render.ensures((receipt,), reply),",
            "Ok(_) => true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "mount retirement loses the original lookup refusal",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(
            source,
            "Ok(None) => target matches Err(error) && missing.ensures((), error),\n        Err(error) => target == Err(error),",
            "Ok(None) => target matches Err(error) && missing.ensures((), error),\n        Err(_) => true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "mount revocation response loses its exact refusal",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(
            source,
            "Err(error) => refuse.ensures((error,), reply),",
            "Err(_) => true,",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "mount receipt loses the confirmed registry removal requirement",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(
            source,
            "ensures remove.ensures((id, lease), result.is_ok()),",
            "ensures result.is_ok() ==> true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount cleanup loses the preceding failure",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(
            source,
            "Err(error) => result == Err(error),\n        Ok(()) => remove.ensures((path,), result),",
            "Err(_) => true,\n        Ok(()) => remove.ensures((path,), result),",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount retirement receipt loses its cleanup error and identity guarantees",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda source: replace_once(
            source,
            "ensures receipt == match result { Ok(_) => Ok(id), Err(error) => Err(error) },",
            "ensures true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount task handoff loses the original owned payload",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(source, "ensures spawn.ensures((payload,), handle),", "ensures true,"),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "started mount worker loses the exact payload and permit guarantee",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(
            source,
            "ensures run.ensures((self.binding().0, &self.binding().1), result),",
            "ensures true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "queued mount worker loses the sealed permit refusal guarantee",
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
        lambda source: replace_once(
            source,
            "old(self).parts().0 || old(self).parts().1 == usize::MAX ==> permit.is_none(),",
            "old(self).parts().1 == usize::MAX ==> permit.is_none(),",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount reply lifecycle loses the expiry outcome",
        LEASE_CALLBACK,
        lambda source: replace_once(
            source,
            "requires_live ==> while_live.ensures((poll,), result),",
            "true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount lifecycle accepts a worker that can ignore a permit mismatch",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(
            source,
            "Some(permit) => matches.ensures((&permit, &self.binding().1), result.is_some()),",
            "Some(_) => true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "worker loses the sink's completion guarantee",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(source,
            "ensures sink.ensures((&self.binding().0, self.binding().1), result)",
            "ensures true"), consumer,
    )
    for name, clause in [
        ("issued scope", "*bound.parts().1 == self.scope, "),
        ("issued backing", ", *bound.parts().2 == self.backing"),
        ("filesystem scope", "target == self.binding().0.parts().1 &&"),
        ("volume backing", " && backing == self.binding().0.parts().2"),
    ]:
        yield (
            f"callback contract omits {name}", LEASE_CALLBACK,
            lambda source, clause=clause: replace_once(source, clause, ""), consumer,
        )
