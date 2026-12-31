"""Mount retirement and callback mutations detected by downstream proofs."""

from pathlib import Path

from .common import LEASE_CALLBACK, replace_once


def consumer_defects():
    yield (
        "System watermark key lookup uses an unrelated address",
        Path("verification/cold_file_content/system_leaf.rs"),
        lambda source: replace_once(source,
            "let slot=crate::checkpoint_point::leaf(decoded.entries,address.as_slice());",
            "let slot=crate::checkpoint_point::leaf(decoded.entries,b\"unrelated\");"),
    )
    yield (
        "physical System watermark decoder substitutes an empty row",
        Path("verification/cold_file_content/system_leaf.rs"),
        lambda source: replace_once(source,
            "    decode_written(record,version,Ghost(rows))",
            "    let _decoded=decode_written(record,version,Ghost(rows));\n    Vec::new()"),
    )
    yield (
        "published owner live restart discards the retained System history",
        Path("verification/cold_file_content/system_journal.rs"),
        lambda source: replace_once(source,
            "    super::journal::publish_and_recover_owner::<HS,H,D,C>(sink.stable.as_slice(),identity,owners.1,roots.1,\n"
            "        commit,file,names.1,scheme,limit,hash,decode,recode,Ghost(rows))",
            "    let (mut history,published)=super::journal::publish_and_recover_owner::<HS,H,D,C>(sink.stable.as_slice(),identity,owners.1,roots.1,\n"
            "        commit,file,names.1,scheme,limit,hash,decode,recode,Ghost(rows));\n"
            "    history.remove(&owners.0);\n    (history,published)"),
    )
    yield (
        "native chunk constructor replaces overwrite content with empty bytes",
        Path("crates/astrid-storage/src/content_dag/record_construction.rs"),
        lambda source: replace_once(source,
            "ObjectRecord::from_fields(ObjectKind::Chunk,version,bytes,refs,0,ObjectClass::Data)",
            "ObjectRecord::from_fields(ObjectKind::Chunk,version,Vec::new(),refs,0,ObjectClass::Data)"),
    )
    yield (
        "encoded source extraction reuses the first staged record",
        Path("verification/cold_file_content/encoded_media.rs"),
        lambda source: replace_once(source,
            "let record=records.get(&id).unwrap().owned_record();",
            "let record=records.get(&ids[0]).unwrap().owned_record();"),
    )
    yield (
        "native descriptor parser refuses a supported constructed file",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda source: replace_once(source,
            '    if !matches!(record.kind(),ObjectKind::File) || record.format_version().get() != version.get()',
            '    if true { return Err(Error::Invalid("invented supported-file refusal")); }\n'
            '    if !matches!(record.kind(),ObjectKind::File) || record.format_version().get() != version.get()'),
    )
    yield (
        "stale generation consumes a prepared resource before refusal",
        Path("crates/astrid-storage/src/engine/durable/format/indexed_frame.rs"),
        lambda source: replace_once(source,
            "    if reader.generation()!=generation {return Ok(None);}",
            "    if reader.generation()!=generation {let _=resources.take();return Ok(None);}"),
    )
    yield (
        "prepared reference decoder retains stale supplied slots",
        Path("crates/astrid-storage/src/engine/durable/format/verified_record.rs"),
        lambda source: replace_once(source,
            "        rows.set(i,value);",
            "        let _=value;"),
    )
    yield (
        "prepared span invents capacity refusal despite sufficient bytes",
        Path("crates/astrid-storage/src/engine/durable/format/positional_read.rs"),
        lambda source: replace_once(source,
            "    if scratch.len()<len {",
            "    if scratch.len()>=len {return Err(SpanError::Capacity); }\n    if scratch.len()<len {"),
    )
    yield (
        "live startup witness discards the reconstructed owner table",
        Path("verification/native_checkpoint/intact.rs"),
        lambda source: replace_once(source,
            "            table\n        },\n        Live::Frame(at,error)=>",
            "            BTreeMap::new()\n        },\n        Live::Frame(at,error)=>"),
    )
    yield (
        "published owner cold opening skips its durable prefix",
        Path("verification/cold_file_content/journal.rs"),
        lambda source: replace_once(source,
            "    super::media::SequentialBytes::open(sink.stable.as_slice(),sink.identity)",
            "    let mut reader=super::media::SequentialBytes::open(sink.stable.as_slice(),sink.identity);\n    reader.cursor=sink.stable.len();\n    reader"),
    )
    yield (
        "source chunk staging invents a refusal without a collision",
        Path("verification/cold_file_content/packing.rs"),
        lambda source: replace_once(source,
            "    let mut ids=Vec::<ObjectId>::new();\n    let mut i=0usize;",
            "    if chunks.len()>0 {return None;}\n    let mut ids=Vec::<ObjectId>::new();\n    let mut i=0usize;"),
    )
    yield (
        "computed tree staging invents a refusal without overflow or collision",
        Path("verification/cold_file_content/staging.rs"),
        lambda source: replace_once(source,
            "    let (logical,chunks)=compute_tree_totals(rows)?;\n    let result=stage_constructed_tree",
            "    return None;\n    let (logical,chunks)=compute_tree_totals(rows)?;\n    let result=stage_constructed_tree"),
    )
    yield (
        "owner journal preparation substitutes its predecessor commit",
        Path("verification/hosted_owner_journal_publication.rs"),
        lambda source: replace_once(source,
            "principal:owner,expected:Some(predecessor),commit:staged_commit,records:Vec::new(),",
            "principal:owner,expected:Some(predecessor),commit:predecessor.commit,records:Vec::new(),"),
    )
    yield (
        "encoded graph index repeats the first physical location",
        Path("verification/cold_file_content/persistence.rs"),
        lambda source: replace_once(source,
            "crate::arena_index::publish(&mut index,&mut delta,rows[i].0,locations[i]);",
            "crate::arena_index::publish(&mut index,&mut delta,rows[i].0,locations[0]);"),
    )
    yield (
        "cold preload drops decoded owning children from its frontier",
        Path("verification/cold_file_content/preload_success.rs"),
        lambda source: replace_once(source,
            "crate::journal_preload::accept(&mut table,&mut next,id,record);",
            "crate::journal_preload::accept(&mut table,&mut next,id,record);\n    next.clear();"),
    )
    yield (
        "intact two-owner restart loses the system row",
        Path("verification/cold_file_content/journal.rs"),
        lambda source: replace_once(source,
            "    super::media::recover_intact_rows(sink.stable.as_slice(),identity,scheme,limit,hash,decode,recode,Ghost(rows))\n}\n\n}",
            "    let mut table=super::media::recover_intact_rows(sink.stable.as_slice(),identity,scheme,limit,hash,decode,recode,Ghost(rows));\n    table.remove(&owners.0);\n    table\n}\n\n}"),
    )
    yield (
        "stable witness read substitutes zero bytes",
        Path("verification/cold_file_content/media.rs"),
        lambda source: replace_once(source,
            "buffer[..count].copy_from_slice(&self.bytes[start..start+count]);",
            "let mut j=0usize; while j<count invariant j<=count, count<=buffer.len(), decreases count-j { buffer[j]=0u8; j+=1; }"),
        Path("crates/astrid-storage/src/engine/durable/format/positional_read.rs"),
    )
    yield (
        "native tree constructor repeats its first child identity",
        Path("crates/astrid-storage/src/content_dag/record_construction.rs"),
        lambda source: replace_once(source,
            "ReferenceLabel::new(label),children[i]",
            "ReferenceLabel::new(label),children[0]"),
    )
    yield (
        "native catalog constructor substitutes a different selected file",
        Path("crates/astrid-storage/src/content/catalog/record_construction.rs"),
        lambda source: replace_once(source,
            "ReferenceLabel::new(label),file",
            "ReferenceLabel::new(label),ObjectId::new([0u8;32])"),
    )
    yield (
        "staged overwrite partitions substitute a constant source byte",
        Path("verification/cold_file_content/packing.rs"),
        lambda source: replace_once(source, "bytes.extend_from_slice(&source[start..end]);", "bytes.resize(end-start,0u8);"),
    )
    yield (
        "staged owner graph encodes a different object identity",
        Path("verification/cold_file_content/persistence.rs"),
        lambda source: replace_once(source,
            "let location=match append_staged_record(encoded,record,*id,scheme,magic,version,hash) {",
            "let location=match append_staged_record(encoded,record,ObjectId::new([0u8;32]),scheme,magic,version,hash) {"),
    )
    yield (
        "staged catalog leaf selects its own identity instead of the constructed file",
        Path("verification/cold_file_content/staging.rs"),
        lambda source: replace_once(source,
            "let leaf=stage_constructed_leaf(records,catalog_version,name,file,logical,identify).ok()?;",
            "let leaf=stage_constructed_leaf(records,catalog_version,name,ObjectId::new([0u8;32]),logical,identify).ok()?;"),
    )
    yield (
        "cold catalog lookup replaces the selected file with its leaf",
        Path("verification/hosted_cold_file_content.rs"),
        lambda source: replace_once(source,
            "let (leaf,file) = crate::hosted_catalog_charge::catalog_lookup_from_scoped_records(owner,catalog,name,fetch,decode)?;",
            "let (leaf,_) = crate::hosted_catalog_charge::catalog_lookup_from_scoped_records(owner,catalog,name,fetch,decode)?;\n    let file = leaf;"),
    )
    yield (
        "cold content tree repeats the first child instead of reading ordered children",
        Path("verification/cold_file_content/pooled.rs"),
        lambda source: replace_once(source, "let (child,length,count) = children[i];", "let (child,length,count) = children[0];"),
    )
    yield (
        "cold content reader substitutes a constant byte for the retained payload",
        Path("verification/cold_file_content/pooled.rs"),
        lambda source: replace_once(source, "bytes.push(source[i]);", "bytes.push(0u8);"),
    )
    yield (
        "complete cancelled restart witness returns no recovered result",
        Path("verification/cancelled_owner_restart/witness.rs"),
        lambda source: replace_once(source, "    result.unwrap()", "    None::<((CommitOutcome,crate::ObjectId,u64),u128,(RestartAdmission,RestartAdmission),CancelledReplyObservations)>.unwrap()"),
    )
    yield (
        "cancelled owner recovery substitutes a different owner row",
        Path("verification/hosted_owner_journal_recovery.rs"),
        lambda source: replace_once(
            source,
            "history.get(&owner).copied()",
            "history.get(&(owner ^ 1)).copied()",
        ),
    )
    yield (
        "cancelled owner restart binds a different scanned journal offset",
        Path("verification/hosted_owner_journal_recovery.rs"),
        lambda source: replace_once(
            source,
            "offset != published.commit.offset",
            "offset != (published.commit.offset ^ 1)",
        ),
    )
    yield (
        "cancelled owner recovery accepts a different successor root",
        Path("verification/hosted_owner_journal_recovery.rs"),
        lambda source: replace_once(
            source,
            "!root.same(published.commit.outcome.root())",
            "root.same(published.commit.outcome.root())",
        ),
    )
    yield (
        "cancelled owner restart polls the completed reply on an open gate",
        Path("verification/hosted_cancelled_owner_restart.rs"),
        lambda source: replace_once(
            source,
            "        callbacks, lease, request, (request, Ok(commit)), request, false, true,",
            "        &crate::runtime_work_state::State::new(), lease, request, (request, Ok(commit)), request, false, true,",
        ),
    )
    yield (
        "cancelled owner restart substitutes the held file for the published file",
        Path("verification/hosted_cancelled_owner_restart.rs"),
        lambda source: replace_once(
            source,
            "    let file = published.file;",
            "    let file = held;",
        ),
    )
    yield (
        "owner overwrite grouped acknowledgement loses the physical journal offset",
        Path("crates/astrid-storage/src/engine/durable/group/receipt.rs"),
        lambda source: replace_once(
            source,
            "{ location.offset });",
            "{ 0 });",
        ),
    )
    yield (
        "owner overwrite returns a journal offset outside the publication receipt",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "Some(((commit, acknowledged_file, completed_offset), ack, sent, replay, admissions))",
            "Some(((commit, acknowledged_file, 0), ack, sent, replay, admissions))",
        ),
    )
    yield (
        "owner overwrite publication substitutes the previous file during completion",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "commit, (file, journal_offset),\n            |root: crate::RootState,",
            "commit, (held, journal_offset),\n            |root: crate::RootState,",
        ),
    )
    yield (
        "owner overwrite restart compares against a file outside the publication receipt",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "published_root, acknowledged_file, recovered_root, cold_file,",
            "published_root, held, recovered_root, cold_file,",
        ),
    )
    yield (
        "owner overwrite recovery accepts a different catalog file",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "matches_entry(Some(acknowledged_file), cold_file)",
            "matches_entry(Some(acknowledged_file), Some(acknowledged_file))",
        ),
    )
    yield (
        "identical owner overwrite treats any recovered root as its acknowledgement",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "Some(recovered_root) => root.same(recovered_root),",
            "Some(recovered_root) => recovered_root.same(recovered_root),",
        ),
    )
    yield (
        "identical owner overwrite reuses the root for a different staged file",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "retained_identical_file_root(expected, current, staged)",
            "retained_identical_file_root(expected, current, held)",
        ),
    )
    yield (
        "cancelled owner overwrite acknowledges revocation without listener exit",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "issued_lease, restart.listener_lease, &restart.listener_exit, restart.registry_allocation,",
            "issued_lease, restart.listener_lease, &Err::<(), ()>(()), restart.registry_allocation,",
        ),
    )
    yield (
        "cancelled owner overwrite substitutes the retained write offset",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "let outcome = effect(allocation, write, offset, bytes);",
            "let outcome = effect(allocation, write, 0, bytes);",
        ),
    )
    yield (
        "cancelled owner overwrite drains without releasing its callback permit",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "let released_callback = callbacks.release_for_drain();",
            "let released_callback = Some(peer_callbacks == 0);",
        ),
    )
    yield (
        "native owner overwrite omits the held-file check at publication",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "Some(predecessor), Some(held), catalog_file_at_publication,",
            "Some(predecessor), Some(held), Some(held),",
        ),
    )
    yield (
        "native owner write uses a watermark from a different System root",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "system_root, restart.watermark_point, (), (), decode,",
            "match &restart.watermark_point { Ok((root, _)) => *root, Err(()) => None }, restart.watermark_point, (), (), decode,",
        ),
    )
    yield (
        "native owner write ignores the recovered allocator floor",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "mount_watermark_covers(floor, restart.allocator_observed)",
            "mount_watermark_covers(restart.allocator_observed, restart.allocator_observed)",
        ),
    )
    yield (
        "native owner write admits a replacement with only read authority",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            'if !restart.replacement_policy.allows(b"self:storage:mount:write")',
            'if !restart.replacement_policy.allows(b"self:storage:mount:read")',
        ),
    )
    yield (
        "native owner write restarts without observing listener closure",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "\n        lease, restart.listener_lease, &restart.listener_exit, restart.registry_allocation,",
            "\n        lease, restart.listener_lease, &Err::<(), ()>(()), restart.registry_allocation,",
        ),
    )
    yield (
        "native owner write substitutes the management caller for the issued requester",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "authorize_replacement_after_owner_recovery(retirement, connections, requester, caller, lease, restart,",
            "authorize_replacement_after_owner_recovery(retirement, connections, caller, caller, lease, restart,",
        ),
    )
    yield (
        "native owner write restarts after a drain from a different connection gate",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "restart.callback_gate_lease == lease, restart.connection_gate_lease == lease, true, retired,",
            "restart.callback_gate_lease == lease, true, true, retired,",
        ),
    )
    yield (
        "native owner write reopens the publication at a substituted journal offset",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "reader, acknowledged_offset, recovered.end, limit, hash,",
            "reader, 0, recovered.end, limit, hash,",
        ),
    )
    yield (
        "native owner write reads another owner's recovered root",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "recovered.roots.get(&journal_owner)",
            "recovered.roots.get(&backing)",
        ),
    )
    yield (
        "native owner write acknowledges a different request than the published write",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "gate, lease, request, (request, Ok(commit)), request,",
            "gate, lease, 0, (request, Ok(commit)), request,",
        ),
    )
    yield (
        "native owner write publishes only the patch instead of the complete overwrite",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "        selected, (old, length, offset), stream, budget,",
            "        selected, (old, length, offset), patch, budget,",
        ),
    )
    yield (
        "native owner overwrite substitutes patch bytes for original bytes",
        Path("verification/hosted_owner_overwrite.rs"),
        lambda source: replace_once(
            source,
            "storage_callback::patch_bytes(source, start as usize, count as usize)",
            "storage_callback::patch_bytes(patch, start as usize, count as usize)",
        ),
    )
    yield (
        "native owner write retirement skips release of the retained callback",
        Path("verification/hosted_mount_restart_callbacks.rs"),
        lambda source: replace_once(
            source,
            "    let callback_release = callbacks.release_for_drain();\n",
            "    let callback_release = Some(true);\n",
        ),
    )
    yield (
        "native owner write loses the selected backing during backend routing",
        LEASE_CALLBACK.parent / "destination.rs",
        lambda source: replace_once(
            source,
            "            result.0 == backing,\n",
            "",
        ),
        Path("verification/hosted_owner_overwrite.rs"),
    )
    yield (
        "queued mount worker loses the no-effect guarantee after fresh admission refuses",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(
            source,
            "None => result.1.is_none(),",
            "None => true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount sync loses the retained store and flush result",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda source: replace_once(
            source,
            "Some(retained) => flush.ensures((retained, target), completion),",
            "Some(_) => true,",
        ),
        Path("verification/hosted_mount_sync_worker.rs"),
    )
    yield (
        "journal commit evidence drops the written payload",
        Path("verification/hosted_acknowledged_root.rs"),
        lambda source: replace_once(
            source,
            "payload:Ghost(payload@) };",
            "payload:Ghost(Seq::empty()) };",
        ),
    )
    yield (
        "stable WAL writer substitutes the prior root for the receipt successor",
        Path("verification/hosted_wal_writer_trace.rs"),
        lambda source: replace_once(
            source,
            "    let replacement=committed.root();\n    let name=owner.encode();",
            "    let replacement=expected.unwrap_or(committed.root());\n    let name=owner.encode();",
        ),
    )
    yield (
        "committed WAL replay substitutes the predecessor for the mounted receipt",
        Path("verification/hosted_committed_wal_root.rs"),
        lambda source: replace_once(
            source,
            "    let receipt_root = committed.root();",
            "    let receipt_root = prior.unwrap_or(committed.root());",
        ),
    )
    yield (
        "mount checkpoint evidence uses the first root frame instead of the selected last frame",
        Path("verification/hosted_live_checkpoint.rs"),
        lambda source: replace_once(
            source,
            "        outcome:receipt,offset:rows[rows.len()-1].offset,target:Ghost(media.roots_target()),",
            "        outcome:receipt,offset:rows[0].offset,target:Ghost(media.roots_target()),",
        ),
    )
    yield (
        "journal commit evidence reports an offset other than the written frame",
        Path("verification/hosted_acknowledged_root.rs"),
        lambda source: replace_once(
            source,
            "let committed = JournalCommit { outcome,offset:frame.offset,",
            "let committed = JournalCommit { outcome,offset:base,",
        ),
    )
    yield (
        "mount replay accepts a reader for a different journal with the same image",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "            &&& loaded.journal@ == Some((old(reader).target(),scan.2))",
            "",
        ),
    )
    yield (
        "mount replay rereads a substituted journal offset",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "                    reader,at,loaded.end,scan_limit,hash,Ghost(scan.0[frame_index]),",
            "                    reader,0,loaded.end,scan_limit,hash,Ghost(scan.0[frame_index]),",
        ),
    )
    yield (
        "mount journal reread starts at the wrong physical offset",
        Path("verification/hosted_mount_reply.rs"),
        lambda source: replace_once(
            source,
            "        reader,at,end,limit,ROOT_MAGIC,hash,Ghost(loc),Ghost(call.1),",
            "        reader,0,end,limit,ROOT_MAGIC,hash,Ghost(loc),Ghost(call.1),",
        ),
    )
    yield (
        "A weakened work release contract loses the listener's final drain count",
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
        lambda text: replace_once(
            text, "                && final(self).parts().1 as int == old(self).parts().1 as int - 1,",
            "                && true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "A weakened drain contract loses the lease selected by the listener",
        Path("verification/hosted_runtime_work.rs"),
        lambda text: replace_once(
            text,
            "    ensures final(state).parts() == (true, 0usize), receipt == id,",
            "    ensures final(state).parts() == (true, 0usize),",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "A weakened authorized revocation receipt can lose the ID needed at restart",
        Path("verification/hosted_shutdown_collection.rs"),
        lambda text: replace_once(
            text,
            "if removed && absent { Ok(requested) } else { Err(removal_error) },\n                    },",
            "if removed && absent { reply } else { Err(removal_error) },\n                    },",
        ),
    )
    yield (
        "A weakened revocation target contract may substitute another allocation",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    ensures target == match current {",
            "    ensures target.is_ok() == (match current {",
        ).replace("    },\n{\n    use crate::storage_lease_requester", "    }).is_ok(),\n{\n    use crate::storage_lease_requester", 1),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "A weakened requester contract may change the explicit revocation refusal",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
        lambda text: replace_once(
            text, "        selected matches Err(error) ==> denied.ensures((), error),",
            "        true,",
        ),
        Path("verification/hosted_mount_retirement_receipts.rs"),
    )
    yield (
        "A weakened drain gate can acknowledge retirement without drain evidence",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(text, "        None => result matches Err(error) && reject.ensures((), error),",
                                  "        None => true,"),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "A weakened absent-slot receipt contract can lose idempotent retirement",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(text, "\n        RegistryObservation::Absent => receipt == Ok(id),",
                                  "\n        RegistryObservation::Absent => true,"),
        Path("verification/hosted_mount_retirement_receipts.rs"),
    )
    yield (
        "A weakened cleanup receipt contract may acknowledge a replaced mount slot",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(text, "\n        RegistryObservation::Replacement => receipt == Err(replaced),",
                                  "\n        RegistryObservation::Replacement => true,"),
        Path("verification/hosted_mount_retirement_receipts.rs"),
    )
    yield (
        "A weakened receipt contract can acknowledge an unconfirmed cleanup retry",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    ensures remove.ensures((id, lease), result.is_ok()),",
            "    ensures true,",
        ),
        Path("verification/hosted_mount_retirement_receipts.rs"),
    )
    yield (
        "Failed native mount cleanup may produce a successful retirement receipt",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(text, "    retirement_receipt(id, outcome)", "    let _ = outcome;\n    Ok(id)"),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
    )
    yield (
        "mount snapshot cursor may skip or repeat an allocation",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda text: replace_once(
            text,
            "                && *final(index) as int == *old(index) as int + 1,",
            "                && true,",
        ),
        Path("verification/hosted_mount_shutdown_errors.rs"),
    )
    yield (
        "retained finalization may reorder or lose sealed mount errors",
        Path("verification/hosted_mount_shutdown_errors.rs"),
        lambda text: replace_once(
            text,
            "    ensures failures@ == Seq::new(receipts@.len(), |i: int|\n"
            "        retirement_error(leases.entries()[i], receipts@[i], mismatch))\n"
            "        .filter(|error: Option<u64>| error.is_some())\n"
            "        .map_values(|error: Option<u64>| error.unwrap()),",
            "    ensures true,",
        ),
    )
    yield (
        "retained finalization loses an earlier mount error when storage fails",
        Path("crates/astrid-storage/src/principal_state/lifecycle/outcome.rs"),
        lambda text: replace_once(
            text,
            "            && both.ensures((error,prior), reported),",
            "            && true,",
        ),
        Path("verification/hosted_mount_shutdown_errors.rs"),
    )
    yield (
        "Cancelled Windows retirement may discard the endpoint observation error",
        Path("verification/hosted_shutdown_collection.rs"),
        lambda text: replace_once(
            text,
            "Some(lease), String::new(), String::new(), Ok(()), String::new(), endpoint,",
            "Some(lease), String::new(), String::new(), Ok(()), String::new(), Ok(()),",
        ),
    )
    yield (
        "mount retirement may ignore a private transaction lock failure",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(text, "    prepared?;", "    let _ = prepared;"),
    )
    yield (
        "Windows in-flight mount receipt may erase a fresh lookup refusal",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    ensures result == (Ok(id), Err(missing)),",
            "    ensures result.0 == Ok(id),",
        ),
    )
    yield (
        "Windows endpoint retry may ignore a replaced lease",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "    requires original != replacement,\n    ensures receipt == Err(replaced),",
            "    requires original != replacement,\n    ensures receipt.is_err(),",
        ),
    )
    yield (
        "Windows cleanup retry may acknowledge a different allocation",
        Path("verification/hosted_mount_retirement_receipts.rs"),
        lambda text: replace_once(
            text,
            "        receipt matches Ok(confirmed) ==> confirmed == id,\n{",
            "        true,\n{",
        ),
    )
    yield (
        "retirement cleanup may lose the original mount paths",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "        #[trigger] paths.ensures((lease,), (root, endpoint))\n        && #[trigger] remove.ensures((root, endpoint), result),",
            "        #[trigger] remove.ensures((root, endpoint), result),",
        ),
        Path("verification/hosted_mount_retirement_receipts.rs"),
    )
    yield (
        "Windows probe may lose the selected lease endpoint",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "        #[trigger] endpoint.ensures((lease,), path) && #[trigger] probe.ensures((path,), work)",
            "        #[trigger] probe.ensures((path,), work)",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "Windows pipe probe may lose the distinction between presence and absence",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "ensures out == match observed { Ok(present) => Ok(!present), Err(error) => Err(error) },",
            "ensures observed.is_ok() ==> out.is_ok(),",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "Windows revocation response may lose the endpoint observation error",
        Path("verification/hosted_mount_admission.rs"),
        lambda text: replace_once(
            text,
            "    ensures receipt == match endpoint {\n        Err(error) => Err(error),\n        Ok(endpoint_lease) =>",
            "    ensures endpoint.is_ok() ==> receipt == match endpoint {\n        Err(error) => Err(error),\n        Ok(endpoint_lease) =>",
        ),
        Path("verification/hosted_shutdown_collection.rs"),
    )
    yield (
        "Windows endpoint observation may discard its error or drain identity",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "    ensures outcome == match endpoint { Ok(()) => Ok(drain), Err(error) => Err(error) },",
            "    ensures true,",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "mount cleanup may erase a failed endpoint unlink error",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "        result matches Err(error) ==> unlink.ensures((endpoint,), Err(error))",
            "        result matches Err(error) ==> unlink.ensures((endpoint,), Err(error))\n            || !unlink.ensures((endpoint,), Ok(()))",
        ),
        Path("verification/hosted_mount_admission.rs"),
    )
    yield (
        "Mount cleanup may ignore failure to remove the endpoint",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(text, "    unlinked?;", "    let _ = unlinked;"),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
    )
    yield (
        "Checked mount retirement may drop a mismatched receipt error",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda text: replace_once(text, "    record_retirement(failures, checked);", "    let _ = checked;"),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
    )
    yield (
        "Sealed retirement traversal may skip the first lease",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda text: replace_once(
            text, "if index < self.leases.len() { Some(&self.leases[index]) } else { None }",
            "if index != 0 && index < self.leases.len() { Some(&self.leases[index]) } else { None }",
        ),
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
    )
    yield (
        "Foreign lifecycle drain may select a kernel mount snapshot",
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
        lambda text: replace_once(
            text, "if matches_gate { Some(self.select(subject, select)) } else { None }",
            "Some(self.select(subject, select))",
        ),
        Path("crates/astrid-kernel/src/runtime_work/state.rs"),
    )
    retirement = Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs")
    yield (
        "fresh boot lookup may lose the acknowledged retired identifier",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
        lambda text: replace_once(
            text,
            "Ok(confirmed) => confirmed == id && cleanup.ensures((lease,), Ok(()))",
            "Ok(confirmed) => cleanup.ensures((lease,), Ok(()))",
        ),
        Path("verification/hosted_mount_retirement_receipts.rs"),
    )
    yield (
        "mount cleanup loses the identity confirmed by retirement",
        retirement,
        lambda text: replace_once(
            text,
            "Ok(confirmed) => id == confirmed && cleanup.ensures((lease,), Ok(()))",
            "Ok(confirmed) => cleanup.ensures((lease,), Ok(()))",
        ),
    )
    yield (
        "mount listener may wait on an unrelated exit receiver",
        retirement,
        lambda text: replace_once(
            text,
            "ensures selected.0 == lease, select.ensures((lease,), selected.1),",
            "ensures selected.0 == lease,",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount shutdown can forget its connection fence",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
        lambda text: replace_once(
            text,
            "ensures callbacks.ensures((lease,), ()), connections.ensures((lease,), ()),",
            "ensures callbacks.ensures((lease,), ()),",
        ),
        Path("verification/hosted_mount_shutdown.rs"),
    )
    yield (
        "mount connection can start on another lease's permit",
        retirement,
        lambda text: replace_once(
            text,
            "ensures matches.ensures((&admitted.2, &lease), task.is_some()),",
            "ensures true,",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    yield (
        "mount reply writer loses the dispatch lease binding",
        LEASE_CALLBACK,
        lambda text: replace_once(
            text,
            "ensures bound.binding() == (lease, reply),",
            "ensures bound.binding().1 == reply,",
        ),
        Path("verification/hosted_mount_reply.rs"),
    )
    yield (
        "V2 mount reply can change the written length",
        Path("crates/astrid-core/src/storage_filesystem/reply.rs"),
        lambda text: replace_once(
            text,
            "out == StorageFilesystemOutcomeV2::Success(StorageFilesystemSuccessV2::Written(length)),",
            "out is Success,",
        ),
        Path("verification/hosted_mount_reply.rs"),
    )
    yield (
        "mount callback reply can lose its backend error",
        LEASE_CALLBACK,
        lambda text: replace_once(
            text,
            "result matches Err(error) ==> failure.ensures((error,), reply),",
            "result matches Err(error) ==> true,",
        ),
        Path("verification/hosted_mount_reply.rs"),
    )
    yield (
        "mount filesystem completion can omit its dirty update",
        LEASE_CALLBACK,
        lambda text: replace_once(
            text,
            "ensures outcome == result, account.ensures((self.dirty_after(result.is_ok()),), ()),",
            "ensures outcome == result,",
        ),
        LEASE_CALLBACK,
    )
    yield (
        "mount filesystem adapter loses dirty accounting before the lease consumer",
        LEASE_CALLBACK,
        lambda text: replace_once(
            text,
            "        account.ensures((class.dirty_after(out.is_ok()),),()),",
            "        true,",
        ),
        Path("verification/hosted_lease_model.rs"),
    )
    yield (
        "mount sync loses its selected backing on flush failure",
        Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
        lambda text: replace_once(
            text,
            "receipt matches Err(error) ==> flush.ensures((target, backing), Err(error)),",
            "receipt matches Err(error) ==> true,",
        ),
        Path("verification/hosted_runtime_work.rs"),
    )
    yield (
        "mount dispatch loses the identity of the decoded request",
        LEASE_CALLBACK,
        lambda text: replace_once(
            text,
            "ensures request == match read {\n        Ok(value) => value,\n        Err(_) => None,\n    },",
            "ensures match read {\n        Ok(value) => request.is_some() == value.is_some(),\n        Err(_) => request.is_none(),\n    },",
        ),
        Path("verification/hosted_lease_model.rs"),
    )
    yield (
        "mount close no longer supplies the receipt consumed by release",
        retirement.with_name("retirement_transport.rs"),
        lambda text: replace_once(
            text,
            "forall|receipt: Receipt| close.ensures((listener,), receipt)\n            ==> signal.requires((exit, receipt)),",
            "forall|receipt: Receipt| signal.requires((exit, receipt)),",
        ),
        Path("verification/hosted_mount_listener.rs"),
    )
    for name, before, after in [
        ("can substitute the supplied credential", "id == request_id && credential == token", "id == request_id"),
        ("can substitute the request ID", "id == request_id && credential == token", "credential == token"),
        ("can discard the payload error", "Err(error) => decode.ensures((operation,), Err(error)),", "Err(_) => true,"),
    ]:
        yield (
            f"v2 mount decoding {name}",
            LEASE_CALLBACK,
            lambda text, before=before, after=after: replace_once(text, before, after),
            Path("verification/hosted_lease_model.rs"),
        )
