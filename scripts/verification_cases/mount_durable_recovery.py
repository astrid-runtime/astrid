"""Implementation mutations for durable mount recovery and compaction."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "cold watermark decoding reads the first delta row instead of its packed interval",
            Path("verification/hosted_retired_watermark.rs"),
            lambda text: replace_once(text, "    let mut cursor=at;", "    let mut cursor=37usize;"),
        ),
        (
            "retired WAL watermark read substitutes a constant for the retained KV value",
            Path("verification/hosted_retired_watermark.rs"),
            lambda text: replace_once(
                text,
                "    read_watermark_from_retained_arena(recovered,graph,system,load,predecessor,totals,version,\n"
                "        scheme,Ghost(image),Ghost(index),Ghost(rows),Ghost(expected))",
                "    Ok((namespace,minimum))",
            ),
        ),
        (
            "retired WAL System closure substitutes the KV object for the commit",
            Path("verification/hosted_recovered_roots.rs"),
            lambda text: replace_once(
                text,
                "    let commit=recovered.history@[owner].0.commit;",
                "    let commit=kv;",
            ),
        ),
        (
            "retained WAL cold replay certifies the prior bytes instead of the packed append",
            Path("verification/hosted_cold_journal.rs"),
            lambda text: replace_once(
                text,
                "    let certified_image=image;",
                "    let certified_image=before;",
            ),
        ),
        (
            "retained WAL cold recovery substitutes an empty root journal transcript",
            Path("verification/hosted_cold_journal.rs"),
            lambda text: replace_once(
                text,
                "    let out=recover(reader,end,scheme,limit,hash,decode,recode,Ghost(rows));",
                "    let out=recover(reader,end,scheme,limit,hash,decode,recode,Ghost(Seq::empty()));",
            ),
        ),
        (
            "retained WAL retirement loses the preserved watermark root table",
            Path("verification/hosted_folded_writer.rs"),
            lambda text: replace_once(
                text,
                "    retire_queue(history,pending,scheme,file,hash,buffers,files,bind,rewind,wal_target)\n",
                "    retire_queue(history,Vec::new(),scheme,file,hash,buffers,files,bind,rewind,wal_target)\n",
            ),
        ),
        (
            "retained WAL watermark proof omits journal publication",
            Path("verification/hosted_folded_writer.rs"),
            lambda text: replace_once(
                text,
                "    crate::wal_root_history::publication::write(history,rows,scheme,file,hash,reserve)",
                "    Ok(Vec::new())",
            ),
        ),
        (
            "retained WAL permits a replacement root below the acknowledged mount watermark",
            Path("crates/astrid-storage/src/engine/durable/wal/root_batch.rs"),
            lambda text: replace_once(
                text,
                "                matches Some((ns,sequence)) && ns==namespace && sequence>=minimum),",
                "                matches Some((ns,sequence)) && ns==namespace),",
            ),
        ),
        (
            "retained WAL root classification discards the historical observation",
            Path("crates/astrid-storage/src/engine/durable/wal/root_descriptor.rs"),
            lambda text: replace_once(text, "        Ok((bound,superseded))", "        Ok((bound,!superseded))"),
        ),
        (
            "retained WAL object reread skips the committed descriptor identity check",
            Path("crates/astrid-storage/src/engine/durable/wal/transaction.rs"),
            lambda text: replace_once(
                text,
                "    if !matches(descriptor,&id) {\n        return Err(mismatch());\n    }\n",
                "",
            ),
        ),
        (
            "retained WAL scanner releases descriptors before Commit",
            Path("crates/astrid-storage/src/engine/durable/wal/transaction.rs"),
            lambda text: replace_once(
                text,
                "            Step::Pending(batch) => {\n                scanner=advanced;\n                pending=Some(batch);\n            },",
                "            Step::Pending(batch) => return Ok((advanced,Some(batch),Ghost((before,observed)))),",
            ),
        ),
        (
            "retained WAL payload reread restores the scanner to the start of the file",
            Path("crates/astrid-storage/src/engine/durable/wal/transaction.rs"),
            lambda text: replace_once(
                text,
                "    let restored=restore(reader,frontier)?;",
                "    let restored=restore(reader,0)?;",
            ),
        ),
        (
            "retained WAL recovery returns before applying a committed transaction",
            Path("crates/astrid-storage/src/engine/durable/recovery_barrier.rs"),
            lambda text: replace_once(
                text,
                "        let (advanced,updated)=apply(next_scanner,state,transaction)?;\n"
                "        scanner=advanced;\n        state=updated;",
                "        return Ok((next_scanner,state,Ghost(before)));",
            ),
        ),
        (
            "mount restart releases recovered state without retiring the retained WAL",
            Path("crates/astrid-storage/src/engine/durable/recovery_barrier.rs"),
            lambda text: replace_once(
                text,
                "        retire_recovered_wal(state,Some(bound),checkpoint)",
                "        retire_recovered_wal(state,None,checkpoint)",
            ),
        ),
        (
            "compaction placement accepts a journal without binding its digest",
            Path("verification/hosted_cold_snapshot.rs"),
            lambda text: replace_once(
                text,
                "        placement_digest[placements[pair]]==digests[journal_bytes[pair.1]],\n",
                "",
            ),
        ),
        (
            "compaction placement measures a different index from the one used to recover roots",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    let placement=measure(arena,journal,indexed,recovered)?;",
                "    let (arena,replacement)=index(arena)?;\n"
                "    let placement=measure(arena,journal,replacement,recovered)?;",
            ),
        ),
        (
            "compaction placement hashes the journal without rewinding",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    let file=seek(file,0)?;\n",
                "",
            ),
        ),
        (
            "compaction placement restores the journal cursor to zero",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    let restored=seek(file,saved)?;",
                "    let restored=seek(file,0)?;",
            ),
        ),
        (
            "compaction startup cleans remnants despite observing a durable intent",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    if inspect()? {\n        recover()?;",
                "    if !inspect()? {\n        recover()?;",
            ),
        ),
        (
            "compaction cleanup restores the previous file over an active generation",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    let remnant=if !inspect(active)? && inspect(previous)? {",
                "    let remnant=if inspect(previous)? {",
            ),
        ),
        (
            "compaction cleanup removes the active file instead of the previous file",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "        InstallAction::Remove(previous)\n    };",
                "        InstallAction::Remove(active)\n    };",
            ),
        ),
        (
            "compaction recovery probes the staged journal after its promotion",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "if surviving.1 {1int} else {0int}",
                "0int",
            ),
        ),
        (
            "compaction recovery finishes before confirming the installed placement",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    confirm()?;\n    finish()?;",
                "    finish()?;\n    confirm()?;",
            ),
        ),
        (
            "compaction recovery installs the arena name as the journal",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    install(RecoveryMember::Journal(pair.1))?;",
                "    install(RecoveryMember::Journal(pair.0))?;",
            ),
        ),
        (
            "compaction cleanup removes the intent before the directory barrier",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    sync(directory,CleanupBarrier::BeforeIntentRemoval)?;\n"
                "    before_retire()?;\n    remove(directory,intent)?;",
                "    remove(directory,intent)?;\n"
                "    sync(directory,CleanupBarrier::BeforeIntentRemoval)?;\n    before_retire()?;",
            ),
        ),
        (
            "compaction cleanup skips the directory barrier before intent removal",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "    sync(directory,CleanupBarrier::BeforeIntentRemoval)?;\n",
                "",
            ),
        ),
        (
            "compaction retry renames the wrong source into the active name",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "        Some(InstallAction::Rename(candidate,active))",
                "        Some(InstallAction::Rename(active,active))",
            ),
        ),
        (
            "compaction promotes the journal at the arena promotion boundary",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "        1=>Some(PromotionStep::PromoteArena),",
                "        1=>Some(PromotionStep::PromoteJournal),",
            ),
        ),
        (
            "compaction recovery skips the first surviving candidate name",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "        if present {\n            found.push(name);",
                "        if present && i != 0 {\n            found.push(name);",
            ),
        ),
        (
            "compaction recovery returns a different journal from the validated pair",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "                return Some((arena,journal));",
                "                return Some((arena,journals[0]));",
            ),
        ),
        (
            "compaction recovery returns no pair before scanning candidates",
            Path("crates/astrid-storage/src/engine/durable/compaction/pair_selection.rs"),
            lambda text: replace_once(
                text,
                "{\n    let mut i=0usize;",
                "{\n    return None;\n    let mut i=0usize;",
            ),
        ),
        (
            "snapshot watermark recovery selects the old table after replacement",
            Path("verification/hosted_cold_snapshot.rs"),
            lambda text: replace_once(
                text,
                "        restored_capture(img,prior,base,owner);\n        base",
                "        restored_capture(img,prior,base,owner);\n        prior",
            ),
        ),
        (
            "compacted snapshot watermark proof skips the replacement image suffix",
            Path("verification/hosted_cold_snapshot.rs"),
            lambda text: replace_once(
                text,
                "    watermark_after_snapshot_suffix(base,suffix,suffix.len(),owner,namespace,minimum,values);",
                "    watermark_after_snapshot_suffix(base,suffix,0,owner,namespace,minimum,values);",
            ),
        ),
        (
            "recovered watermark stops at the acknowledged root instead of following the suffix",
            Path("verification/hosted_journal_scan.rs"),
            lambda text: replace_once(
                text,
                "    retained_watermark_suffix(states,owner,index+1,calls.len() as int,namespace,sequence,rows);",
                "    retained_watermark_suffix(states,owner,index+1,index+1,namespace,sequence,rows);",
            ),
        ),
        (
            "durable watermark acknowledgement substitutes the sampled root for the committed root",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "    let root=ack.outcome().root();\n    let next=sequence+1;",
                "    let root=previous;\n    let next=sequence+1;",
            ),
        ),
        (
            "mount worker delivers a receipt after the caller stops waiting",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    if !attempt.deliver || !receipt.commit.same(&after.root.commit)",
                "    if !receipt.commit.same(&after.root.commit)",
            ),
        ),
        (
            "mount watermark worker turns a root conflict into a comparison miss",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    result\n}\n\npub(super) open spec fn contains_native_watermark",
                "    if let Ok(None) = result { return Ok(Some(false)); }\n    result\n}\n\npub(super) open spec fn contains_native_watermark",
            ),
        ),
        (
            "mount reservation delivers an ID after the caller loses the commit result",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "                if let Some((selected_namespace, sequence)) = accept_mount_watermark(namespace, next, attempt.deliver) {",
                "                if let Some((selected_namespace, sequence)) = accept_mount_watermark(namespace, next, true) {",
            ),
        ),
        (
            "mount watermark comparison miss returns an accepted sequence",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "    if committed { Some(next) } else { None }",
                "    if committed { Some(next) } else { Some(next) }",
            ),
        ),
        (
            "live mount installation ignores the pending registry identity",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "    let matches = publication_matches_scope(same_mount, same_registry, requester_matches);",
                "    let matches = publication_matches_scope(same_mount, true, requester_matches);",
            ),
        ),
        (
            "post-restart mount publication substitutes an ID for the durable reservation",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    let Some(issued) = reserved else { return Ok(None); };",
                "    let Some(_) = reserved else { return Ok(None); };\n    let issued = retired;",
            ),
        ),
        (
            "mount watermark decode bypasses the selected checkpoint bytes",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "    let watermark = mount_watermark_codec::read_mount_watermark_row(Some(bytes.as_slice()));",
                "    let watermark: Result<Option<(u64, u64)>, ()> = Ok(Some((namespace, 0)));",
            ),
        ),
        (
            "mount watermark read treats a malformed row as absent",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "        Some(bytes) => match read_mount_watermark_bytes(bytes) {\n"
                "            Some(value) => Ok(Some(value)),\n"
                "            None => Err(()),\n"
                "        },",
                "        Some(bytes) => Ok(read_mount_watermark_bytes(bytes)),",
            ),
        ),
        (
            "mount watermark cache trusts an owner other than System",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    let cached_result = hot_point(cache_owner, system, cache_root, sampled,",
                "    let cached_result = hot_point(cache_owner, cache_owner, cache_root, sampled,",
            ),
        ),
        (
            "mount watermark publication allows the sequence to move backwards",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "            prior_namespace == next_namespace && prior as int + 1 == next as int,",
                "            prior_namespace == next_namespace && next as int + 1 == prior as int,",
            ),
        ),
        (
            "unrelated System delta assumes its checkpoint row disappeared",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    ensures projected_watermark(&after.1, checkpoint) == Some(prior),",
                "    ensures projected_watermark(&after.1, None) == Some(prior),",
            ),
        ),
        (
            "checkpoint fold rewrites the selected mount watermark",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    let cloned = bytes.clone();\n    assert(cloned@ == bytes@);",
                "    let cloned = Vec::new();\n    assert(cloned@ == bytes@);",
            ),
        ),
        (
            "checkpoint rebuild claims the watermark at a different leaf row offset",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "        &&& coalesce::row_images(pages@)[ordinal as int] == (mount_watermark_address(), Ok(expected))",
                "        &&& coalesce::row_images(pages@)[ordinal as int + 1] == (mount_watermark_address(), Ok(expected))",
            ),
        ),
        (
            "checkpoint branch path skips the selected watermark leaf",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "    assert(path.last() == root);\n    path",
                "    assert(path.last() == root);\n    seq![root]",
            ),
        ),
        (
            "checkpoint watermark descent always chooses the first child",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "    let selected = crate::checkpoint_point::child(children, key);",
                "    let selected = 0usize;",
            ),
        ),
        (
            "checkpoint watermark path allows its row to enter the next subtree",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "        at + 1 < children.len() ==> row < starts[at + 1],",
                "        at + 1 < children.len() ==> row <= starts[at + 1],",
            ),
        ),
        (
            "checkpoint watermark branch summary ignores the parent's row offset",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "    let starts = Seq::new(children.len(), |i: int| child_start(children, parent_start, i));",
                "    let starts = Seq::new(children.len(), |i: int| child_start(children, 0, i));",
            ),
        ),
        (
            "checkpoint branch lower bound shifts the flattened child position",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "    let i = earlier.len() as int + child;",
                "    let i = earlier.len() as int + child + 1;",
            ),
        ),
        (
            "retained projection certification omits the authenticated record check",
            Path("verification/hosted_checkpoint_compaction.rs"),
            lambda text: replace_once(
                text,
                "            certify_head(recovered, image, index, scheme, id, version, check, *head, &record);",
                "            let _ = record;",
            ),
        ),
        (
            "checkpoint reconciliation authenticates only the first replay",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "            check_left, check_right, a, b);",
                "            check_left, check_right, a, a);",
            ),
        ),
        (
            "authenticated projection comparison substitutes the first decode for the second",
            Path("verification/hosted_checkpoint_compaction.rs"),
            lambda text: replace_once(
                text,
                "    same_projection_decode(&x, &y, version, left, right, a, b);",
                "    same_projection_decode(&x, &y, version, left, right, a, a);",
            ),
        ),
        (
            "reconciled checkpoint lookup substitutes a different checkpoint root",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "    read_replayed_checkpoint(&captured.0, key, Ghost(chain.newest_first@), root, read)",
                "    read_replayed_checkpoint(&captured.0, key, Ghost(chain.newest_first@), head, read)",
            ),
        ),
        (
            "replayed checkpoint lookup loses the selected watermark key",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "        { read(root, address) })",
                '        { read(root, b"") })',
            ),
        ),
        (
            "checkpoint watermark selection ignores the recovered overlay",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "    if updates.contains_key(&address) {\n        return Err(());\n    }\n    proof {",
                "    if false {\n        return Err(());\n    }\n    proof {",
            ),
        ),
        (
            "checkpoint-backed mount lookup substitutes an unverified watermark",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "        Ok(sequence), inspected, claimed, listener, retired_id, retired_sequence,",
                "        Ok(0), inspected, claimed, listener, retired_id, retired_sequence,",
            ),
        ),
        (
            "first post-restart mount lookup substitutes an unverified watermark",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "        Ok(sequence),inspected,claimed,listener,retired_id,retired_sequence,admissions,missing,no_listener,",
                "        Ok(0),inspected,claimed,listener,retired_id,retired_sequence,admissions,missing,no_listener,",
            ),
        ),
        (
            "cold mount watermark reads the acknowledged frame without binding it to the System owner",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "        crate::hosted_recovered_roots::acknowledged_owner_frame(\n"
                "            recovered.history@,journal,recovered.end,limit,scheme,decode,recode,hash,*system,ack,frame,journal_body,\n"
                "        );",
                "",
            ),
        ),
        (
            "acknowledged owner recovery uses the first batch location instead of the selected entry",
            Path("verification/hosted_recovered_roots.rs"),
            lambda text: replace_once(
                text,
                "    let loc=rows[index];\n    let at=loc.offset as int;",
                "    let loc=rows[0];\n    let at=loc.offset as int;",
            ),
        ),
        (
            "durable journal receipts drop the final position before pairing with submitted commits",
            Path("crates/astrid-storage/src/engine/durable/group/receipt.rs"),
            lambda text: replace_once(
                text,
                "            Self::Journal(frames) => {\n                let ghost raw=frames@;",
                "            Self::Journal(mut frames) => {\n                frames.pop();\n                let ghost raw=frames@;",
            ),
        ),
        (
            "recovered owner frame takes the first payload rather than the owner's source",
            Path("verification/hosted_recovered_roots.rs"),
            lambda text: replace_once(
                text,
                "    let i=source_in_trace(calls,states,scheme,decode,recode,owner,calls.len());\n"
                "    let (at,body)=calls[i];",
                "    let i=source_in_trace(calls,states,scheme,decode,recode,owner,calls.len());\n"
                "    let (at,body)=calls[0];",
            ),
        ),
        (
            "startup root history visits every decoded frame at journal offset zero",
            Path("crates/astrid-storage/src/engine/durable/journal_visitor.rs"),
            lambda text: replace_once(
                text,
                "Result<(),VisitError> {self.add(at,bytes)}",
                "Result<(),VisitError> {self.add(0,bytes)}",
            ),
            Path("crates/astrid-storage/src/engine/durable/frame_scan.rs"),
        ),
        (
            "default root journal frontier drops its persisted frame positions",
            Path("crates/astrid-storage/src/engine/durable/frontier.rs"),
            lambda text: replace_once(
                text,
                "    Ok((batch.rows,stable))",
                "    Ok((Vec::new(),stable))",
            ),
        ),
        (
            "default root journal flush drops the framed root batch",
            Path("crates/astrid-storage/src/engine/durable/frontier.rs"),
            lambda text: replace_once(
                text,
                "    let receipt=persist_journal(sink,&encoded);",
                "    let receipt=persist_journal(sink,&[]);",
            ),
        ),
        (
            "durable group acknowledgement drops the selected publication descriptor",
            Path("crates/astrid-storage/src/engine/durable/root_transition.rs"),
            lambda text: replace_once(
                text,
                "        (Acknowledged::new(outcome,publication),retired)",
                "        (Acknowledged::new(outcome,None),retired)",
            ),
        ),
        (
            "KV commit submission validates a receipt against its own commit instead of the requested commit",
            Path("crates/astrid-storage/src/kv/tree/commit_receipt.rs"),
            lambda text: replace_once(
                text,
                "        Ok(root) => match validate(expected,commit,root) {",
                "        Ok(root) => match validate(expected,root.commit,root) {",
            ),
        ),
        (
            "native KV publication uses the projection head as the commit state",
            Path("crates/astrid-storage/src/storage_model/header_writer.rs"),
            lambda text: replace_once(
                text,
                "    let Some(publication) = commit(commit_refs,prior,sid,version)",
                "    let Some(publication) = commit(commit_refs,prior,head,version)",
            ),
        ),
        (
            "checkpoint rebase restarts the predecessor chain at every batch",
            Path("crates/astrid-storage/src/kv/tree/delta_writer.rs"),
            lambda text: replace_once(
                text,
                "        let (new_state,id) = step(state,head,batch)?;",
                "        let (new_state,id) = step(state,RebaseHead {id:checkpoint,depth:0,bytes:0,totals},batch)?;",
            ),
        ),
        (
            "rebased projection delta loses its predecessor reference",
            Path("crates/astrid-storage/src/kv/tree/delta_writer.rs"),
            lambda text: replace_once(
                text,
                "    let encoded = record(version,previous.head,previous.depth,previous.bytes,rows,totals)",
                "    let encoded = record(version,None,previous.depth,previous.bytes,rows,totals)",
            ),
        ),
        (
            "checkpoint head stages the accounting without its tree reference",
            Path("crates/astrid-storage/src/kv/tree/projection_record.rs"),
            lambda text: replace_once(
                text,
                "    let record = checkpoint(version,label,tree,totals);",
                "    let record = checkpoint(version,label,None,totals);",
            ),
        ),
        (
            "checkpoint build returns a leaf address instead of the constructed root",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_branch_writer.rs"),
            lambda text: replace_once(
                replace_once(text, "    let ghost base = pages@;", "    let leaf = pages[0].object;\n    let ghost base = pages@;"),
                "    Ok((state, Some(root.object)))",
                "    Ok((state, Some(leaf)))",
            ),
        ),
        (
            "checkpoint parent level omits the final completed branch",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_branch_writer.rs"),
            lambda text: replace_once(
                text,
                "        next.push(page);\n        proof { level_size(next@, next@.len()); }\n        Ok((state, next))",
                "        Ok((state, next))",
            ),
        ),
        (
            "checkpoint level repacking drops the final unpaired child",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_branch_writer.rs"),
            lambda text: replace_once(text, "    children.push(orphan);", ""),
        ),
        (
            "checkpoint branch split emits the two child partitions in reverse order",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_branch_writer.rs"),
            lambda text: replace_once(
                text,
                "        pages.push(first);\n        pages.push(second);",
                "        pages.push(second);\n        pages.push(first);",
            ),
        ),
        (
            "checkpoint staging returns an unchecked decoded branch",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_branch_writer.rs"),
            lambda text: replace_once(
                text,
                "    let admitted = admit_branch(children, page).ok_or_else(mismatch)?;",
                "    let admitted = page;",
            ),
        ),
        (
            "checkpoint branch encodes the first child in every owning reference",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_branch_writer.rs"),
            lambda text: replace_once(
                text,
                "        references.push(ObjectReference::owns(label, child.object));",
                "        references.push(ObjectReference::owns(label, children[0].object));",
            ),
        ),
        (
            "mount recovery requires the KV chain from a different owner root",
            Path("verification/hosted_recovered_roots.rs"),
            lambda text: replace_once(
                text,
                "    let commit = recovered.history@[owner].0.commit;\n"
                "    let nodes = choose|nodes:Set<ObjectId>|",
                "    let commit = state;\n"
                "    let nodes = choose|nodes:Set<ObjectId>|",
            ),
        ),
        (
            "content journal preparation accepts an unchecked identity source",
            Path("verification/hosted_wal_writer_trace.rs"),
            lambda text: replace_once(
                text,
                "        declaration.proof_source() is Untrusted,\n",
                "",
            ),
        ),
        (
            "content root declaration drops all sealed rows",
            Path("verification/hosted_header_components.rs"),
            lambda text: replace_once(
                text,
                "    crate::root_declaration::Declaration::untrusted(owner,expected,commit,rows)",
                "    crate::root_declaration::Declaration::untrusted(owner,expected,commit,Vec::new())",
            ),
        ),
        (
            "content journal preparation discards the declared object rows",
            Path("verification/hosted_wal_writer_trace.rs"),
            lambda text: replace_once(
                text,
                "        Ok(prepared) => Ok((prepared,rows)),",
                "        Ok(prepared) => Ok((prepared,Vec::new())),",
            ),
        ),
        (
            "content commit sealing drops the candidate references",
            Path("verification/hosted_header_components.rs"),
            lambda text: replace_once(
                text,
                "        let sorted = crate::commit_candidate::sort_metadata_references(refs);",
                "        let sorted = crate::commit_candidate::sort_metadata_references(Vec::new());",
            ),
        ),
        (
            "System content commit attaches its prior root instead of its staged state",
            Path("verification/hosted_header_components.rs"),
            lambda text: replace_once(
                text,
                "Ok(crate::commit_candidate::Candidate::new(owner,Some(expected),prior,state))",
                "Ok(crate::commit_candidate::Candidate::new(owner,Some(expected),prior,expected.commit))",
            ),
        ),
        (
            "native metadata sort discards a reference before staging",
            Path("crates/astrid-storage/src/content/store/commit_candidate.rs"),
            lambda text: replace_once(
                text,
                "    refs.as_mut_slice().sort();\n    refs\n",
                "    refs.pop();\n    refs.as_mut_slice().sort();\n    refs\n",
            ),
        ),
        (
            "System content rewrite discards the preserved KV component",
            Path("verification/hosted_header_components.rs"),
            lambda text: replace_once(
                text,
                "crate::commit_candidate::state_with_catalog(parts.preserved,replacement)",
                "crate::commit_candidate::state_with_catalog(Vec::new(),replacement)",
            ),
        ),
        (
            "mount watermark recovery asks for a different control key",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                '    let root = *recovered.roots.get(system).ok_or(missing)?;\n'
                '    let key = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");',
                '    let root = *recovered.roots.get(system).ok_or(missing)?;\n'
                '    let key = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v2");',
            ),
        ),
        (
            "mount watermark decoder uses the namespace bytes as the sequence",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "    let sequence = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 8, 16));",
                "    let sequence = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 0, 8));",
            ),
        ),
        (
            "native watermark advance changes the observed namespace",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "    Some((namespace, next))",
                "    Some((0, next))",
            ),
        ),
        (
            "watermark CAS acknowledges a changed row before publication",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    let result = crate::mutation_ack::finish(matched, rows, changed,",
                "    let result = crate::mutation_ack::finish(matched, rows, false,",
            ),
        ),
        (
            "watermark CAS accepts a receipt from a different System root",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "            version, identify, pending, published, receipt,",
                "            version, identify, pending, published, RootState { commit: prior.commit, ..receipt },",
            ),
        ),
        (
            "cold watermark recovery advances the published sequence a second time",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "    crate::mount_watermark_codec::read_mount_watermark_bytes(value.as_slice()).ok_or(())",
                "    let (namespace, sequence) = crate::mount_watermark_codec::read_mount_watermark_bytes(value.as_slice()).ok_or(())?;\n"
                "    Ok((namespace, sequence.wrapping_add(1)))",
            ),
        ),
        (
            "cold watermark recovery loads a different object after the System root walk",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "    let loaded = load(system, component)?;",
                "    let loaded = load(system, root.commit)?;",
            ),
        ),
        (
            "cold watermark arena read associates the bytes with another indexed object",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "                        recovered, media_image, media_index, scheme, id, record,",
                "                        recovered, media_image, media_index, scheme, graph.component, record,",
            ),
        ),
        (
            "cold watermark reads a projection from a different System root",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    let observed = crate::hot_lookup::at_root(Some(selected), Some(captured_root), &key, read)",
                "    let observed = crate::hot_lookup::at_root(Some(selected), Some(selected), &key, read)",
            ),
        ),
        (
            "later System watermark replay allows replacement below the acknowledged sequence",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "                    ==> watermark_overlay_bound(Some(Some(value)), namespace, acknowledged))),\n    ensures watermark_overlay_bound(crate::traversal::lookup_spec(history[i].1, mount_watermark_address()), namespace, acknowledged),",
                "                    ==> watermark_overlay_bound(Some(Some(value)), namespace, 0))),\n    ensures watermark_overlay_bound(crate::traversal::lookup_spec(history[i].1, mount_watermark_address()), namespace, acknowledged),",
            ),
        ),
        (
            "checkpoint compaction prefers an older slot over the newest slot",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_fold.rs"),
            lambda text: replace_once(
                text,
                "    if !updates.contains_key(&key) {",
                "    if true {",
            ),
        ),
        (
            "checkpoint compaction skips the first decoded mutation in a delta",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_fold.rs"),
            lambda text: replace_once(
                text,
                "    let mut iter = rows.into_iter();",
                "    let mut iter = rows.into_iter();\n    let _ = iter.next();",
            ),
        ),
        (
            "checkpoint compaction accepts a different terminal tree",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_fold.rs"),
            lambda text: replace_once(
                text,
                "if !same_tree(tree, expected_tree) || depth != expected_depth {",
                "if depth != expected_depth {",
            ),
        ),
        (
            "checkpoint projection reader loads a different object address",
            Path("crates/astrid-storage/src/kv/tree/projection_record.rs"),
            lambda text: replace_once(
                text,
                "    let record = match load(owner, id) {\n        Ok(record) => record,",
                "    let record = match load(owner, ObjectId::new([0; 32])) {\n        Ok(record) => record,",
            ),
        ),
        (
            "checkpoint compaction walks the state object instead of the selected KV head",
            Path("verification/hosted_checkpoint_compaction.rs"),
            lambda text: replace_once(
                text,
                "        recovered, system, head, tree, depth, version, scheme, load, check, Ghost(image), Ghost(index),",
                "        recovered, system, graph.state_id, tree, depth, version, scheme, load, check, Ghost(image), Ghost(index),",
            ),
        ),
        (
            "checkpoint leaf encoder rewrites a selected slot with the first slot",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_leaf_record.rs"),
            lambda text: replace_once(
                text,
                "value::append(&mut canonical, &mut references, index, &entry.value)",
                "value::append(&mut canonical, &mut references, index, &entries[0].value)",
            ),
        ),
        (
            "checkpoint leaf proof compares a decoded slot against another encoded row",
            Path("verification/hosted_checkpoint_leaf_roundtrip.rs"),
            lambda text: replace_once(
                text,
                "path[count as int], parsed[i], validate);",
                "path[count as int], parsed[0], validate);",
            ),
        ),
        (
            "cold checkpoint lookup accepts a different terminal leaf",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "    selected.same(&expected)\n}",
                "    true\n}",
            ),
        ),
        (
            "checkpoint page packing drops the overflow row instead of carrying it forward",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_pack.rs"),
            lambda text: replace_once(
                text,
                "            current = vec![overflow];",
                "            current = Vec::new();",
            ),
        ),
        (
            "checkpoint leaf reuse ignores a different value slot",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_window.rs"),
            lambda text: replace_once(
                text,
                "            || !same_slot(&a.value, &b.value)\n",
                "",
            ),
        ),
        (
            "checkpoint coalescing joins the adjacent windows in reverse order",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_window.rs"),
            lambda text: replace_once(
                text,
                "    extend(&mut out, left);\n    extend(&mut out, right);",
                "    extend(&mut out, right);\n    extend(&mut out, left);",
            ),
        ),
        (
            "checkpoint coalescing leaves the consumed left leaf in the output",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_coalesce.rs"),
            lambda text: replace_once(
                text,
                "                packed.pop();\n                packed.push(merged);",
                "                packed.push(merged);",
            ),
        ),
        (
            "checkpoint partition drops the row at a leaf boundary",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_partition.rs"),
            lambda text: replace_once(
                text,
                "                self.pending = Some(row);",
                "                self.pending = None;",
            ),
        ),
        (
            "checkpoint rebuild drops all materialized pages for a window",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "        rebuilt.append(&mut pages);",
                "        pages.clear();",
            ),
        ),
        (
            "native checkpoint emitter admits a staged leaf with different rows",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_window.rs"),
            lambda text: replace_once(
                text,
                "    if same_rows(&leaf.entries, rows) { Some(page) } else { None }",
                "    Some(page)",
            ),
        ),
        (
            "checkpoint staging admits the decoded page under a different address",
            Path("crates/astrid-storage/src/kv/tree/checkpoint_stage.rs"),
            lambda text: replace_once(
                text,
                "    match cache.admit(id, record, version, |key| validate(id, key)) {",
                "    match cache.admit(ObjectId::new([0; 32]), record, version, |key| validate(id, key)) {",
            ),
        ),
        (
            "mount watermark read substitutes a different recovered root",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "decode_recovered_mount_row(read(root, key), absent, malformed)",
                "decode_recovered_mount_row(read(crate::RootState { generation: crate::RootGeneration::new(0), ..root }, key), absent, malformed)",
            ),
        ),
        (
            "mount watermark recovery accepts a root before the acknowledged row",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    recovered_mount_watermark_covers_acknowledged_row(rows, acknowledged, recovered);",
                "    recovered_mount_watermark_covers_acknowledged_row(rows, recovered, acknowledged);",
            ),
        ),
        (
            "retained WAL startup skips projection inspection",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "    let (recovered, _) = crate::native_recovered_store::require_inspection_after_recovery(\n"
                "        recovered, boot_custody, run, inspect,\n    )?;",
                "    let recovered = recovered?;",
            ),
        ),
        (
            "mount bind failure abandons resource cleanup",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(text, "        cleanup(error);", "        let _ = error;"),
        ),
        (
            "FSKit retirement cleanup substitutes the replacement endpoint",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "Ghost((directory, retired@)));",
                "Ghost((directory, replacement@)));",
            ),
        ),
        (
            "FSKit endpoint validation accepts another owner",
            Path("crates/astrid-core/src/fskit_name.rs"),
            lambda text: replace_once(
                text, "if !socket || uid != owner || mode != 0o600", "if !socket || mode != 0o600",
            ).replace("let (socket, uid, mode)", "let (socket, _uid, mode)", 1),
        ),
        (
            "replacement FSKit filename uses the retired UUID",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    let fresh = crate::fskit_name::fskit_durable_filename_bytes(b);",
                "    let fresh = crate::fskit_name::fskit_durable_filename_bytes(a);",
            ),
        ),
    ]
