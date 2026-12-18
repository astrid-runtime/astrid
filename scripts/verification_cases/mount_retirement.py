"""Implementation mutations for mount worker custody and retirement."""

from pathlib import Path

from .common import edit_function, replace_once


def defects():
    return [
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
                "                if let Some(sequence) = accept_mount_watermark_update(next, attempt.deliver) {",
                "                if let Some(sequence) = accept_mount_watermark_update(next, true) {",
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
                "    let watermark = mount_watermark_codec::read_mount_watermark_bytes(&bytes).ok_or(());",
                "    let watermark: Result<(u64, u64), ()> = Ok((namespace, 0));",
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
        (
            "native durable FSKit filename omits the final Base32 digit",
            Path("crates/astrid-core/src/fskit_name.rs"),
            lambda text: replace_once(text, "    while index < 26", "    while index < 25"),
        ),
        (
            "durable FSKit name drops the last five UUID bits",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(text, "    (high, low)", "    (high, 0)"),
        ),
        (
            "native FSKit filename omits its last ASCII symbol",
            Path("crates/astrid-core/src/fskit_name.rs"),
            lambda text: replace_once(text, "    while index < 22", "    while index < 21"),
        ),
        (
            "native FSKit encoder discards the final UUID index",
            Path("crates/astrid-core/src/fskit_name.rs"),
            lambda text: replace_once(
                text, "        let out = ((id & 3) << 4) as u8;",
                "        let out = 0;",
            ),
        ),
        (
            "FSKit callback name drops the UUID suffix",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(text, "    (first, last)", "    (first, 0)"),
        ),
        (
            "mount endpoint resolution substitutes a different UUID",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text, "    let endpoint = resolve(provider, id)?;",
                "    let endpoint = resolve(provider, 0)?;",
            ),
        ),
        (
            "recovered mount issue would publish the retired UUID",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    publish_mount_without_reviving_retired_id(live, retired, issued, allocation, pending)",
                "    publish_mount_without_reviving_retired_id(live, retired, retired, allocation, pending)",
            ),
        ),
        (
            "native mount issue substitutes an unreserved ID",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(text, "    admit(store, id)", "    admit(store, 0)"),
        ),
        (
            "mount watermark does not compare the observed namespace",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text, "    if observed.namespace != requested_namespace || requested_namespace >= (1u64 << 58) {",
                "    if requested_namespace >= (1u64 << 58) {",
            ),
        ),
        (
            "native boot ignores a failed projection inspection",
            Path("crates/astrid-kernel/src/native_boot/recovered_store.rs"),
            lambda text: replace_once(
                text, "    inspect(&custody, run)?;", "    let _ = inspect(&custody, run);",
            ),
        ),
        (
            "mount listener accepts a reservation for a different resource",
            Path("verification/hosted_lease_model.rs"),
            lambda text: replace_once(
                text, "    if claimed != resource { return Err(mismatched); }",
                "    let _ = mismatched;",
            ),
        ),
        (
            "mount generation discards its store namespace",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    Ok(Some((next, mount_namespaced_uuid(next, namespace))))",
                "    Ok(Some((next, mount_namespaced_uuid(next, 0))))",
            ),
        ),
        (
            "native mount UUID drops the upper sequence bits",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: edit_function(
                text,
                "mount_sequence_uuid",
                "    encoded\n",
                "    encoded & !(3u128 << 64)\n",
            ),
        ),
        (
            "mount generation releases an ID after a rejected watermark update",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    if !commit(watermark, next)? { return Ok(None); }",
                "    let _ = commit(watermark, next)?;",
            ),
        ),
        (
            "mount publication revives a retired ID",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text, "        let _ = live.insert(issued, allocation);", "        let _ = live.insert(retired, allocation);",
            ),
        ),
        (
            "named volume mount sync accepts an unpublished backing",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "identity(prepared) == stable.original.identity && named(identity(prepared))",
                "identity(prepared) == stable.original.identity",
            ),
        ),
        (
            "mount sync recovery loses the original backing identity",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "            &&& stable.original.identity == backing as int\n",
                "",
            ),
        ),
        (
            "first native mount sync substitutes the request key after boot",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "                &table, &retired_id, lookup, authorize,",
                "                &table, &0, lookup, authorize,",
            ),
        ),
        (
            "cold mount ingress ignores a failed retained launch inspection",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "ensures result == inspected { inspected },",
                "ensures result == Ok(()) { Ok(()) },",
            ),
        ),
        (
            "intervening mount publication reuses the retired ID before first sync",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "            live, retired, retired_sequence, recovered, next, issued, allocation, pending,",
                "            live, retired, retired_sequence, recovered, next, retired, allocation, pending,",
            ),
        ),
        (
            "native mount ingress starts with a different listener",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text, "    let task = start(kernel, endpoint);", "    let task = start(kernel, 0);",
            ),
        ),
        (
            "native mount ingress reads the listener without claiming it",
            Path("crates/astrid-kernel/src/native_listener_claim.rs"),
            lambda text: replace_once(
                text, "    if claim() { read() } else { None }", "    read()",
            ),
        ),
        (
            "WAL-recovered mount boot opens ingress with unchecked tables",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "    let tables = crate::storage_lease_requester::confirm_fresh_tables(\n"
                "        pending, live,\n"
                "        |_: &u64| -> (empty: bool) ensures empty == pending_empty { pending_empty },\n"
                "        |_: &u64| -> (empty: bool) ensures empty == live_empty { live_empty },\n"
                "    ).ok_or(tables_error)?;",
                "    let tables = (pending, live);",
            ),
        ),
        (
            "mount boot publishes recovered state before checkpointing its WAL",
            Path("crates/astrid-storage/src/engine/durable/recovery_barrier.rs"),
            lambda text: replace_once(
                text,
                "        Some(writer) => Ok((state, Some(checkpoint(writer)?))),",
                "        Some(writer) => Ok((state, Some(writer))),",
            ),
        ),
        (
            "direct mount sync skips the root journal barrier",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(text, "    let roots_result = roots();", "    let roots_result = Ok(());"),
        ),
        (
            "volume-backed mount sync skips the selected container barrier",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "        Some(selected) => sync(selected),",
                "        Some(_selected) => Ok(()),",
            ),
        ),
        (
            "direct mount sync accepts an unrelated root journal",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "    if arena_matches && roots_match && representations_match { Ok(()) } else { Err(mismatch) }",
                "    if arena_matches && representations_match { Ok(()) } else { Err(mismatch) }",
            ),
        ),
        (
            "direct mount sync accepts unrelated representation files",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "    if arena_matches && roots_match && representations_match { Ok(()) } else { Err(mismatch) }",
                "    if arena_matches && roots_match { Ok(()) } else { Err(mismatch) }",
            ),
        ),
        (
            "WAL-enabled mount sync accepts an unrelated writer backing",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "    if matches { Ok(()) } else { Err(mismatch) }",
                "    Ok(())",
            ),
        ),
        (
            "sync revocation acknowledges a different allocation",
            Path("verification/hosted_sync_drain_trace.rs"),
            lambda text: replace_once(
                text,
                "        id, lease, listener, exit, current, drain_error, replaced, cleanup, removed, removal_error,",
                "        id, listener, listener, exit, current, drain_error, replaced, cleanup, removed, removal_error,",
            ),
        ),
        (
            "dropping the sync waiter releases a worker permit",
            Path("verification/hosted_sync_drain_trace.rs"),
            lambda text: replace_once(
                text,
                "            DrainStep::WaiterDrop => {},",
                "            DrainStep::WaiterDrop => { let _ = gate.release_for_drain(); },",
            ),
        ),
        (
            "pre-handoff mount sync cancellation leaks callback admission",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "    assert(before_cancellation.is_none());\n"
                "    let released = state.release_and_notify(notify);",
                "    assert(before_cancellation.is_none());\n"
                "    let released = Some(());",
            ),
        ),
        (
            "mount sync drain disregards an index checkpoint failure",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "                                { checkpoint },",
                "                                { Ok(()) },",
            ),
        ),
        (
            "mount sync drain completes a different allocation",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "                selected.0, &selected.1, selected.2, selected.3,",
                "                selected.0, &selected.0, selected.2, selected.3,",
            ),
        ),
        (
            "mount sync accepts a replacement in the forward requester binding",
            Path("crates/astrid-storage/src/principal_directory/binding.rs"),
            lambda text: replace_once(
                text,
                "        (Some(uid),Some(observed)) if U::eq(&uid,observed)=>{",
                "        (Some(uid),Some(_))=>{",
            ),
        ),
        (
            "mount sync audit drops the admitted UID",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "    let audit_uid = crate::audit_principal_uid::UidAttribution::Pinned(captured).resolve(observe_alias);",
                "    let audit_uid = crate::audit_principal_uid::UidAttribution::Pinned(None).resolve(observe_alias);",
            ),
        ),
        (
            "mount sync receipt drops its captured audit identity",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "    (audit_uid, receipt)",
                "    (None, receipt)",
            ),
        ),
        (
            "mount sync substitutes the public ID for the selected allocation",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "                id, lease, target, backing, lock, guard, live, *callback,",
                "                id, id, target, backing, lock, guard, live, *callback,",
            ),
        ),
        (
            "mount sync selects against an unrelated requester alias",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "        aliases, principals, alias, expected,",
                "        aliases, principals, &0, expected,",
            ),
        ),
        (
            "boot starts mount ingress without confirming fresh tables",
            Path("verification/hosted_arena_scan.rs"),
            lambda text: replace_once(
                text,
                "    let tables = crate::storage_lease_requester::confirm_fresh_tables(\n"
                "        pending, live, pending_empty, live_empty,\n"
                "    )?;",
                "    let tables = (pending, live);",
            ),
        ),
        (
            "mount boot omits ingress start on the installed kernel",
            Path("verification/hosted_arena_scan.rs"),
            lambda text: replace_once(
                text,
                "    crate::recovery_barrier::install_before_ready(recovery, install, start)",
                "    Ok(install(recovery?))",
            ),
        ),
        (
            "paired recovery skips boot inspection",
            Path("verification/hosted_arena_scan.rs"),
            lambda text: replace_once(
                text,
                "    inspect_reopened_volume(Some(volume),(),custody,run,inspect).ok()",
                "    Some((volume,custody))",
            ),
        ),
        (
            "mount recovery accepts an arena from a different container",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "        arena.target().0 == container, old(journal_region).target().0 == container,",
                "        old(journal_region).target().0 == container,",
            ),
        ),
        (
            "mount recovery interchanges the arena and journal regions",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "let opened = crate::recovery_barrier::open_recovery_regions(volume, open_arena, open_journal);",
                "let opened = crate::recovery_barrier::open_recovery_regions(volume, open_journal, open_arena);",
            ),
        ),
        (
            "native mount recovery projects journal roots without validating their closure",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "    let known = crate::journal_closure::validate(history, preload).ok()?;",
                "    let known = std::collections::BTreeSet::new();",
            ),
        ),
        (
            "native startup substitutes an unrelated arena",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "        Ok(arena) => recover_roots(arena),",
                "        Ok(_) => recover_roots(0),",
            ),
        ),
        (
            "mount recovery publishes the arena after an index replacement error",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "        |_: &u64| -> (out: Result<(), u8>) ensures out == published { published },",
                "        |_: &u64| -> (out: Result<(), u8>) ensures out == Ok(()) { Ok(()) },",
            ),
        ),
        (
            "native mount sync pending write advances the frame cursor",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        Ok(None) => Ok(None),",
                "        Ok(None) => Ok(Some(frame.record_write(1))),",
            ),
        ),
        (
            "native mount sync flush ignores unwritten frame bytes",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "    if frame.next_write().is_some() || !scope_live {",
                "    if !scope_live {",
            ),
        ),
        (
            "native frame discards a nonempty offered segment",
            Path("crates/astrid-uplink/src/frame_segments.rs"),
            lambda text: replace_once(
                text,
                "if bytes.is_empty() { None } else { Some(bytes) }",
                "if bytes.is_empty() { None } else { None }",
            ),
        ),
        (
            "native mount sync write poll ignores device retirement",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "        if device_live { claimed } else { None }",
                "        claimed",
            ),
        ),
        (
            "native mount sync receipt ignores the captured request owner",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "    if !crate::native_recipient::management_owner(owner, socket_owner)\n"
                "        || !crate::native_recipient::admits(",
                "    if !crate::native_recipient::admits(",
            ),
        ),
        (
            "gateway remaps the successful mount sync receipt to another ID",
            Path("verification/hosted_gateway_admin_reply.rs"),
            lambda text: replace_once(
                text,
                "            (actual_id, receipt),",
                "            (actual_id, receipt.wrapping_add(1)),",
            ),
        ),
        (
            "administrative sync acknowledges without the index checkpoint",
            Path("crates/astrid-storage/src/engine/durable/lifecycle/flush.rs"),
            lambda text: replace_once(
                text,
                "            let out = checkpoint(flushed);",
                "            let out = Ok(());",
            ),
        ),
        (
            "fresh mount publication does not preserve retired key absence",
            Path("verification/hosted_mount_admission.rs"),
            lambda text: replace_once(
                text,
                "publish_mount_keys(mounts,published.drop_last()).insert(key,mount)",
                "publish_mount_keys(mounts,published.drop_last()).insert(0,mount)",
            ),
        ),
        (
            "mount reclaim handoff omits proof that interrupted recovery can resume",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "    if recovered.is_ok() {\n        proof {\n"
                "            hosted_reclaim_crash::recover_journal_after_restarts(\n"
                "                cut, trace, selected, stable, reopened, decode, roots, objects, certifies,\n"
                "            );\n",
                "    if recovered.is_ok() {\n        proof {\n",
            ),
        ),
        (
            "mount recovery can inspect prior launches but skip fresh authority",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "        Some(result) => Some((boot, result)),",
                "        Some(_) => None,",
            ),
        ),
        (
            "mount management lookup skips the kernel table observation",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "        { lookup(table, key) },",
                "        { None },",
            ),
        ),
        (
            "mount first lookup loses the confirmed table handoff",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "&& confirm_fresh_tables.ensures((pending,live,pending_empty,live_empty),out),",
                "&& true,",
            ),
            Path("verification/hosted_lease_model.rs"),
        ),
        (
            "mount startup returns fresh tables without checking their emptiness",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "let out=confirm_fresh_tables(pending,live,pending_empty,live_empty);",
                "let out=Some((pending,live));",
            ),
        ),
        (
            "mount retirement ignores the registry slot observation",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "let receipt=cleanup_and_acknowledge(id,lease,observation,replaced,cleanup,remove);",
                "let receipt=cleanup_and_acknowledge(id,lease,RegistryObservation::Absent,replaced,cleanup,remove);",
            ),
        ),
        (
            "mount receipt observes a different registry key",
            Path("verification/hosted_runtime_work.rs"),
            lambda text: replace_once(
                text,
                "observe_cleanup_and_acknowledge(confirmed, &retired,",
                "observe_cleanup_and_acknowledge(confirmed.wrapping_add(1), &retired,",
            ),
        ),
        (
            "mount drain disregards the observed listener identity",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "acknowledge_listener_drain(same_lease,endpoint_matches,subject,drain)",
                "acknowledge_listener_drain(true,endpoint_matches,subject,drain)",
            ),
        ),
        (
            "mount listener exit evidence accepts an ordinary channel value",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "Some(Self { lease: observe_listener_exit(lease, observation)? })",
                "Some(Self { lease })",
            ),
        ),
        (
            "mount scheduling loses the queued pair provenance",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "        ensures exists|work: Self| work.binding() == (payload, callback)\n            && #[trigger] spawn.ensures((work,), handle),",
                "        ensures true,",
            ),
            Path("verification/hosted_runtime_work.rs"),
        ),
        (
            "mount revoke hands off a lease before sealing it",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "        seal(&lease);", "        let _ = seal;"),
        ),
        (
            "mount revoke accepts an inconsistent reverse requester binding",
            Path("crates/astrid-storage/src/principal_directory/binding.rs"),
            lambda text: replace_once(
                text,
                "            if !A::eq(owner,alias) { return None; }",
                "            let _ = owner;",
            ),
        ),
        (
            "mount revoke ignores the captured requester binding",
            Path("verification/hosted_mount_retirement_receipts.rs"),
            lambda text: replace_once(
                text,
                "    if !crate::principal_binding::matches_pair(alias,pinned,forward,reverse) {",
                "    if !cross_owner && !crate::principal_binding::matches_pair(alias,pinned,forward,reverse) {",
            ),
        ),
        (
            "Projection cleanup releases its permit before dropping kernel custody",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "    if !finished {\n        record(&owner);\n    }\n    drop_owner(owner);\n    release(permit);",
                "    if !finished {\n        record(&owner);\n    }\n    release(permit);\n    drop_owner(owner);",
            ),
        ),
        (
            "Projection cleanup interruption can be reported as success",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "    if interrupted { Err(error()) } else { Ok(()) }",
                                      "    if false { Err(error()) } else { Ok(()) }"),
        ),
    ]
