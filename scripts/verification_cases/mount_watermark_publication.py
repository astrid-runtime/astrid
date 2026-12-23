"""Mutations for mount watermark publication, point reads and leaf rebuild."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "checkpoint slot comparison skips its final decoded batch",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "        same_batch_slot(chain_slots(ap),chain_slots(bp),a.last(),b.last(),key,a.last().mutations@.len());\n",
                "",
            ),
        ),
        (
            "System checkpoint fold drops the collected watermark slot",
            Path("verification/hosted_mount_startup_watermark.rs"),
            lambda text: replace_once(
                text,
                "        crate::checkpoint_fold::apply_slot(entries,key,slot);",
                "        crate::checkpoint_fold::apply_slot(entries,key,None);",
            ),
        ),
        (
            "mount startup substitutes the acknowledged floor for its selected System row",
            Path("verification/hosted_mount_startup_watermark.rs"),
            lambda text: replace_once(
                text,
                "    Ok(observed)\n}",
                "    Ok((observed.0,(observed.1.0,minimum)))\n}",
            ),
        ),
        (
            "mount worker loses a durable reservation when delivery is cancelled",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    if worker_commits(before, attempt) {",
                "    if worker_commits(before, attempt) && attempt.deliver {",
            ),
        ),
        (
            "fresh mount authority can substitute the recovered watermark",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "        Ok((pending, live)) => Ok((pending, live, watermark)),\n        Err(error) => Err(error),",
                "        Ok((pending, live)) => out,\n        Err(error) => Err(error),",
            ),
            Path("verification/hosted_mount_boot_recovery.rs"),
        ),
        (
            "mount allocation and recovery select a different watermark key",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                'pub(crate) const MOUNT_WATERMARK_KEY: [u8; 11] = *b"sequence-v1";',
                'pub(crate) const MOUNT_WATERMARK_KEY: [u8; 11] = *b"sequence-v2";',
            ),
        ),
        (
            "mount watermark acknowledges an uncommitted successor",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "        accept_mount_watermark(self.namespace, self.sequence, committed)",
                "        accept_mount_watermark(self.namespace, self.sequence, true)",
            ),
        ),
        (
            "mount allocator loses the last observed floor on CAS retry",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "            Err(Some(retry)) => floor = retry,",
                "            Err(Some(_retry)) => floor = boot,",
            ),
        ),
        (
            "mount checkpoint recovery uses an arena payload with the wrong offset",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    image.subrange(start, start + loc.payload_len)\n}",
                "    image.subrange(start + 1, start + loc.payload_len + 1)\n}",
            ),
        ),
        (
            "mount restart accepts a route that ends at a neighboring leaf",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    ensures a == b,\n{\n    hide(layout::page_row_start);",
                "    ensures a == b + 1,\n{\n    hide(layout::page_row_start);",
            ),
        ),
        (
            "mount restart admits a sequence without the recovered watermark floor",
            Path("verification/hosted_checkpoint_cold_retirement.rs"),
            lambda text: replace_once(
                text,
                "    let (recovered_namespace, sequence) = match watermark {",
                "    let (recovered_namespace, _sequence) = match watermark {",
            ).replace(
                "    proof {\n        let row = choose|i: int| 0 <= i < source.len()",
                "    let sequence = retired_sequence.saturating_sub(1);\n"
                "    proof {\n        let row = choose|i: int| 0 <= i < source.len()",
            ),
        ),
        (
            "cold watermark reader trusts a terminal leaf without reconciling the trace",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "    requires descent::id(terminal.1) == leaf,",
                "    requires true,",
            ),
        ),
        (
            "cold leaf decoding can advance past an unrelated spill reference",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    ensures a_end == b_end, crate::checkpoint_cache::slot(a) == crate::checkpoint_cache::slot(b),",
                "    ensures a_end.1 == b_end.1 + 1, crate::checkpoint_cache::slot(a) == crate::checkpoint_cache::slot(b),",
            ),
        ),
        (
            "checkpoint point search assumes equal lengths imply equal lower bounds",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    requires a.len() == b.len(), writer::child_images(a) == writer::child_images(b), 0 <= lo <= hi <= a.len(),",
                "    requires a.len() == b.len(), 0 <= lo <= hi <= a.len(),",
            ),
        ),
        (
            "watermark trace accepts a different terminal object",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    requires crate::checkpoint_descent::id(terminal.1) == expected,",
                "    requires true,",
            ),
        ),
        (
            "watermark binary search returns the child beyond the checked fence",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    ensures crate::checkpoint_descent::routes(children, crate::hosted_mount_generation::mount_watermark_address(), at),",
                "    ensures crate::checkpoint_descent::routes(children, crate::hosted_mount_generation::mount_watermark_address(), at + 1),",
            ),
        ),
        (
            "watermark descent substitutes a neighboring parent",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    let result = prior.push(parent);",
                "    let result = prior.push(parent + 1);",
            ),
        ),
        (
            "cold watermark routing assigns the next subtree boundary to its predecessor",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "            &&& row < layout::page_row_start(lower, (flat + 1) as nat)",
                "            &&& row <= layout::page_row_start(lower, (flat + 1) as nat)",
            ),
        ),
        (
            "cold watermark lookup permits a rebuilt leaf with unrelated record contents",
            Path("verification/hosted_checkpoint_cold_slot.rs"),
            lambda text: replace_once(
                text,
                "        recovered.records@[id].same_contents(&built),",
                "        recovered.records@[id].contents().2.len() == built.contents().2.len(),",
            ),
        ),
        (
            "cold checkpoint substitutes the latest delta for its base projection",
            Path("verification/hosted_checkpoint_compaction.rs"),
            lambda text: replace_once(
                text,
                "    (id, totals)\n",
                "    (head, totals)\n",
            ),
        ),
        (
            "cold checkpoint closure admits an unrelated root",
            Path("verification/hosted_checkpoint_recovered_closure.rs"),
            lambda text: replace_once(
                text,
                "    ensures recovered.records@.contains_key(root), index.contains_key(root),",
                "    ensures recovered.records@.contains_key(root) && root == component, index.contains_key(root),",
            ),
        ),
        (
            "checkpoint preload selects a shifted indexed payload",
            Path("verification/hosted_journal_history.rs"),
            lambda text: replace_once(
                text,
                "            image.subrange(row.1.offset as int + 52, row.1.offset as int + 52 + row.1.payload_len),",
                "            image.subrange(row.1.offset as int + 53, row.1.offset as int + 53 + row.1.payload_len),",
            ),
        ),
        (
            "native restart substitutes a fixed bus for the recovered kernel bus",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "            ensures bus == kernel.0.0 { kernel.0.0 },",
                "            ensures bus == kernel.0.0 { crate::RootState { commit: kernel.0.0.commit, generation: crate::root_state::RootGeneration::new(0) } },",
            ),
        ),
        (
            "mount restart uses the pre-lag subscriber cursor",
            Path("verification/hosted_mount_ingress_cursor.rs"),
            lambda text: replace_once(
                text,
                "\n    else if distance > capacity { Some(tail.wrapping_sub(capacity)) }",
                "\n    else if distance > capacity { Some(cursor) }",
            ),
        ),
        (
            "mount restart preserves the client sequence instead of stamping the bus sequence",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "            crate::bus_publication::stamp_sequence(&mut sequence, allocated_sequence);",
                "",
            ),
        ),
        (
            "mount restart dispatches an envelope without a delivery observation",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "                { if delivered { Some(event) } else { None } },",
                "                { Some(event) },",
            ),
        ),
        (
            "mount restart admits an event the bus subscription skipped",
            Path("crates/astrid-events/src/bus/publication.rs"),
            lambda text: replace_once(
                text,
                "    if matches(&event) { Some(event) } else { None }",
                "    Some(event)",
            ),
        ),
        (
            "mount requester capture drops the signed transport UID",
            Path("crates/astrid-kernel/src/kernel_router/caller_uid.rs"),
            lambda text: replace_once(
                text,
                "        Some(uid) => Some(uid),",
                "        Some(_) => None,",
            ),
        ),
        (
            "mount restart discards the authenticated requester stamp",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "                    { *session },",
                "                    { (None, session.1) },",
            ),
        ),
        (
            "mount restart ignores the delivered sync topic",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "                topic, expected_topic, (observed_sequence, (requester, stamp, requested)),",
                "                expected_topic, expected_topic, (observed_sequence, (requester, stamp, requested)),",
            ),
        ),
        (
            "mount sync treats a read grant as cross-owner write authority",
            Path("crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"),
            lambda text: replace_once(
                text,
                "    Some((uid, mount_id, grants.allows_cross_owner(true)))",
                "    Some((uid, mount_id, grants.allows_cross_owner(false)))",
            ),
        ),
        (
            "mount restart sync discards the missing lease denial",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "    let lease = require_live_entry(selected, missing, stale, live)?;",
                "    if matches!(selected, Ok(None)) { return Err(stale); }\n"
                "    let lease = require_live_entry(selected, missing, stale, live)?;",
            ),
        ),
        (
            "preloaded checkpoint payload has an unchecked format tag",
            Path("verification/hosted_journal_history.rs"),
            lambda text: replace_once(
                text,
                "    &&& crate::verified_record::tag(body,0,scheme)\n",
                "",
            ),
        ),
        (
            "cached checkpoint read drops the final byte of the object encoding",
            Path("verification/hosted_checkpoint_recovered_payload.rs"),
            lambda text: replace_once(
                text,
                "        &&& bytes@ == crate::recovered_record::encoding(format.scheme, id, r)",
                "        &&& bytes@.drop_last() == crate::recovered_record::encoding(format.scheme, id, r)",
            ),
        ),
        (
            "mount restart omits the authenticated preload payload proof",
            Path("verification/hosted_checkpoint_cold_retirement.rs"),
            lambda text: replace_once(
                text,
                "        crate::hosted_checkpoint_recovered_closure::checkpoint_payloads_from_preload(\n"
                "            levels, recovered, built, image, index, scheme, identify,\n"
                "        );\n",
                "",
            ),
        ),
        (
            "scanned checkpoint payload starts one byte after the frame header",
            Path("verification/hosted_arena_scan.rs"),
            lambda text: replace_once(
                text,
                "        image.subrange(map[key].offset as int + 52, map[key].offset as int + 52 + map[key].payload_len)",
                "        image.subrange(map[key].offset as int + 53, map[key].offset as int + 52 + map[key].payload_len)",
            ),
        ),
        (
            "checkpoint recovered record can substitute different reference bytes",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "        source[at].fields() == target[at].fields(),",
                "        source[at].fields().0.len() == target[at].fields().0.len(),",
            ),
        ),
        (
            "decoded checkpoint branch claims one more entry than its children",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "            branch.totals.entries as nat == crate::checkpoint_summary::counts(",
                "            branch.totals.entries as nat + 1 == crate::checkpoint_summary::counts(",
            ),
        ),
        (
            "checkpoint layout claims an extra row after lifting the leaf inventory",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "        page_row_start(levels[depth], levels[depth].len()) == rows.len(),\n    decreases depth,",
                "        page_row_start(levels[depth], levels[depth].len()) == rows.len() + 1,\n    decreases depth,",
            ),
        ),
        (
            "checkpoint leaf certificate skips the first row of a rebuilt page",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "        assert(combined[start] == leaf[0]);",
                "        assert(combined[start] == leaf[1]);",
            ),
        ),
        (
            "checkpoint branch inherits the second child's lower key",
            Path("verification/hosted_watermark_leaf_rebuild.rs"),
            lambda text: replace_once(
                text,
                "    assert(page.node.lower() == page.node->Branch_0.children@[0].lower_bound@);",
                "    assert(page.node.lower() == page.node->Branch_0.children@[1].lower_bound@);",
            ),
        ),
        (
            "WAL mount receipt uses a peer submission's descriptor",
            Path("verification/hosted_wal_prepared_batch.rs"),
            lambda text: replace_once(
                text,
                "    let row = entries.remove(index);",
                "    let row = entries.remove(0);",
            ),
        ),
        (
            "WAL mount receipt slot accepts a rejected peer notification",
            Path("verification/hosted_wal_prepared_batch.rs"),
            lambda text: replace_once(
                text,
                "        if receipt == self.target {",
                "        if true {",
            ),
        ),
        (
            "WAL mount batch discards the submitted notifications",
            Path("verification/hosted_wal_prepared_batch.rs"),
            lambda text: replace_once(
                text,
                "    crate::group_receipt::deliver(&mut sink, batch);",
                "    crate::group_receipt::deliver(&mut sink, Vec::new());",
            ),
        ),
        (
            "WAL mount watermark reports success after receipt delivery is lost",
            Path("verification/hosted_wal_prepared_batch.rs"),
            lambda text: replace_once(
                text,
                "    if delivered {\n        batch.push((target, Ok(ack)));",
                "    if true {\n        batch.push((target, Ok(ack)));",
            ),
        ),
        (
            "memo publication discards the selected owner projection",
            Path("crates/astrid-storage/src/kv/tree/memo_projection.rs"),
            lambda text: replace_once(
                text,
                "    map.insert(owner,projection)\n",
                "    None\n",
            ),
        ),
        (
            "a captured point header retains a certificate for another tree",
            Path("crates/astrid-storage/src/kv/tree/memo_projection.rs"),
            lambda text: replace_once(
                text,
                "boundary: super::related_selection::checkpoint_certificate(self.tree, self.boundary, root),",
                "boundary: self.boundary,",
            ),
        ),
        (
            "synced WAL root replay validates a different closure",
            Path("verification/hosted_wal_mount_restart.rs"),
            lambda text: replace_once(
                text,
                "crate::closure_walk::closed(replacement.commit, Set::empty(),\n                crate::closure_load::Preload(records).edges(), evidence@.2)",
                "crate::closure_walk::closed(prior.commit, Set::empty(),\n                crate::closure_load::Preload(records).edges(), evidence@.2)",
            ),
        ),
        (
            "synced WAL root replay folds a different owner",
            Path("verification/hosted_wal_mount_restart.rs"),
            lambda text: replace_once(
                text,
                "        { Some(system) },\n        |_: &u64| -> (out: Vec<u8>)",
                "        { Some(system.wrapping_add(1)) },\n        |_: &u64| -> (out: Vec<u8>)",
            ),
        ),
        (
            "synced WAL replay ignores the recorded Commit offset",
            Path("verification/hosted_wal_batch_writer.rs"),
            lambda text: replace_once(
                text,
                "    if observed_commit as u64 != commit_at { return None; }",
                "    if observed_commit as u64 == u64::MAX { return None; }",
            ),
        ),
        (
            "WAL mount admission disregards a newer pending owner root",
            Path("verification/hosted_wal_prepared_batch.rs"),
            lambda text: replace_once(
                text,
                "admit_current(pending, writer, &system, Some(previous)).1",
                "admit_current(writer, writer, &system, Some(previous)).1",
            ),
        ),
        (
            "WAL mount writer advances despite a watermark comparison miss",
            Path("verification/hosted_wal_prepared_batch.rs"),
            lambda text: replace_once(
                text,
                "    if current != Some((namespace, sequence)) { return Ok(None); }",
                "    if false { return Ok(None); }",
            ),
        ),
        (
            "mount watermark reports a reservation on a comparison miss",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "    if !matched { return Ok(None); }",
                "    if !matched { return Ok(Some(next)); }",
            ),
        ),
        (
            "mount allocator treats an unconfirmed CAS as reserved",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "    let reserved = planned.finish(result.is_some());",
                "    let reserved = planned.finish(true);",
            ),
        ),
        (
            "watermark CAS validates the expected root in place of the delivered root",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "    let returned = ack.outcome().root();",
                "    let returned = expected;",
            ),
        ),
        (
            "watermark CAS reports success without the caller receiving the durable acknowledgement",
            Path("verification/hosted_kv_root_publication.rs"),
            lambda text: replace_once(
                text,
                "        { Ok(accepted == Some(next)) },",
                "        { Ok(true) },",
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
                "    Ok((result?,successor))\n}\n\npub(super) open spec fn contains_native_watermark",
                "    if let Ok(None) = result { return Ok((Some(false),None)); }\n"
                "    Ok((result?,successor))\n}\n\npub(super) open spec fn contains_native_watermark",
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
            "mount credential frame declares an unrelated body length",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "let prefix = crate::native_frame_segments::body_prefix(body)?;",
                "let prefix = crate::native_frame_segments::body_prefix(&[])?;",
            ),
        ),
        (
            "mount credential flush ignores device retirement",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "{ poll_native_retirement_socket(scope_live, retired, flush) }",
                "{ poll_native_retirement_socket(scope_live, false, flush) }",
            ),
        ),
        (
            "mount issuance reply ignores the captured connection",
            Path("verification/hosted_broker_reply.rs"),
            lambda text: replace_once(
                text,
                "management_owner(captured_owner, socket_owner)",
                "management_owner(Some(socket_owner), socket_owner)",
            ),
        ),
        (
            "mount rollback removes files after directory preparation fails",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "    if prepare(root) {\n        let manifest = remove_manifest(root);",
                "    if !prepare(root) {\n        let manifest = remove_manifest(root);",
            ),
        ),
        (
            "retired mount rollback cleans a different resource root",
            Path("verification/hosted_mount_publication.rs"),
            lambda text: replace_once(
                text,
                "close_before_release(refused, (root, endpoint), close, cleanup);",
                "close_before_release(refused, (root ^ 1, endpoint), close, cleanup);",
            ),
        ),
        (
            "mount publication ignores the pending requester match",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "let matches = publication_matches_scope(same_mount, same_registry, requester_matches);",
                "let matches = publication_matches_scope(same_mount, same_registry, true);",
            ),
        ),
        (
            "mount installation substitutes the prepared ID for the durably reserved ID",
            Path("verification/hosted_mount_publication.rs"),
            lambda text: replace_once(
                text,
                "        pending, reserved, prepared, same_registry, listener,",
                "        pending, prepared, prepared, same_registry, listener,",
            ),
        ),
        (
            "mount publication returns a manifest without installing its prepared listener",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "    let installation = install(listener);",
                "    let installation = Ok(());",
            ),
        ),
        (
            "mount registry history admits a publication at the recovered watermark",
            Path("verification/hosted_mount_registry_history.rs"),
            lambda text: replace_once(
                text,
                """                    || ((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62)) > recovered as u128),
            MountRegistryChange::RemoveObserved(..) => true,
        },
    ensures !mount_registry_after(initial, changes).contains_key(retired),""",
                """                    || ((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62)) >= recovered as u128),
            MountRegistryChange::RemoveObserved(..) => true,
        },
    ensures !mount_registry_after(initial, changes).contains_key(retired),""",
            ),
        ),
        (
            "mount retirement looks up a different published key",
            Path("verification/hosted_mount_reply_delivery.rs"),
            lambda text: replace_once(
                text,
                "        table, &retired, get, copy_lease, authorize,",
                "        table, &(retired ^ 1), get, copy_lease, authorize,",
            ),
        ),
        (
            "mount retirement confirms absence despite a present entry",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "    if is_absent(id) { Ok(()) } else { Err(present()) }",
                "    if is_absent(id) { Ok(()) } else { Ok(()) }",
            ),
        ),
        (
            "mount retirement reads a different key after removal",
            Path("verification/hosted_mount_retirement_receipts.rs"),
            lambda text: replace_once(
                text,
                "            let observed = read_after(live, locked, actual);",
                "            let observed = read_after(live, locked, &(*actual ^ 1));",
            ),
        ),
        (
            "mount resource reservation ignores a parent confirmation failure",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "    ensure_parent(parent)?;\n    create(resource)",
                "    let _ = ensure_parent(parent);\n    create(resource)",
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
            Path("verification/hosted_checkpoint_cold_retirement.rs"),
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
    ]
