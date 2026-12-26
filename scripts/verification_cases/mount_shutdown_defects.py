"""Mutation checks for mount shutdown, retirement receipts and cold lookup."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "two failing shutdown producers report only the mount error",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "        (Err(first), Err(second)) => Err(both(first, second)),\n",
                "        (Err(first), Err(_)) => Err(first),\n",
            ),
        ),
        (
            "shutdown drops a mount cleanup failure",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "        failures.push(error);\n", ""),
        ),
        (
            "mount shutdown selects the snapshot before lifecycle drains",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "    let Some(drained) = lifecycle.observe_drain() else { return None; };\n    let select =",
                "    let Some(drained) = lifecycle.observe_drain() else {\n        return Some(crate::mount_shutdown::select_and_seal(kernel, snapshot, seal).into_leases());\n    };\n    let select =",
            ),
        ),
        (
            "mount shutdown accepts an unrelated shard count",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "        table_count == mount_shard_count(mount_shards_at(\n"
                "            mount_snapshot_at(initial, published, commits, first), shard_count, shard_of)),",
                "",
            ),
        ),
        (
            "retained point reader probes an unrelated cached object",
            Path("verification/hosted_recovered_roots.rs"),
            lambda text: replace_once(
                text,
                "        let result = crate::read_admission::probe_object(observed,closed(),p,object,recover,cache)?;",
                "        let result = crate::read_admission::probe_object(observed,closed(),p,crate::ObjectId::new([0;32]),recover,cache)?;",
            ),
        ),
        (
            "ordinary recursive read drops the existing output prefix",
            Path("verification/hosted_chunk_range_append.rs"),
            lambda text: replace_once(
                text,
                "    let ordinary = append_sourced_range_observed(node,initial,version,limits,range,read,observe,source);",
                "    let ordinary = append_sourced_range_observed(node,Vec::new(),version,limits,range,read,observe,source);",
            ),
        ),
        (
            "certified range release replaces validated output bytes",
            Path("verification/hosted_neighbor_lookup.rs"),
            lambda text: replace_once(
                text,
                "    (certified,ordinary)",
                "    bytes.clear();\n    (certified,ordinary)",
            ),
        ),
        (
            "certified spill reconstruction changes the declared extent",
            Path("verification/hosted_checkpoint_membership.rs"),
            lambda text: replace_once(
                text,
                "|descriptor: &(crate::ObjectId,u64,bool)| -> (size: u64) ensures size == descriptor.1,\n"
                "            { descriptor.1 },",
                "|_: &(crate::ObjectId,u64,bool)| -> (size: u64) ensures size == 0,\n"
                "            { 0 },",
            ),
        ),
        (
            "empty checkpoint grants file membership",
            Path("crates/astrid-storage/src/kv/tree/validation/membership.rs"),
            lambda text: replace_once(
                text,
                "        if self.root.is_none() {\n            return None;\n        }\n",
                "",
            ),
        ),
        (
            "cold mount restart discards a loaded chunk batch row",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "        rows.push(Some(copy));",
                "        rows.push(None);",
            ),
        ),
        (
            "cold projection ancestor lookup reuses an unrelated record",
            Path("verification/hosted_mount_indexed_header.rs"),
            lambda text: replace_once(
                text,
                "        let record = read_indexed_mount_record(recovered,selected,address,reader,index,format,hash,identify)",
                "        let record = read_indexed_mount_record(recovered,selected,crate::ObjectId::new([0;32]),reader,index,format,hash,identify)",
            ),
        ),
        (
            "cold projection walk starts at an unrelated address",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "    let chain = match crate::delta_chain::walk(owner, component, load) {",
                "    let chain = match crate::delta_chain::walk(owner, crate::ObjectId::new([0; 32]), load) {",
            ),
        ),
        (
            "cold header decoder uses an unrelated projection root label",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "    crate::projection_record::decode(record, version, crate::projection_record::ROOT_LABEL, check)",
                '    crate::projection_record::decode(record, version, b"other", check)',
            ),
        ),
        (
            "persisted composite key accepts an empty namespace",
            Path("crates/astrid-storage/src/kv/tree/composite_validation.rs"),
            lambda text: replace_once(
                text,
                "if at == 0 || at.saturating_add(1) == bytes.len() {",
                "if at.saturating_add(1) == bytes.len() {",
            ),
        ),
        (
            "cold checkpoint measurement returns an unrelated tree",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "Measured { root: tree, totals, boundary: tree, validation: () }",
                "Measured { root: None, totals, boundary: tree, validation: () }",
            ),
        ),
        (
            "cold management panics on a recovered projection replay error",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "        Err(_) => Err(replay_error),",
                '        Err(_) => panic!("lost replay error"),',
            ),
        ),
        (
            "cold management substitutes the checkpoint address in the replayed header",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "    ColdMountHeader { root, component, tree: point.tree, boundary: point.boundary, overlay: point.overlay }",
                "    ColdMountHeader { root, component, tree: Some(component), boundary: point.boundary, overlay: point.overlay }",
            ),
        ),
        (
            "cold management ignores a recovered overlay watermark",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "    let observed = crate::related_selection::read_captured_projection(\n"
                "        header, key, select_overlay, checkpoint,\n"
                "    );",
                "    let observed = checkpoint(header, key);",
            ),
        ),
        (
            "cold checkpoint descent starts at a different root",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "    let (_,slot) = descent::lookup_with_state((),tree,key,read).map_err(|_| ())?;",
                "    let (_,slot) = descent::lookup_with_state((),None,key,read).map_err(|_| ())?;",
            ),
        ),
        (
            "cold management requests an unrelated checkpoint key",
            Path("verification/hosted_mount_cold_header.rs"),
            lambda text: replace_once(
                text,
                "            match read_retained_checkpoint_bytes(recovered, tree, key, version, chunked, validate, chunk, load) {",
                "            match read_retained_checkpoint_bytes(recovered, tree, &[], version, chunked, validate, chunk, load) {",
            ),
        ),
        (
            "cold management replays a component other than the owned KV component",
            Path("verification/hosted_mount_indexed_header.rs"),
            lambda text: replace_once(
                text,
                "    Ok((graph.state_id,component))",
                "    Ok((graph.state_id,root.commit))",
            ),
        ),
        (
            "cold management substitutes a root when recovery has no System root",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    crate::hosted_recovered_roots::sample_cold_root(\n"
                "        roots, &system, Ok::<_, String>(&roots.roots),\n"
                "    )?.ok_or(missing)",
                "    Ok(expected)",
            ),
        ),
        (
            "cold management reads an unrelated recovered watermark key",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                '    let key = crate::encoding::composite(namespace_bytes, key_bytes);\n'
                "    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());",
                '    let key = crate::encoding::composite(namespace_bytes, b"other");\n'
                "    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());",
            ),
        ),
        (
            "mount pending insertion accepts a different registry guard",
            Path("verification/hosted_mount_restart_lookup.rs"),
            lambda text: replace_once(
                text,
                "        (live_registry,live),guard_registry,",
                "        (live_registry,live),live_registry,",
            ),
        ),
        (
            "competing mount issue ignores the pending slot",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "    let admitted = mount_id_available(key, occupied, live);",
                "    let admitted = mount_id_available(key, false, live);",
            ),
        ),
        (
            "mount publication treats an occupied live slot as vacant",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "    if live(id) { Err(candidate) } else { Ok(candidate) }",
                "    if live(id) { Ok(candidate) } else { Ok(candidate) }",
            ),
        ),
        (
            "replacement issue drops without releasing its pending slot",
            Path("verification/hosted_mount_restart_lookup.rs"),
            lambda text: replace_once(
                text,
                "    crate::mount_reservation::release_pending_mount(&mut closed,&id);",
                "",
            ),
        ),
        (
            "restart reservation aborts on the first comparison miss",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "            Err(Some(retry)) => floor = retry,",
                "            Err(Some(_)) => return None,",
            ),
        ),
        (
            "cold management accepts a rooted observation from a different System root",
            Path("verification/hosted_mount_restart_lookup.rs"),
            lambda text: replace_once(
                text,
                "        Some(installed), (root, value), wrong_root,",
                "        root, (root, value), wrong_root,",
            ),
        ),
        (
            "cold management accepts the wrong recovered mount namespace",
            Path("verification/hosted_mount_restart_lookup.rs"),
            lambda text: replace_once(
                text,
                "    if observed_namespace != namespace || observed_sequence != recovered {",
                "    if observed_sequence != recovered {",
            ),
        ),
        (
            "cold management lookup proceeds after failed mount retirement",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    let receipt = crate::mount_shutdown::MountRevocation::from_retirement(retired)?;",
                "    let receipt = crate::mount_shutdown::MountRevocation::from_retirement(Ok::<u128, String>(id))?;",
            ),
        ),
        (
            "mount receipt discards a retirement failure",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "            Err(error) => Err(error),\n        }\n    }\n\n    pub(crate) fn mount_id",
                "            Err(_) => panic!(\"lost retirement failure\"),\n        }\n    }\n\n    pub(crate) fn mount_id",
            ),
        ),
        (
            "shutdown retirement skips an allocation after selecting it",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "        Some(start(lease))",
                "        *index = index.saturating_add(1);\n        Some(start(lease))",
            ),
        ),
        (
            "keyed shutdown sealing drops the selected allocations",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "    let sealed = prepare_retirement(leases, seal);\n    assert forall",
                "    let sealed = prepare_retirement(Vec::new(), seal);\n    assert forall",
            ),
        ),
        (
            "mount shutdown retains a row from outside the guarded observation interval",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "            &&& first <= row_points[i] <= last",
                "",
            ),
        ),
        (
            "mount shutdown combines registry observations across a mutation",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "        mount_snapshot_prefix_stays_fixed(commits, first, last);",
                "",
            ),
        ),
        (
            "mount shutdown accepts rows without passing the observed issuing identity",
            Path("verification/hosted_mount_shutdown.rs"),
            lambda text: replace_once(
                text,
                "collected.retain(key, key, id,",
                "collected.retain(key, key, key,",
            ),
        ),
    ]
