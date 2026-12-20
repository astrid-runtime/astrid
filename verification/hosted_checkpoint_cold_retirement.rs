use super::*;

verus! {

fn checkpoint_after_recovered_overlay<P: Ord, E, K, Load, Check>(
    recovered: &Loaded<P>, system: &P, root: ObjectId, depth: u64, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, check: Check,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
) -> (out: Result<(ObjectId, Ghost<(ObjectId, Seq<Step>, Option<ObjectId>)>), ()>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        Check: Fn(&[u8]) -> Option<K> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        key@ == mount_watermark_address(),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
    ensures out matches Ok((selected, witness)) ==>
        selected == root
        && compaction::recovered_kv_head(recovered, *system, witness@.0)
        && compaction::authenticated_chain(recovered, image, index, scheme, witness@.0,
            Some(selected), depth, version, check,
            crate::checkpoint_fold::chain_slots(witness@.1), witness@.1, witness@.2)
        && !crate::checkpoint_fold::chain_slots(witness@.1).contains_key(key@),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let (head, updates, witness) = compaction::collect_from_recovered_mount_root(
        recovered, system, Some(root), depth, version, scheme, load, check, Ghost(image), Ghost(index),
    )?;
    let address = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    if updates.contains_key(&address) {
        return Err(());
    }
    proof {
        assert(address.deep_view() =~= key@);
        assert(!updates.deep_view().contains_key(address.deep_view()));
    }
    Ok((root, Ghost((head, witness@.0, witness@.1))))
}

/// Carry the checkpoint value from the post-retirement journal and
/// authenticated preload into the first management ingress decision.
fn deny_retired_sync_from_checkpoint<'a, P: Ord, Sink: crate::group_frontier::ResizeWal, S, B, V, E, K, Load, F, Measure, Start, Lookup, Value, MapError, Identify>(
    recovered: &Loaded<P>, sink: &Sink, system: &'a P, root: ObjectId, depth: u64, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, validate: F,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
    Ghost(identify): Ghost<Identify>,
    Ghost(journal): Ghost<Seq<u8>>, Ghost(folded): Ghost<Map<P, crate::RootState>>, Ghost(prior_resizes): Ghost<nat>,
    Ghost(source): Ghost<Seq<Row>>, Ghost(levels): Ghost<Seq<Seq<descent::Loaded>>>,
    Ghost(built): Ghost<Map<ObjectId, ObjectRecord>>, Ghost(all_rows): Ghost<Seq<Row>>,
    Ghost(watermark_row): Ghost<int>, Ghost(leaf_index): Ghost<int>,
    namespace: u64, retired_id: u128, retired_sequence: u64,
    measure: Measure, start: Start, values: (Lookup, Value), map_error: MapError,
    inspected: Result<(), u8>, configured: Result<(), u8>, claimed: bool, listener: Option<u64>,
    admissions: &[(u64, u128, u64, bool)], recovery_failed: u8, missing: u8, no_listener: u8,
) -> (out: (Result<u64, u8>, Ghost<Option<(ObjectId, ObjectId)>>))
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        F: Fn(&[u8]) -> Result<(), K> + Copy,
        Measure: FnOnce(&P, Option<ObjectId>) -> Result<crate::projection_recovery::Measured<B, V>, ()>,
        Start: FnOnce(&'a P) -> S,
        Lookup: Fn(S, Option<ObjectId>, &Vec<u8>) -> Result<(S, Option<Vec<u8>>), ()> + Copy,
        Value: Fn(S, &ValueSlot) -> Result<(S, Vec<u8>), ()> + Copy,
        MapError: Fn(ObjectId, crate::delta_totals::ApplyError<()>) -> (),
        Identify: Fn(&ObjectRecord) -> [u8; 32],
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        crate::hosted_recovery_barrier::canonical_images_at_wal_retirement(sink, image, journal, prior_resizes),
        recovered.journal@ == Some((sink.roots_target(), journal)),
        recovered.history@.map_values(|row: (crate::RootState, u64)| row.0) == folded,
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@ == mount_watermark_address(),
        forall|tree: Option<ObjectId>| #[trigger] measure.requires((system, tree)),
        start.requires((system,)),
        forall|s: S, tree: Option<ObjectId>, address: &Vec<u8>| #[trigger] values.0.requires((s, tree, address)),
        forall|s: S, slot: &ValueSlot| #[trigger] values.1.requires((s, slot)),
        forall|id: ObjectId, error: crate::delta_totals::ApplyError<()>|
            #[trigger] map_error.requires((id, error)),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] validate.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
        0 < levels.len(), levels.last().len() == 1, levels.last()[0].object == root,
        crate::hosted_checkpoint_recovered_closure::decoded_route_input(
            levels, all_rows, built, validate, watermark_row, leaf_index,
        ),
        crate::hosted_journal_history::identified_by(recovered.records@, identify),
        forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& built.contains_key(page.object)
            &&& ObjectRecord::labels_ordered(built[page.object].contents().3)
        },
        crate::hosted_journal_history::identified_by(built, identify),
        forall|a: &ObjectRecord, b: &ObjectRecord, digest: [u8; 32]|
            #[trigger] identify.ensures((a,), digest)
                && #[trigger] identify.ensures((b,), digest) ==> a.same_contents(b),
        scheme.algorithm@ != seq![0u8, 0u8], scheme.construction@ != seq![0u8, 0u8],
        0 <= leaf_index < levels[0].len(), levels[0][leaf_index].node is Leaf,
        built.contains_key(levels[0][leaf_index].object),
        checkpoint_leaf_record::encoded(built[levels[0][leaf_index].object], version, source),
        contains_watermark(source, namespace, retired_sequence),
        (retired_id & 0x3fff_ffff_ffff_ffff) | (((retired_id >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int, row: int, sequence: u64|
            0 <= i < admissions@.len() && 0 <= row < source.len()
            && #[trigger] watermark_value(source[row], namespace, sequence) ==>
            (#[trigger] admissions@[i]).0 > sequence,
        forall|i: int| 0 <= i < admissions@.len() ==>
            (((#[trigger] admissions@[i]).1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out.0 == Err(recovery_failed) || out.0 == match inspected {
        Err(error) => Err(error),
        Ok(()) => if claimed && listener.is_some() {
            match configured { Ok(()) => Err(missing), Err(error) => Err(error) }
        } else { Err(no_listener) },
    },
    out.0 != Err(recovery_failed) ==> out.1@.is_some(),
    out.1@ matches Some((commit, head)) ==>
        folded.contains_key(*system) && commit == folded[*system].commit
        && index.contains_key(commit) && index.contains_key(head)
        && compaction::recovered_kv_head(recovered, *system, head),
{
    hide(crate::hosted_checkpoint_recovered_closure::row_route);
    hide(crate::checkpoint_record::parsed);
    let ghost route = crate::hosted_checkpoint_recovered_closure::route_from_decoded_layout(
        levels, all_rows, built, validate, watermark_row, leaf_index,
    );
    let check = |address: &[u8]| -> (out: Option<K>) { validate(address).err() };
    let out = read_checkpoint_from_retained_owner(
        recovered, system, root, depth, key, version, scheme, load, check, Ghost(image), Ghost(index),
        measure, start, values, map_error,
    );
    let Ok((projection, chain)) = out else { return (Err(recovery_failed), Ghost(None)); };
    let ghost (head, steps, end) = chain@;
    proof {
        crate::hosted_checkpoint_recovered_closure::checkpoint_payloads_from_preload(
            levels, recovered, built, image, index, scheme, identify,
        );
        crate::hosted_checkpoint_recovered_closure::retained_route_from_recovery(
            recovered, levels, built, all_rows, watermark_row, leaf_index, image, index, scheme,
            *system, head, depth, version, check, steps, end, validate,
        );
    }
    let ghost stable = &image;
    let ghost locations = &index;
    let ghost rows = &source;
    let ghost route_levels = &levels;
    let ghost route_indices = &route;
    let ghost originals = &built;
    let read = |tree: ObjectId, address: &[u8]| -> (out: Result<Option<Vec<u8>>, ()>)
        requires address@ == mount_watermark_address(), tree == root,
        ensures out matches Ok(value) ==>
            value matches Some(bytes)
            && mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((owner, sequence))
            && owner == namespace && sequence >= retired_sequence
            && (exists|i: int| 0 <= i < rows.len() && #[trigger] watermark_value((*rows)[i], owner, sequence))
            && retained_watermark_route(recovered, tree,
                (*route_levels)[0][route_indices.first()].object, *route_levels, *route_indices, validate)
            && retained_watermark_row(recovered, *stable, *locations, scheme, version,
                (*route_levels)[0][route_indices.first()].object, bytes@),
    {
        proof {
            crate::hosted_checkpoint_recovered_closure::retained_route_pages(
                *route_levels, *route_indices, recovered, *originals, validate,
            );
        }
        let bytes = read_routed_mount_bytes::<P, E, K, Load, F>(
            recovered, system, tree, address, version, scheme, load, validate,
            Ghost(stable), Ghost(locations), Ghost(*route_levels), Ghost(*route_indices),
            Ghost(*originals), Ghost(*rows), namespace, retired_sequence,
        )?;
        Ok(Some(bytes))
    };
    let sampled = read_projection_without_overlay(&projection, key, root, read);
    let Ok(Some(bytes)) = sampled else { return (Err(recovery_failed), Ghost(None)); };
    proof {
        assert(read.ensures((root, key), sampled));
        let leaf = levels[0][route.first()].object;
        assert(retained_watermark_route(recovered, root, leaf, levels, route, validate));
        assert(retained_watermark_row(recovered, image, index, scheme, version, leaf, bytes@));
    }
    let watermark = mount_watermark_codec::read_mount_watermark_row(Some(bytes.as_slice()));
    let (recovered_namespace, sequence) = match watermark {
        Ok(Some(value)) => value,
        _ => return (Err(recovery_failed), Ghost(None)),
    };
    proof {
        let row = choose|i: int| 0 <= i < source.len() && #[trigger] watermark_value(source[i], namespace, sequence);
        assert forall|i: int| 0 <= i < admissions@.len() implies (#[trigger] admissions@[i]).0 > sequence by {
            assert(watermark_value(source[row], namespace, sequence));
        }
    }
    let ghost commit = compaction::bind_retired_mount_head(
        recovered, sink, image, index, scheme, *system, head, journal, folded, prior_resizes,
    );
    let Some(installed_root) = recovered.roots.get(system) else { return (Err(recovery_failed), Ghost(None)); };
    let result = crate::hosted_mount_boot_recovery::fresh_mount_ingress_denies_retired_sync(
        Ok((*installed_root, recovered_namespace, sequence)), inspected, None, configured, claimed, listener, retired_id, retired_sequence,
        admissions, missing, no_listener,
    );
    (result, Ghost(Some((commit, head))))
}

}
