//! Select the watermark slot from the exact leaf reached by a cold tree lookup.
use crate::{
    ArenaLocation, ObjectFormatVersion, ObjectId, ObjectRecord,
    checkpoint_descent as descent, checkpoint_entries::Row, checkpoint_leaf_record,
    checkpoint_page::Node, checkpoint_record as physical, checkpoint_value::ValueSlot,
    checkpoint_walk::Contents, hosted_checkpoint_leaf_roundtrip::{same_row, written_rows},
    hosted_journal_history::media_record, hosted_mount_generation::mount_watermark_address,
    hosted_recovered_roots::{self, Loaded}, mount_watermark_codec, root_wire::Scheme,
};
use vstd::prelude::*;

verus! {

spec fn retained_page<P: Ord>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, record: ObjectRecord,
) -> bool {
    &&& recovered.records@.contains_key(id)
    &&& media_record(image, (id, index[id]), scheme, record)
    &&& record.same_contents(&recovered.records@[id])
    &&& record.contents().2.len() <= usize::MAX && record.contents().3.len() <= usize::MAX
}

spec fn loaded_page<P: Ord, E, F: Fn(&[u8]) -> Result<(), E>>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, handle: descent::Loaded, validate: F,
) -> bool {
    handle.object == id && exists|record: ObjectRecord|
        #[trigger] retained_page(recovered, image, index, scheme, id, record)
        && physical::parsed(&record, handle.node, validate)
}

proof fn certify_read<P: Ord>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, record: &ObjectRecord,
)
    requires hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        recovered.records@.contains_key(id),
        media_record(*image, (id, (*index)[id]), scheme, *record),
        record.contents().2.len() <= usize::MAX, record.contents().3.len() <= usize::MAX,
    ensures retained_page(recovered, *image, *index, scheme, id, *record),
{
    hosted_recovered_roots::reread_retained_record(recovered, *image, *index, scheme, id, record);
}

proof fn certify_decoded<P: Ord, E, F: Fn(&[u8]) -> Result<(), E>>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, record: &ObjectRecord, handle: descent::Loaded, validate: F,
)
    requires retained_page(recovered, *image, *index, scheme, id, *record),
        handle.object == id, physical::parsed(record, handle.node, validate),
    ensures loaded_page(recovered, *image, *index, scheme, id, handle, validate),
{}

spec fn watermark_at(row: Row, namespace: u64, minimum: u64) -> bool {
    row.key@ == mount_watermark_address()
    && (row.value matches ValueSlot::Inline(bytes)
        && mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((owner, sequence))
        && owner == namespace && sequence >= minimum)
}

spec fn contains_watermark(rows: Seq<Row>, namespace: u64, minimum: u64) -> bool {
    exists|i: int| 0 <= i < rows.len() && #[trigger] watermark_at(rows[i], namespace, minimum)
}

spec fn watermark_value(row: Row, namespace: u64, sequence: u64) -> bool {
    row.key@ == mount_watermark_address()
    && (row.value matches ValueSlot::Inline(bytes)
        && mount_watermark_codec::decoded_mount_watermark(bytes@) == Some((namespace, sequence)))
}

proof fn selected_watermark<E, F: Fn(&[u8]) -> Result<(), E>>(
    record: &ObjectRecord, version: ObjectFormatVersion, rows: Seq<Row>,
    handle: descent::Loaded, slot: Option<ValueSlot>, validate: F,
    namespace: u64, minimum: u64,
)
    requires checkpoint_leaf_record::encoded(*record, version, rows),
        record.contents().2.len() <= usize::MAX, record.contents().3.len() <= usize::MAX,
        physical::parsed(record, handle.node, validate), handle.node is Leaf,
        physical::ordered(handle.node),
        descent::slot(handle.node->Leaf_0.entries@, mount_watermark_address(), slot),
        contains_watermark(rows, namespace, minimum),
    ensures slot matches Some(ValueSlot::Inline(value))
        && mount_watermark_codec::decoded_mount_watermark(value@) matches Some((owner, sequence))
        && owner == namespace && sequence >= minimum
        && (exists|i: int| 0 <= i < rows.len() && #[trigger] watermark_value(rows[i], owner, sequence)),
{
    let leaf = handle.node->Leaf_0;
    written_rows(record, version, rows, leaf, validate);
    let i = choose|i: int| 0 <= i < rows.len() && #[trigger] watermark_at(rows[i], namespace, minimum);
    assert(same_row(rows[i], leaf.entries@[i]));
    assert(slot == Some(leaf.entries@[i].value));
    let sequence = mount_watermark_codec::decoded_mount_watermark(
        rows[i].value->Inline_0@,
    ).unwrap().1;
    assert(watermark_value(rows[i], namespace, sequence));
    assert(exists|j: int| 0 <= j < rows.len() && #[trigger] watermark_value(rows[j], namespace, sequence));
}

fn matches_terminal_leaf(selected: ObjectId, expected: ObjectId) -> (matches: bool)
    ensures matches == (selected == expected),
{
    selected.same(&expected)
}

fn read_retained_mount_slot<P: Ord, E, K, Load, F>(
    recovered: &Loaded<P>, system: &P, root: ObjectId, expected_leaf: ObjectId, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, validate: F,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
    Ghost(source): Ghost<Seq<Row>>, namespace: u64, minimum: u64,
) -> (out: Result<(u64, u64), ()>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        F: Fn(&[u8]) -> Result<(), K> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        key@ == mount_watermark_address(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] validate.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
        forall|record: ObjectRecord|
            #[trigger] retained_page(recovered, image, index, scheme, expected_leaf, record)
                && record.contents().0 == crate::ObjectKind::KvLeaf ==>
                checkpoint_leaf_record::encoded(record, version, source)
                && contains_watermark(source, namespace, minimum),
    ensures out matches Ok((owner, sequence)) ==> owner == namespace && sequence >= minimum
        && (exists|i: int| 0 <= i < source.len() && #[trigger] watermark_value(source[i], owner, sequence)),
{
    let ghost stable = &image;
    let ghost locations = &index;
    let read = |_: Option<ObjectId>, id: ObjectId| -> (result: Result<(Option<ObjectId>, descent::Loaded), ()>)
        ensures result matches Ok((next, handle)) ==> next == Some(id)
            && loaded_page(recovered, *stable, *locations, scheme, id, handle, validate)
            && physical::ordered(handle.node),
    {
        let record = load(system, id).map_err(|_| ())?;
        let bytes = record.canonical_bytes();
        let refs = record.references();
        assert(record.contents().2.len() == bytes.len());
        assert(record.contents().3.len() == refs.len());
        proof { certify_read(recovered, stable, locations, scheme, id, &record); }
        let handle = physical::read(id, &record, version, validate).map_err(|_| ())?;
        proof { certify_decoded(recovered, stable, locations, scheme, id, &record, handle, validate); }
        Ok((Some(id), handle))
    };
    let result = descent::lookup_with_state(None, Some(root), key, read);
    let (Some(selected), slot) = result.map_err(|_| ())? else { return Err(()); };
    if !matches_terminal_leaf(selected, expected_leaf) {
        return Err(());
    }
    proof {
        let (path, terminal, rows) = choose|
            path: Seq<descent::Hop<Option<ObjectId>>>,
            terminal: (Option<ObjectId>, descent::Address), rows: Vec<Row>|
            #![trigger descent::reached(path, None::<ObjectId>, root, terminal, key@, read),
                descent::accepted(terminal, Some(selected), Contents::Leaf(rows), read)]
            descent::reached(path, None::<ObjectId>, root, terminal, key@, read)
            && descent::accepted(terminal, Some(selected), Contents::Leaf(rows), read)
            && descent::slot(rows@, key@, slot);
        let id = descent::id(terminal.1);
        let handle = choose|handle: descent::Loaded|
            #[trigger] read.ensures((terminal.0, id), Ok((Some(selected), handle)))
            && crate::checkpoint_page::agrees(terminal.1, handle)
            && handle.node.contents() == Contents::Leaf(rows);
        assert(id == expected_leaf);
        let record = choose|record: ObjectRecord|
            #[trigger] retained_page(recovered, image, index, scheme, id, record)
            && physical::parsed(&record, handle.node, validate);
        assert(handle.node is Leaf && handle.node->Leaf_0.entries == rows);
        selected_watermark(&record, version, source, handle, slot, validate, namespace, minimum);
    }
    let Some(ValueSlot::Inline(bytes)) = slot else { return Err(()); };
    mount_watermark_codec::read_mount_watermark_bytes(&bytes).ok_or(())
}

/// A retained checkpoint value must reach the same ingress boundary as a delta value.
fn deny_retired_sync_from_checkpoint<P: Ord, E, K, Load, F>(
    recovered: &Loaded<P>, system: &P, root: ObjectId, expected_leaf: ObjectId, key: &[u8],
    version: ObjectFormatVersion, scheme: Scheme, load: Load, validate: F,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
    Ghost(source): Ghost<Seq<Row>>, namespace: u64, retired_id: u128, retired_sequence: u64,
    inspected: Result<(), u8>, claimed: bool, listener: Option<u64>,
    admissions: &[(u64, u128, u64, bool)], recovery_failed: u8, missing: u8, no_listener: u8,
) -> (out: Result<u64, u8>)
    where Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
        F: Fn(&[u8]) -> Result<(), K> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        key@ == mount_watermark_address(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] validate.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
        forall|record: ObjectRecord|
            #[trigger] retained_page(recovered, image, index, scheme, expected_leaf, record)
                && record.contents().0 == crate::ObjectKind::KvLeaf ==>
                checkpoint_leaf_record::encoded(record, version, source)
                && contains_watermark(source, namespace, retired_sequence),
        (retired_id & 0x3fff_ffff_ffff_ffff) | (((retired_id >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int, row: int, sequence: u64|
            0 <= i < admissions@.len() && 0 <= row < source.len()
            && #[trigger] watermark_value(source[row], namespace, sequence) ==>
            (#[trigger] admissions@[i]).0 > sequence,
        forall|i: int| 0 <= i < admissions@.len() ==>
            (((#[trigger] admissions@[i]).1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out == Err(recovery_failed) || out == match inspected {
        Err(error) => Err(error),
        Ok(()) => if claimed && listener.is_some() { Err(missing) } else { Err(no_listener) },
    },
{
    let watermark = read_retained_mount_slot::<P, E, K, Load, F>(
        recovered, system, root, expected_leaf, key, version, scheme, load, validate,
        Ghost(image), Ghost(index), Ghost(source), namespace, retired_sequence,
    );
    let (_, sequence) = match watermark {
        Ok(value) => value,
        Err(()) => return Err(recovery_failed),
    };
    proof {
        let row = choose|i: int| 0 <= i < source.len() && #[trigger] watermark_value(source[i], namespace, sequence);
        assert forall|i: int| 0 <= i < admissions@.len() implies (#[trigger] admissions@[i]).0 > sequence by {
            assert(watermark_value(source[row], namespace, sequence));
        }
    }
    crate::hosted_mount_boot_recovery::fresh_mount_ingress_denies_retired_sync(
        Ok(sequence), inspected, claimed, listener, retired_id, retired_sequence,
        admissions, missing, no_listener,
    )
}

}
