//! Bind a decoded checkpoint leaf to the exact entries passed to its writer.
use crate::{
    ObjectFormatVersion, ObjectRecord, ObjectReference,
    checkpoint_branch::Header, checkpoint_entries::{self as entries, Row},
    checkpoint_header::{self as header, Kind}, checkpoint_key_field as key,
    checkpoint_leaf_record::{self as record, DecodedLeaf},
    checkpoint_reference::{self as edge, Relation}, checkpoint_totals::NodeTotals,
    checkpoint_value::{self as value, ValueSlot},
};
use vstd::prelude::*;

verus! {

pub(super) open spec fn same_row(source: Row, parsed: Row) -> bool {
    source.key@ == parsed.key@ && source.value.slot_view() == parsed.value.slot_view()
}

proof fn row_wire_at(rows: Seq<Row>, i: int, count: nat)
    requires 0 <= i < count <= rows.len(),
    ensures
        record::wire_prefix(rows, i as nat).len() + record::row_wire(rows[i]).len()
            <= record::wire_prefix(rows, count).len(),
        record::wire_prefix(rows, count).subrange(
            record::wire_prefix(rows, i as nat).len() as int,
            (record::wire_prefix(rows, i as nat).len() + record::row_wire(rows[i]).len()) as int,
        ) == record::row_wire(rows[i]),
    decreases count,
{
    reveal_with_fuel(record::wire_prefix, 2);
    let prior = record::wire_prefix(rows, (count - 1) as nat);
    let wire = record::wire_prefix(rows, count);
    let start = record::wire_prefix(rows, i as nat).len() as int;
    let stop = start + record::row_wire(rows[i]).len();
    if i + 1 < count {
        row_wire_at(rows, i, (count - 1) as nat);
        assert(wire.subrange(start, stop) =~= prior.subrange(start, stop));
    } else {
        assert(wire.subrange(start, stop) =~= record::row_wire(rows[i]));
    }
}

proof fn ref_at(rows: Seq<Row>, i: int, count: nat, object: crate::ObjectId, length: u64)
    requires 0 <= i < count <= rows.len(), rows[i].value == (ValueSlot::Spilled { object, length }),
    ensures
        record::reference_prefix(rows, i as nat).len() < record::reference_prefix(rows, count).len(),
        record::reference_prefix(rows, count)[record::reference_prefix(rows, i as nat).len() as int]
            == (edge::wire(Relation::Value, i as usize), object, crate::ReferenceKind::Owns),
    decreases count,
{
    reveal_with_fuel(record::reference_prefix, 2);
    if i + 1 < count {
        ref_at(rows, i, (count - 1) as nat, object, length);
    }
}

proof fn key_from_wire(bytes: Seq<u8>, start: int, expected: u32)
    requires 0 <= start && start + 4 <= bytes.len(),
        bytes.subrange(start, start + 4) == crate::storage_words::word32(expected),
    ensures key::length(bytes, start) == expected,
{
    let a = bytes[start] as u32;
    let b = bytes[start + 1] as u32;
    let c = bytes[start + 2] as u32;
    let d = bytes[start + 3] as u32;
    assert(a == (expected & 255) as u8 as u32);
    assert(b == ((expected >> 8) & 255) as u8 as u32);
    assert(c == ((expected >> 16) & 255) as u8 as u32);
    assert(d == ((expected >> 24) & 255) as u8 as u32);
    assert(expected == a | (b << 8) | (c << 16) | (d << 24)) by (bit_vector)
        requires a == (expected & 255) as u8 as u32,
            b == ((expected >> 8) & 255) as u8 as u32,
            c == ((expected >> 16) & 255) as u8 as u32,
            d == ((expected >> 24) & 255) as u8 as u32;
}

#[verifier::rlimit(30)]

proof fn decode_matches_row<E, F: Fn(&[u8]) -> Result<(), E>>(
    bytes: Seq<u8>, refs: Seq<ObjectReference>, prefix: Seq<u8>, rows: Seq<Row>,
    i: int, start: (usize, usize), end: (usize, usize), observed: Row, validate: F,
)
    requires
        0 <= i < rows.len() <= usize::MAX, rows[i].key@.len() <= u32::MAX,
        bytes == prefix + record::wire_prefix(rows, rows.len()),
        refs.map(|_, r: ObjectReference| r.fields()) == record::reference_prefix(rows, rows.len()),
        start.0 == prefix.len() + record::wire_prefix(rows, i as nat).len(),
        start.1 == record::reference_prefix(rows, i as nat).len(),
        entries::row_at(bytes, refs, i, start, end, observed, validate),
    ensures
        same_row(rows[i], observed),
        end.0 == prefix.len() + record::wire_prefix(rows, (i + 1) as nat).len(),
        end.1 == record::reference_prefix(rows, (i + 1) as nat).len(),
{
    reveal_with_fuel(record::wire_prefix, 2);
    reveal_with_fuel(record::reference_prefix, 2);
    row_wire_at(rows, i, rows.len());
    let row = rows[i];
    let first = start.0 as int;
    let body = first + 4 + row.key@.len() as int;
    let stop = first + record::row_wire(row).len();
    let wire = record::row_wire(row);
    assert(bytes.subrange(first, stop) =~= wire);
    assert(stop <= bytes.len());
    assert(wire.subrange(4, 4 + row.key@.len() as int) =~= row.key@);
    assert(wire.subrange(4 + row.key@.len() as int, wire.len() as int) =~= value::wire(row.value));
    assert(bytes.subrange(first, first + 4) =~= crate::storage_words::word32(row.key@.len() as u32));
    key_from_wire(bytes, first, row.key@.len() as u32);
    assert(bytes.subrange(first + 4, body) =~= wire.subrange(4, 4 + row.key@.len() as int));
    assert(bytes.subrange(first + 4, body) =~= row.key@);
    assert(observed.key@ == row.key@);
    assert(bytes.subrange(body, stop) =~= wire.subrange(4 + row.key@.len() as int, wire.len() as int));
    assert(bytes.subrange(body, stop) =~= value::wire(row.value));
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    match row.value {
        ValueSlot::Inline(data) => {
            assert(bytes.subrange(body, body + 8) =~= vstd::bytes::spec_u64_to_le_bytes(data.len() as u64));
            assert(stop == body + 9 + data@.len());
            assert(bytes.subrange(body, stop)[8] == value::wire(row.value)[8]);
            assert(value::wire(row.value)[8] == value::INLINE_VALUE);
            assert(bytes[body + 8] == value::INLINE_VALUE);
            let payload = value::wire(row.value);
            assert(payload.subrange(9, payload.len() as int) =~= data@);
            assert(bytes.subrange(body + 9, stop) =~= payload.subrange(9, payload.len() as int));
            assert(bytes.subrange(body + 9, stop) =~= data@);
            assert(value::value_length(bytes, body) == data.len());
            assert(observed.value matches ValueSlot::Inline(parsed) && parsed@ == data@);
        },
        ValueSlot::Spilled { object, length } => {
            assert(bytes.subrange(body, body + 8) =~= vstd::bytes::spec_u64_to_le_bytes(length));
            assert(stop == body + 9);
            assert(bytes.subrange(body, stop)[8] == value::wire(row.value)[8]);
            assert(value::wire(row.value)[8] == value::SPILLED_VALUE);
            assert(bytes[body + 8] == value::SPILLED_VALUE);
            assert(value::value_length(bytes, body) == length);
            ref_at(rows, i, rows.len(), object, length);
            assert(refs[start.1 as int].fields() == (
                edge::wire(Relation::Value, i as usize), object, crate::ReferenceKind::Owns,
            ));
            assert(observed.value == row.value);
        },
    }
}

proof fn decoded_prefix<E, F: Fn(&[u8]) -> Result<(), E>>(
    bytes: Seq<u8>, refs: Seq<ObjectReference>, prefix: Seq<u8>,
    source: Seq<Row>, parsed: Seq<Row>, path: Seq<(usize, usize)>, start: usize,
    validate: F, count: nat,
)
    requires
        count <= source.len() <= usize::MAX, parsed.len() == source.len(), prefix.len() == start,
        bytes == prefix + record::wire_prefix(source, source.len()),
        refs.map(|_, r: ObjectReference| r.fields()) == record::reference_prefix(source, source.len()),
        forall|i: int| 0 <= i < source.len() ==> (#[trigger] source[i]).key@.len() <= u32::MAX,
        entries::layout(bytes, refs, start, (bytes.len() as usize, refs.len() as usize), parsed, path, validate),
    ensures
        path[count as int].0 == start + record::wire_prefix(source, count).len(),
        path[count as int].1 == record::reference_prefix(source, count).len(),
        forall|i: int| 0 <= i < count ==> #[trigger] same_row(source[i], parsed[i]),
    decreases count,
{
    if count != 0 {
        let i = count - 1;
        decoded_prefix(bytes, refs, prefix, source, parsed, path, start, validate, i as nat);
        decode_matches_row(bytes, refs, prefix, source, i, path[i], path[count as int], parsed[i], validate);
    }
}

fn decode_written_leaf<E, F>(
    object: &ObjectRecord, version: ObjectFormatVersion, Ghost(source): Ghost<Seq<Row>>, validate: F,
) -> (out: Result<DecodedLeaf, record::Error<E>>)
    where F: Fn(&[u8]) -> Result<(), E> + Copy,
    requires record::encoded(*object, version, source),
        forall|k: &[u8]| #[trigger] validate.requires((k,)),
    ensures out matches Ok(leaf) ==> leaf.entries@.len() == source.len()
        && forall|i: int| 0 <= i < source.len() ==> #[trigger] same_row(source[i], leaf.entries@[i]),
{
    let bytes_view = object.canonical_bytes();
    let refs_view = object.references();
    let out = record::read(bytes_view, refs_view, validate);
    assert(object.contents().2.len() == bytes_view.len());
    assert(object.contents().3.len() == refs_view.len());
    proof {
        if let Ok(leaf) = &out {
            written_rows(object, version, source, *leaf, validate);
        }
    }
    out
}


/// Bind an admitted production leaf to the rows used by the writer.
pub(super) proof fn written_rows<E, F: Fn(&[u8]) -> Result<(), E>>(
    object: &ObjectRecord, version: ObjectFormatVersion, source: Seq<Row>,
    leaf: DecodedLeaf, validate: F,
)
    requires record::encoded(*object, version, source),
        object.contents().2.len() <= usize::MAX, object.contents().3.len() <= usize::MAX,
        exists|parsed: Header, start: usize|
            #[trigger] header::present(object.contents().2, Kind::Leaf, parsed, start)
            && record::body(object.contents().2, object.contents().3, start, parsed, validate, Ok(leaf)),
    ensures leaf.entries@.len() == source.len()
        && forall|i: int| 0 <= i < source.len() ==> #[trigger] same_row(source[i], leaf.entries@[i]),
{
    let bytes = object.contents().2;
    let refs = object.contents().3;
    let totals = choose|totals: NodeTotals|
        bytes == header::wire(Kind::Leaf, Header { level: 0, count: source.len() as usize, totals })
            + record::wire_prefix(source, source.len())
        && totals.entries == source.len()
        && crate::checkpoint_leaf_summary::usage(source, source.len())
            == (totals.logical_bytes as nat, totals.quota_bytes as nat);
    let written = Header { level: 0, count: source.len() as usize, totals };
    let (parsed, start) = choose|parsed: Header, start: usize|
        #[trigger] header::present(bytes, Kind::Leaf, parsed, start)
        && record::body(bytes, refs, start, parsed, validate, Ok(leaf));
    let prefix = header::wire(Kind::Leaf, written);
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(written.totals.wire().len() == 24);
    assert(parsed.totals.wire().len() == 24);
    assert(prefix.len() == header::wire(Kind::Leaf, parsed).len());
    assert(bytes.take(start as int) =~= prefix);
    crate::hosted_checkpoint_header::unique(Kind::Leaf, written, parsed);
    let path = choose|path: Seq<(usize, usize)>|
        #[trigger] entries::layout(bytes, refs, start,
            (bytes.len() as usize, refs.len() as usize), leaf.entries@, path, validate);
    decoded_prefix(bytes, refs, prefix, source, leaf.entries@, path, start, validate, source.len());
}

}
