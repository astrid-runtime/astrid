//! Assemble the persisted leaf only after every byte, owning reference and advertised total agrees.
use super::{
    ObjectClass, ObjectFormatVersion, ObjectKind, ObjectRecord, ObjectReference,
    checkpoint_branch::{Header, NODE_MAX_ENTRIES},
    checkpoint_entries as entries,
    checkpoint_header::{self as header, Kind},
    checkpoint_key_field as key,
    checkpoint_leaf::Entry,
    checkpoint_leaf_summary as summary,
    checkpoint_page::Leaf,
    checkpoint_totals::NodeTotals,
    checkpoint_value::{self as value, ValueSlot},
};
#[cfg(verus_keep_ghost)]
use super::{
    ObjectId, ReferenceKind,
    checkpoint_entries::Row,
    checkpoint_reference::{self as edge, Relation},
};
use vstd::prelude::*;

verus! {
pub(super) enum Error<E> { Prefix(header::Error), Count, Entries(entries::Error<E>), Summary(summary::Error) }
pub(super) type DecodedLeaf = Leaf<ValueSlot,NodeTotals>;

pub(super) enum EncodeError { Count, Overflow, Value(value::WriteError), References }

pub(super) open spec fn row_wire(row: Entry<ValueSlot>) -> Seq<u8> {
    crate::storage_words::word32(row.key.len() as u32) + row.key@ + value::wire(row.value)
}

pub(super) open spec fn wire_prefix(rows: Seq<Entry<ValueSlot>>, count: nat) -> Seq<u8>
    decreases count,
{
    if count == 0 {
        Seq::empty()
    } else {
        wire_prefix(rows, (count - 1) as nat) + row_wire(rows[count - 1])
    }
}

pub(super) open spec fn reference_prefix(rows: Seq<Entry<ValueSlot>>, count: nat)
    -> Seq<(Seq<u8>, ObjectId, ReferenceKind)>
    decreases count,
{
    if count == 0 {
        Seq::empty()
    } else {
        let prior = reference_prefix(rows, (count - 1) as nat);
        match rows[count - 1].value {
            ValueSlot::Inline(_) => prior,
            ValueSlot::Spilled { object, .. } =>
                prior.push((edge::wire(Relation::Value, (count - 1) as usize), object, ReferenceKind::Owns)),
        }
    }
}

pub(super) open spec fn encoded(
    record: ObjectRecord, version: ObjectFormatVersion, rows: Seq<Entry<ValueSlot>>,
) -> bool {
    let fields = record.contents();
    &&& fields.0 == ObjectKind::KvLeaf && fields.1 == version.number()
    &&& fields.3.map(|_, reference: ObjectReference| reference.fields()) == reference_prefix(rows, rows.len())
    &&& fields.4 == 0 && fields.5 == ObjectClass::Metadata
    &&& 0 < rows.len() <= NODE_MAX_ENTRIES
    &&& forall|i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).key@.len() <= u32::MAX
    &&& exists|totals: NodeTotals|
        fields.2 == header::wire(Kind::Leaf, Header { level: 0, count: rows.len() as usize, totals })
            + wire_prefix(rows, rows.len())
        && summary::usage(rows, rows.len()) == (totals.logical_bytes as nat, totals.quota_bytes as nat)
        && totals.entries == rows.len()
}

/// Encode the exact slot sequence selected for a leaf page.
pub(super) fn encode(entries: &[Entry<ValueSlot>], version: ObjectFormatVersion)
    -> (out: Result<ObjectRecord, EncodeError>)
    ensures out matches Ok(record) ==> encoded(record, version, entries@),
{
    if entries.is_empty() || entries.len() > NODE_MAX_ENTRIES {
        return Err(EncodeError::Count);
    }
    let Some(totals) = summary::sum(entries) else { return Err(EncodeError::Overflow); };
    let header = Header { level: 0, count: entries.len(), totals };
    let mut canonical = Vec::new();
    if !header::append(&mut canonical, Kind::Leaf, header) {
        return Err(EncodeError::Overflow);
    }
    let mut references = Vec::new();
    let mut index = 0;
    while index < entries.len()
        invariant
            0 <= index <= entries.len(),
            0 < entries.len() <= NODE_MAX_ENTRIES,
            header.count == entries.len(), header.level == 0, header.totals == totals,
            totals.entries == entries.len(),
            forall|i: int| 0 <= i < index ==> (#[trigger] entries@[i]).key@.len() <= u32::MAX,
            summary::usage(entries@, entries.len() as nat) ==
                (totals.logical_bytes as nat, totals.quota_bytes as nat),
            references@.map(|_, reference: ObjectReference| reference.fields()) ==
                reference_prefix(entries@, index as nat),
            canonical@ == header::wire(Kind::Leaf, header) + wire_prefix(entries@, index as nat),
        decreases entries.len() - index,
    {
        let entry = &entries[index];
        let ghost prior_refs = references@;
        if !key::append(&mut canonical, &entry.key) {
            return Err(EncodeError::Overflow);
        }
        if let Err(reason) = value::append(&mut canonical, &mut references, index, &entry.value) {
            return Err(EncodeError::Value(reason));
        }
        proof {
            assert(entry.key@.len() <= u32::MAX);
            reveal_with_fuel(wire_prefix, 2);
            reveal_with_fuel(reference_prefix, 2);
            if entry.value is Spilled {
                assert(references@ =~= prior_refs.push(references@.last()));
                assert(references@.map(|_, reference: ObjectReference| reference.fields()) =~=
                    prior_refs.map(|_, reference: ObjectReference| reference.fields()).push(references@.last().fields()));
            }
            assert(canonical@ =~= header::wire(Kind::Leaf, header)
                + wire_prefix(entries@, (index + 1) as nat));
        }
        index = index.saturating_add(1);
    }
    match ObjectRecord::from_fields(
        ObjectKind::KvLeaf, version, canonical, references, 0, ObjectClass::Metadata,
    ) {
        Some(record) => Ok(record),
        None => Err(EncodeError::References),
    }
}

pub(super) open spec fn body<E,F:Fn(&[u8])->Result<(),E>>(
    bytes:Seq<u8>,refs:Seq<ObjectReference>,start:usize,h:Header,validate:F,out:Result<DecodedLeaf,Error<E>>,
) -> bool {
    &&& (out matches Err(Error::Count)) == (h.count == 0 || h.count > NODE_MAX_ENTRIES)
    &&& match out {
        Ok(leaf) => ({
            &&& leaf.entries.len() == h.count && leaf.totals == h.totals
            &&& summary::ordered(leaf.entries@,h.count as nat) && h.totals.entries == h.count
            &&& summary::usage(leaf.entries@,h.count as nat) == (h.totals.logical_bytes as nat,h.totals.quota_bytes as nat)
            &&& exists|p:Seq<(usize,usize)>| #[trigger] entries::layout(bytes,refs,start,(bytes.len() as usize,refs.len() as usize),leaf.entries@,p,validate)
        }),
        Err(Error::Entries(e)) => exists|rows:Seq<Row>,p:Seq<(usize,usize)>,s:(usize,usize)|
            #[trigger] entries::stopped(bytes,refs,start,h.count,validate,rows,p,s,e),
        Err(Error::Summary(e)) => exists|rows:Vec<Row>,p:Seq<(usize,usize)>| rows.len() == h.count &&
            #[trigger] entries::layout(bytes,refs,start,(bytes.len() as usize,refs.len() as usize),rows@,p,validate) && summary::outcome(rows,h.totals) == Err(e),
        Err(Error::Count) => true,
        Err(Error::Prefix(_)) => false,
    }
}

pub(super) fn read<E,F:Fn(&[u8])->Result<(),E>+Copy>(bytes:&[u8],refs:&[ObjectReference],validate:F)
    -> (out:Result<DecodedLeaf,Error<E>>)
    requires forall|k:&[u8]| #[trigger] validate.requires((k,)),
    ensures match out {
        Err(Error::Prefix(e)) => header::prefix_error(bytes@,Kind::Leaf,e),
        _ => exists|h:Header,s:usize| #[trigger] header::present(bytes@,Kind::Leaf,h,s) &&
            body(bytes@,refs@,s,h,validate,out),
    },
{
    let (start,h) = match header::read(bytes,Kind::Leaf) {Ok(pair)=>pair,Err(e)=>return Err(Error::Prefix(e))};
    let out = decode_body(bytes,refs,start,h,validate);
    assert(header::present(bytes@,Kind::Leaf,h,start));
    out
}

fn decode_body<E,F:Fn(&[u8])->Result<(),E>+Copy>(bytes:&[u8],refs:&[ObjectReference],start:usize,h:Header,validate:F)
    -> (out:Result<DecodedLeaf,Error<E>>)
    requires forall|k:&[u8]| #[trigger] validate.requires((k,)),
    ensures body(bytes@,refs@,start,h,validate,out),
{
    let ghost terminal = (bytes@.len() as usize,refs@.len() as usize);
    assert(terminal == (bytes.len(),refs.len()));
    let out = if h.count == 0 || h.count > NODE_MAX_ENTRIES {Err(Error::Count)}
    else {
        match entries::read(bytes,refs,start,h.count,validate) {
            Err(e)=>{
                let ghost (rows,p,s) = choose|rows:Seq<Row>,p:Seq<(usize,usize)>,s:(usize,usize)|
                    #[trigger] entries::stopped(bytes@,refs@,start,h.count,validate,rows,p,s,e);
                assert(body(bytes@,refs@,start,h,validate,Err(Error::Entries(e))));
                Err(Error::Entries(e))
            },
            Ok(rows)=>{
                let ghost path = choose|p:Seq<(usize,usize)>| #[trigger] entries::layout(bytes@,refs@,start,(bytes.len(),refs.len()),rows@,p,validate);
                match summary::finish(rows,h.totals) {
                    Ok(leaf)=>{
                        assert(leaf.entries == rows && leaf.totals == h.totals);
                        assert(summary::ordered(rows@,h.count as nat));
                        assert(summary::usage(rows@,h.count as nat) == (h.totals.logical_bytes as nat,h.totals.quota_bytes as nat));
                        assert(entries::layout(bytes@,refs@,start,terminal,leaf.entries@,path,validate));
                        assert(exists|p:Seq<(usize,usize)>| #[trigger] entries::layout(bytes@,refs@,start,terminal,leaf.entries@,p,validate));
                        assert(body(bytes@,refs@,start,h,validate,Ok(leaf)));
                        Ok(leaf)
                    },
                    Err(e)=>{
                        assert(summary::outcome(rows,h.totals) == Err(e));
                        assert(entries::layout(bytes@,refs@,start,terminal,rows@,path,validate));
                        assert(exists|r:Vec<Row>,p:Seq<(usize,usize)>| r.len()==h.count &&
                            #[trigger] entries::layout(bytes@,refs@,start,terminal,r@,p,validate) &&
                            summary::outcome(r,h.totals) == Err(e));
                        assert(body(bytes@,refs@,start,h,validate,Err(Error::Summary(e))));
                        Err(Error::Summary(e))
                    },
                }
            },
        }
    };
    assert(body(bytes@,refs@,start,h,validate,out));
    out
}
}
