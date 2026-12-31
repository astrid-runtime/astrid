//! Canonical immutable chunk and file records shared by builders and proofs.
#[cfg(not(verus_keep_ghost))]
use super::file_wire;
#[cfg(not(verus_keep_ghost))]
use super::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
};
#[cfg(verus_keep_ghost)]
use crate::object_reference;
#[cfg(not(verus_keep_ghost))]
use crate::storage_model::ReferenceLabel;
#[cfg(verus_keep_ghost)]
use crate::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
    ReferenceKind, ReferenceLabel,
};

#[cfg(verus_keep_ghost)]
use crate::{child_range, file_wire};
use vstd::prelude::*;

verus! {
/// Construct the canonical chunk fields used by `content_dag::build::chunk_record`.
/// Identity remains supplied by the record identity boundary, never by bytes
/// provided to the cold reader.
pub(crate) fn chunk(
    version:ObjectFormatVersion, bytes:Vec<u8>,
) -> (out:Option<ObjectRecord>)
    ensures out matches Some(record) ==> record.contents()==(
        ObjectKind::Chunk,version.number(),bytes@,Seq::empty(),0,ObjectClass::Data),
        out.is_some(),
{
    let refs = Vec::new();
    assert(ObjectRecord::labels_ordered(refs@));
    ObjectRecord::from_fields(ObjectKind::Chunk,version,bytes,refs,0,ObjectClass::Data)
}

/// Encode the file descriptor with the same header and owning content edge as
/// `content_dag::build::file_record`. Chunk-tree construction supplies the root.
pub(crate) fn file(
    version:ObjectFormatVersion,header:&file_wire::Header,root:Option<ObjectId>,
) -> (out:Option<ObjectRecord>)
    requires (header.logical==0) == root.is_none(),
    ensures out.is_some(), out matches Some(record) ==> {
        let fields=record.contents();
        &&& fields.0==ObjectKind::File && fields.1==version.number()
        &&& fields.2==header.wire() && fields.4==0 && fields.5==ObjectClass::Metadata
        &&& match root {
            None => fields.3.len()==0,
            Some(id) => fields.3.len()==1
                && fields.3[0].fields()==(file_wire::CONTENT@,id,ReferenceKind::Owns),
        }
    },
{
    let payload=header.encode();
    let mut refs=Vec::new();
    if let Some(id)=root {
        let mut label=Vec::new();
        label.extend_from_slice(file_wire::CONTENT);
        let edge=ObjectReference::owns(ReferenceLabel::new(label),id);
        refs.push(edge);
    }
    assert(ObjectRecord::labels_ordered(refs@));
    ObjectRecord::from_fields(ObjectKind::File,version,payload,refs,0,ObjectClass::Metadata)
}

/// Convert a bounded wire byte without a truncating cast.
fn bounded_byte(value:usize) -> (out:u8)
    requires value<=u8::MAX,
    ensures out==value,
{
    if let Ok(byte)=u8::try_from(value) {byte}
    else {assert(false);unreachable!()}
}

/// Build the owning reference sequence used by native `tree_record`. The labels
/// encode each slot, so equal child IDs remain distinct ordered positions.
pub(crate) fn construct_tree_references(children:&[ObjectId])
    -> (refs:Vec<ObjectReference>)
    requires children.len()<=child_range::FANOUT,
    ensures refs.len()==children.len(),ObjectRecord::labels_ordered(refs@),
        forall|i:int| 0<=i<refs.len() ==> (#[trigger] refs@[i]).fields()==(
            seq![(i/256) as u8,(i%256) as u8],children@[i],ReferenceKind::Owns),
{
    let mut refs=Vec::<ObjectReference>::new();
    let mut i=0usize;
    while i<children.len()
        invariant i<=children.len(),refs.len()==i,ObjectRecord::labels_ordered(refs@),
            children.len()<=child_range::FANOUT,
            forall|j:int| 0<=j<i ==> (#[trigger] refs@[j]).fields()==(
                seq![(j/256) as u8,(j%256) as u8],children@[j],ReferenceKind::Owns),
        decreases children.len()-i,
    {
        let label=vec![bounded_byte(i/256),bounded_byte(i%256)];
        let edge=ObjectReference::owns(ReferenceLabel::new(label),children[i]);
        refs.push(edge);
        proof {
            assert forall|j:int| 0<j<refs.len() implies #[trigger] ObjectRecord::label_before(
                refs@[j-1].fields().0,refs@[j].fields().0) by {
                assert(j<128);
                assert(refs@[j-1].fields().0==seq![0u8,(j-1) as u8]);
                assert(refs@[j].fields().0==seq![0u8,j as u8]);
                let a=refs@[j-1].fields().0;
                let b=refs@[j].fields().0;
                assert(a.take(1)==b.take(1));
                assert(a[1]<b[1]);
                assert(exists|k:int| 0<=k<a.len() && k<b.len() && a.take(k)==b.take(k)
                    && #[trigger] a[k]<#[trigger] b[k]) by {assert(a[1]<b[1]);}
                assert(object_reference::before(a,b));
            }
        }
        i=i.saturating_add(1);
    }
    refs
}

pub(crate) open spec fn tree_rows_wire(rows:Seq<(u64,u64)>,n:int) -> Seq<u8>
    decreases n+1,
{
    if n<=0 || n>rows.len() {Seq::empty()}
    else {tree_rows_wire(rows,n-1)+vstd::bytes::spec_u64_to_le_bytes(rows[n-1].0)
        +vstd::bytes::spec_u64_to_le_bytes(rows[n-1].1)}
}

/// Native `tree_record`'s ordered length/count pairs. Header totals are computed
/// by the packer separately; this encoder preserves every supplied child row.
pub(crate) fn construct_tree_payload(rows:&[(u64,u64)],logical:u64,chunks:u64)
    -> (payload:Vec<u8>)
    requires rows.len()<=child_range::FANOUT,
    ensures payload@ == seq![(rows.len()%256) as u8,(rows.len()/256) as u8]
        +vstd::bytes::spec_u64_to_le_bytes(logical)
        +vstd::bytes::spec_u64_to_le_bytes(chunks)
        +tree_rows_wire(rows@,rows.len() as int),
{
    let mut payload=Vec::new();
    payload.push(bounded_byte(rows.len()%256));
    payload.push(bounded_byte(rows.len()/256));
    payload.extend_from_slice(&crate::storage_words::little_endian(logical));
    payload.extend_from_slice(&crate::storage_words::little_endian(chunks));
    let ghost header=payload@;
    let mut i=0usize;
    while i<rows.len()
        invariant i<=rows.len(),payload@==header+tree_rows_wire(rows@,i as int),
        decreases rows.len()-i,
    {
        payload.extend_from_slice(&crate::storage_words::little_endian(rows[i].0));
        payload.extend_from_slice(&crate::storage_words::little_endian(rows[i].1));
        i=i.saturating_add(1);
    }
    payload
}

/// Combine the canonical tree payload and owning edges before identity staging.
pub(crate) fn construct_staged_tree(
    version:ObjectFormatVersion,children:&[ObjectId],rows:&[(u64,u64)],logical:u64,chunks:u64,
) -> (out:Option<ObjectRecord>)
    requires children.len()==rows.len(),children.len()<=child_range::FANOUT,
    ensures out.is_some(),out matches Some(record) ==> {
        let r=record.contents();
        &&& r.0==ObjectKind::ChunkTree && r.1==version.number()
        &&& r.4==0 && r.5==ObjectClass::Metadata
        &&& r.2==seq![(rows.len()%256) as u8,(rows.len()/256) as u8]
            +vstd::bytes::spec_u64_to_le_bytes(logical)
            +vstd::bytes::spec_u64_to_le_bytes(chunks)+tree_rows_wire(rows@,rows.len() as int)
        &&& r.3.len()==children.len()
        &&& forall|i:int| 0<=i<children.len() ==> (#[trigger] r.3[i]).fields()==(
            seq![(i/256) as u8,(i%256) as u8],children@[i],ReferenceKind::Owns)
    },
{
    let payload=construct_tree_payload(rows,logical,chunks);
    let refs=construct_tree_references(children);
    ObjectRecord::from_fields(ObjectKind::ChunkTree,version,payload,refs,0,ObjectClass::Metadata)
}


pub(crate) open spec fn row_totals(rows:Seq<(u64,u64)>,n:int) -> (nat,nat)
    decreases n+1,
{
    if n<=0 || n>rows.len() {(0,0)}
    else {(row_totals(rows,n-1).0+rows[n-1].0 as nat,
        row_totals(rows,n-1).1+rows[n-1].1 as nat)}
}

proof fn totals_prefix(rows:Seq<(u64,u64)>,a:int,b:int)
    requires 0<=a<=b<=rows.len(),
    ensures row_totals(rows,a).0<=row_totals(rows,b).0,
        row_totals(rows,a).1<=row_totals(rows,b).1,
    decreases b-a,
{
    if a<b {totals_prefix(rows,a,b-1);}
}

/// Native `tree_record` computes its totals from the emitted child rows and
/// refuses overflow. Neither logical length nor chunk total is an adapter input.
pub(crate) fn compute_tree_totals(rows:&[(u64,u64)]) -> (out:Option<(u64,u64)>)
    ensures match out {
        Some((logical,chunks)) => logical==row_totals(rows@,rows.len() as int).0
            && chunks==row_totals(rows@,rows.len() as int).1,
        None => row_totals(rows@,rows.len() as int).0>u64::MAX
            || row_totals(rows@,rows.len() as int).1>u64::MAX,
    },
{
    let mut logical=0u64;
    let mut chunks=0u64;
    let mut i=0usize;
    while i<rows.len()
        invariant i<=rows.len(),logical==row_totals(rows@,i as int).0,
            chunks==row_totals(rows@,i as int).1,
        decreases rows.len()-i,
    {
        proof {totals_prefix(rows@,i as int+1,rows.len() as int);}
        logical=logical.checked_add(rows[i].0)?;
        chunks=chunks.checked_add(rows[i].1)?;
        i=i.saturating_add(1);
    }
    Some((logical,chunks))
}


}
