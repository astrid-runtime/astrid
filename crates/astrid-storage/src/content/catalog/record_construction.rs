//! Canonical catalog records shared by native mutation and proof construction.
#[cfg(not(verus_keep_ghost))]
use super::{ContentName, leaf_reference};
#[cfg(verus_keep_ghost)]
use crate::catalog_leaf_reference as leaf_reference;
#[cfg(not(verus_keep_ghost))]
use crate::storage_model::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
    ReferenceLabel,
};
#[cfg(verus_keep_ghost)]
use crate::{
    ContentName, ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord,
    ObjectReference, ReferenceKind, ReferenceLabel,
};
use vstd::prelude::*;
verus! {
/// Canonical leaf construction used by `catalog::tree::intern_leaf`, retaining
/// the selected filename and the exact newly constructed file identity.
pub(crate) fn construct_staged_leaf(
    version:ObjectFormatVersion,name:&ContentName,file:ObjectId,logical:u64,
) -> (out:Option<ObjectRecord>)
    requires vstd::utf8::encode_utf8(name.spelling()).len() <= u64::MAX,
    ensures out.is_some(), out matches Some(record) ==>
        {
            let r=record.contents();
            &&& r.0==ObjectKind::Directory && r.1==version.number()
            &&& r.4==logical && r.5==ObjectClass::Metadata
            &&& r.2.len()==17+vstd::utf8::encode_utf8(name.spelling()).len()
            &&& r.2[0]==leaf_reference::LEAF_TAG
            &&& vstd::bytes::spec_u64_from_le_bytes(r.2.subrange(1,9))==logical
            &&& vstd::bytes::spec_u64_from_le_bytes(r.2.subrange(9,17))==vstd::utf8::encode_utf8(name.spelling()).len()
            &&& r.2.subrange(17,r.2.len() as int)==vstd::utf8::encode_utf8(name.spelling())
            &&& r.3.len()==1 && r.3[0].fields()==(b"file"@,file,ReferenceKind::Owns)
        },
{
    let spelling=name.as_str();
    let source=spelling.as_bytes();
    let mut payload=Vec::new();
    payload.push(leaf_reference::LEAF_TAG);
    payload.extend_from_slice(&crate::storage_words::little_endian(logical));
    payload.extend_from_slice(&crate::storage_words::little_endian(source.len() as u64));
    payload.extend_from_slice(source);
    let mut label=Vec::new();
    label.extend_from_slice(b"file");
    let edge=ObjectReference::owns(ReferenceLabel::new(label),file);
    let refs=vec![edge];
    assert(ObjectRecord::labels_ordered(refs@));
    let out=ObjectRecord::from_fields(ObjectKind::Directory,version,
        payload,refs,logical,ObjectClass::Metadata);
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        let record=out.unwrap();
        assert(record.contents().2.subrange(17,record.contents().2.len() as int) =~= source@);
        assert(record.contents().2.subrange(1,9) =~= vstd::bytes::spec_u64_to_le_bytes(logical));
        assert(record.contents().2.subrange(9,17) =~= vstd::bytes::spec_u64_to_le_bytes(source.len() as u64));
        assert(source@ == vstd::utf8::encode_utf8(name.spelling()));
        assert(record.contents().3.len()==1);
        assert(record.contents().3[0].fields()==(b"file"@,file,ReferenceKind::Owns));
        assert(vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9))==logical);
    }
    out
}

pub(crate) open spec fn summary_wire(values:Seq<u64>,n:int) -> Seq<u8>
    decreases n+1,
{
    if n<=0 || n>values.len() {Seq::empty()}
    else {summary_wire(values,n-1)+vstd::bytes::spec_u64_to_le_bytes(values[n-1])}
}

/// Rebuild one immutable catalog branch with the native wire layout. Selection
/// of the replacement child remains the checked `ContentName::catalog_child`.
pub(crate) fn construct_staged_branch(
    version:ObjectFormatVersion,bit:u64,left:ObjectId,right:ObjectId,
    summaries:[u64;6],
) -> (out:Option<ObjectRecord>)
    ensures out matches Some(record) ==> {
        let r=record.contents();
        &&& r.0==ObjectKind::Directory && r.1==version.number()
        &&& r.4==0 && r.5==ObjectClass::Metadata
        &&& r.2.len()==57 && r.2[0]==leaf_reference::BRANCH_TAG
        &&& r.2==seq![leaf_reference::BRANCH_TAG]
            +vstd::bytes::spec_u64_to_le_bytes(bit)+summary_wire(summaries@,6)
        &&& vstd::bytes::spec_u64_from_le_bytes(r.2.subrange(1,9))==bit
        &&& r.3.len()==2
        &&& r.3[0].fields()==(b"left"@,left,ReferenceKind::Owns)
        &&& r.3[1].fields()==(b"right"@,right,ReferenceKind::Owns)
    },
{
    let mut payload=Vec::new();
    payload.push(leaf_reference::BRANCH_TAG);
    payload.extend_from_slice(&crate::storage_words::little_endian(bit));
    let ghost header=payload@;
    let mut i=0usize;
    while i<6
        invariant i<=6,payload.len()==9+8*i,
            header==seq![leaf_reference::BRANCH_TAG]+vstd::bytes::spec_u64_to_le_bytes(bit),
            payload@[0]==leaf_reference::BRANCH_TAG,
            payload@==header+summary_wire(summaries@,i as int),
            payload@.subrange(1,9)==vstd::bytes::spec_u64_to_le_bytes(bit),
        decreases 6-i,
    {
        payload.extend_from_slice(&crate::storage_words::little_endian(summaries[i]));
        i=i.saturating_add(1);
    }
    let mut l=Vec::new();l.extend_from_slice(b"left");
    let mut r=Vec::new();r.extend_from_slice(b"right");
    let refs=vec![ObjectReference::owns(ReferenceLabel::new(l),left),
        ObjectReference::owns(ReferenceLabel::new(r),right)];
    // Canonical reference validation remains the constructor's responsibility.
    let out=ObjectRecord::from_fields(ObjectKind::Directory,version,
        payload,refs,0,ObjectClass::Metadata);
    proof {vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();}
    out
}


}
