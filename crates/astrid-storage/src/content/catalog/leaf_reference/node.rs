//! Dispatch a catalog record to its checked wire decoder.
use super::super::ContentName;
use super::super::summary::CatalogRoot;
#[cfg(verus_keep_ghost)]
use super::persisted_child;
use super::{
    BRANCH_TAG, BranchChildren, BranchDecodeError, BranchEntryError, CheckedEnter, LEAF_TAG,
    LeafDecodeError, LeafEntryError, ObjectId, ObjectRecord, catalog_node_type, check_branch_entry,
    check_leaf_entry, decode_branch_record, decode_leaf_fields,
};
use crate::storage_model::ObjectFormatVersion;
use vstd::prelude::*;

verus! {

/// Complete structural leaf conditions consumed by the native wire decoder.
pub(in super::super) open spec fn supported_leaf(record:ObjectRecord) -> bool {
    let r=record.contents();
    &&& r.2.len()>=17 && r.2[0]==LEAF_TAG
    &&& vstd::bytes::spec_u64_from_le_bytes(r.2.subrange(9,17))==r.2.len()-17
    &&& vstd::bytes::spec_u64_from_le_bytes(r.2.subrange(1,9))==r.4
    &&& r.3.len()==1 && r.3[0].fields().0==b"file"@ && r.3[0].fields().2 is Owns
}

pub(in super::super) enum NodeFields<'a> {
    Leaf(&'a [u8],ObjectId,u64),
    Branch(BranchChildren),
}

pub(in super::super) enum NodeDecodeError {
    Type,
    Tag,
    Leaf(LeafDecodeError),
    Branch(BranchDecodeError),
}

/// Decode only the phase selected by the exact typed record's tag.
pub(in super::super) fn decode_node_fields(record:&ObjectRecord,version:ObjectFormatVersion)
    -> (out:Result<NodeFields<'_>,NodeDecodeError>)
    ensures out.is_ok() ==> {
        let fields = record.contents();
        let bytes = fields.2;
        &&& fields.0 is Directory && fields.1 == version.number() && fields.5 is Metadata
        &&& match out {
            Ok(NodeFields::Leaf(name,file,logical)) =>
                bytes.len() >= 17 && bytes[0] == LEAF_TAG
                && name@ == bytes.subrange(17,bytes.len() as int)
                && name.len() == vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(9,17))
                && logical == fields.4 && logical == vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(1,9))
                && fields.3.len() == 1 && fields.3[0].fields().0 == b"file"@
                && fields.3[0].fields().1 == file && fields.3[0].fields().2 is Owns,
            Ok(NodeFields::Branch((left,right,bit))) =>
                bytes.len() == 57 && bytes[0] == BRANCH_TAG && fields.4 == 0 && fields.3.len() == 2
                && fields.3[0].fields().0 == b"left"@ && fields.3[0].fields().1 == left.object
                && fields.3[0].fields().2 is Owns
                && fields.3[1].fields().0 == b"right"@ && fields.3[1].fields().1 == right.object
                && fields.3[1].fields().2 is Owns
                && bit == vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(1,9))
                && left.summary == persisted_child(bytes,9) && right.summary == persisted_child(bytes,33),
            Err(_) => false,
        }
    },
{
    if !catalog_node_type(record,version) { return Err(NodeDecodeError::Type); }
    let bytes = record.canonical_bytes();
    if bytes.is_empty() { return Err(NodeDecodeError::Tag); }
    match bytes[0] {
        LEAF_TAG => match decode_leaf_fields(record) {
            Ok((name,file,logical)) => Ok(NodeFields::Leaf(name,file,logical)),
            Err(error) => Err(NodeDecodeError::Leaf(error)),
        },
        BRANCH_TAG => match decode_branch_record(record) {
            Ok(children) => Ok(NodeFields::Branch(children)),
            Err(error) => Err(NodeDecodeError::Branch(error)),
        },
        _ => Err(NodeDecodeError::Tag),
    }
}

pub(in super::super) enum NodeEntryError<E> {
    Decode(NodeDecodeError),
    Name(super::super::ContentNameError),
    Leaf(LeafEntryError<E>),
    Branch(BranchEntryError),
}

pub(in super::super) open spec fn checked_node_fields(
    root:CatalogRoot,record:&ObjectRecord,version:ObjectFormatVersion,file_check:spec_fn(ObjectId,u64)->bool,action:CheckedEnter,
) -> bool {
        let fields = record.contents();
        let bytes = fields.2;
        &&& fields.0 is Directory && fields.1 == version.number() && fields.5 is Metadata
        &&& match action {
            CheckedEnter::Leaf(range) => {
                let file = fields.3[0].fields().1;
                &&& bytes.len() >= 17 && bytes[0] == LEAF_TAG && fields.3.len() == 1
                &&& fields.3[0].fields().0 == b"file"@ && fields.3[0].fields().2 is Owns
                &&& vstd::utf8::encode_utf8(range.min.spelling()) == bytes.subrange(17,bytes.len() as int)
                &&& range.min.spelling() == range.max.spelling() && range.summary == root.summary
                &&& range.summary.logical_bytes == fields.4 && range.summary.entries == 1
                &&& range.summary.quota_bytes == fields.4 + vstd::utf8::encode_utf8(range.min.spelling()).len()
                &&& vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(1,9)) == fields.4
                &&& file_check(file,fields.4)
            },
            CheckedEnter::Branch((left,right,bit)) =>
                bytes.len() == 57 && bytes[0] == BRANCH_TAG && fields.4 == 0 && fields.3.len() == 2
                && fields.3[0].fields().0 == b"left"@ && fields.3[0].fields().1 == left.object
                && fields.3[0].fields().2 is Owns && fields.3[1].fields().0 == b"right"@
                && fields.3[1].fields().1 == right.object && fields.3[1].fields().2 is Owns
                && bit == vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(1,9))
                && left.summary == persisted_child(bytes,9) && right.summary == persisted_child(bytes,33)
                && root.summary.logical_bytes == left.summary.logical_bytes + right.summary.logical_bytes
                && root.summary.quota_bytes == left.summary.quota_bytes + right.summary.quota_bytes
                && root.summary.entries == left.summary.entries + right.summary.entries,
        }
}

/// Check the pending entry against the wire fields selected by the node parser.
fn check_node_entry<Decode,File,E>(
    root:CatalogRoot,record:&ObjectRecord,version:ObjectFormatVersion,decode:Decode,file_check:File,
) -> (out:Result<CheckedEnter,NodeEntryError<E>>)
    where Decode:for<'a> FnOnce(&'a [u8])->Option<&'a str>,
        File:FnOnce(ObjectId,u64)->Result<(),E>,
    requires forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|id:ObjectId,n:u64| #[trigger] file_check.requires((id,n)),
    ensures out is Ok ==> {
        checked_node_fields(root,record,version,|id,n| file_check.ensures((id,n),Ok(())),out->Ok_0)

    },
{
    match decode_node_fields(record,version) {
        Err(error) => Err(NodeEntryError::Decode(error)),
        Ok(NodeFields::Branch(children)) => match check_branch_entry(root,children) {
            Ok(action) => Ok(action),
            Err(error) => Err(NodeEntryError::Branch(error)),
        },
        Ok(NodeFields::Leaf(bytes,file,logical)) => {
            let name = match ContentName::from_encoded_bytes(bytes,decode) {
                Ok(name) => name,
                Err(error) => return Err(NodeEntryError::Name(error)),
            };
            match check_leaf_entry(root.summary,&name,file,logical,file_check) {
                Ok(action) => Ok(action),
                Err(error) => Err(NodeEntryError::Leaf(error)),
            }
        },
    }
}


pub(in super::super) enum LoadEntryError<E> {
    Read(E),
    Check(NodeEntryError<E>),
}

/// Read the exact pending object and check the returned record with the same loader.
pub(in super::super) fn load_node_entry<S,Load,Decode,File,E>(
    root:CatalogRoot,state:S,version:ObjectFormatVersion,load:Load,decode:Decode,file_check:File,
) -> (out:Result<CheckedEnter,LoadEntryError<E>>)
    where Load:FnOnce(S,ObjectId)->Result<(S,ObjectRecord),E>,
        Decode:for<'a> FnOnce(&'a [u8])->Option<&'a str>,
        File:FnOnce(S,ObjectId,u64)->Result<(),E>,
    requires load.requires((state,root.object)),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|s:S,id:ObjectId,n:u64| #[trigger] file_check.requires((s,id,n)),
    ensures out matches Ok(action) ==> exists|s:S,row:ObjectRecord|
        #[trigger] load.ensures((state,root.object),Ok((s,row)))
        && checked_node_fields(root,&row,version,|id,n| file_check.ensures((s,id,n),Ok(())),action),
{
    let (state,record) = match load(state,root.object) {
        Ok(result) => result,
        Err(error) => return Err(LoadEntryError::Read(error)),
    };
    let check = |id:ObjectId,length:u64| -> (out:Result<(),E>)
        ensures file_check.ensures((state,id,length),out),
    { file_check(state,id,length) };
    match check_node_entry(root,&record,version,decode,check) {
        Ok(action) => {
            assert(checked_node_fields(root,&record,version,|id,n| file_check.ensures((state,id,n),Ok(())),action));
            Ok(action)
        },
        Err(error) => Err(LoadEntryError::Check(error)),
    }
}

}
