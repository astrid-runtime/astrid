//! Dispatch a catalog record to its checked wire decoder.
#[cfg(verus_keep_ghost)]
use super::persisted_child;
use super::{
    BRANCH_TAG, BranchChildren, BranchDecodeError, LEAF_TAG, LeafDecodeError, ObjectId,
    ObjectRecord, catalog_node_type, decode_branch_record, decode_leaf_fields,
};
use crate::storage_model::ObjectFormatVersion;
use vstd::prelude::*;

verus! {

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

}
