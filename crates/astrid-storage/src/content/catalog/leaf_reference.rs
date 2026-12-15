//! Resolve the owning file edge of a decoded catalog leaf.
use super::{ObjectId, ObjectRecord};
use vstd::prelude::*;

verus! {

pub(super) fn file_target(record: &ObjectRecord) -> (target: Option<ObjectId>)
    ensures target == if record.contents().3.len() == 1
        && record.contents().3[0].fields().0 == b"file"@
        && record.contents().3[0].fields().2 is Owns {
        Some(record.contents().3[0].fields().1)
    } else { None },
{
    let references = record.references();
    if references.len() != 1 { return None; }
    let reference = &references[0];
    let label = b"file".as_slice();
    assert(label@ == b"file"@);
    let observed = reference.label_bytes();
    if observed != label { return None; }
    assert(observed@ =~= label@);
    reference.owning_target()
}

/// The catalog leaf stores its logical length and key length in distinct words.
pub(super) fn leaf_fields(bytes: &[u8]) -> (fields: Option<(u64,u64)>)
    ensures fields.is_some() == (bytes.len() >= 17),
        fields matches Some((logical,name_len)) ==>
            logical == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(1,9))
            && name_len == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(9,17)),
{
    let mut cursor = 1;
    let logical = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    let name_len = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    Some((u64::from_le_bytes(logical),u64::from_le_bytes(name_len)))
}

/// Select the complete stored filename only when it fills the leaf payload.
#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the length before subtracting")]
pub(super) fn leaf_name_bytes(bytes: &[u8], name_len: usize) -> (name: Option<&[u8]>)
    ensures name.is_some() == (bytes.len() as int == 17 + name_len as int),
        name matches Some(field) ==> field@ == bytes@.subrange(17,bytes@.len() as int),
{
    let length = bytes.len();
    if length < 17 || length - 17 != name_len { return None; }
    Some(vstd::slice::slice_subrange(bytes,17,length))
}

}
