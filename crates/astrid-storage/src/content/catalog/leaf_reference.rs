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

/// Resolve the left and right owning edges in the catalog branch record.
pub(super) fn branch_targets(record: &ObjectRecord) -> (targets: Option<(ObjectId,ObjectId)>)
    ensures targets == if record.contents().3.len() == 2
        && record.contents().3[0].fields().0 == b"left"@
        && record.contents().3[1].fields().0 == b"right"@
        && record.contents().3[0].fields().2 is Owns
        && record.contents().3[1].fields().2 is Owns {
        Some((record.contents().3[0].fields().1,record.contents().3[1].fields().1))
    } else { None },
{
    let refs = record.references();
    if refs.len() != 2 { return None; }
    let left = &refs[0];
    let right = &refs[1];
    let left_label = b"left".as_slice();
    let right_label = b"right".as_slice();
    assert(left_label@ == b"left"@ && right_label@ == b"right"@);
    let observed_left = left.label_bytes();
    let observed_right = right.label_bytes();
    if observed_left != left_label || observed_right != right_label { return None; }
    assert(observed_left@ =~= left_label@);
    assert(observed_right@ =~= right_label@);
    let left_target = left.owning_target()?;
    let right_target = right.owning_target()?;
    Some((left_target,right_target))
}

/// Read the Patricia branch bit from its persisted word.
pub(super) fn branch_bit(bytes: &[u8]) -> (bit: Option<u64>)
    ensures bit.is_some() == (bytes.len() >= 9),
        bit matches Some(value) ==> value == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(1,9)),
{
    let mut cursor = 1;
    let field = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    Some(u64::from_le_bytes(field))
}

/// A validated Patricia descent uses strictly increasing bit positions.
pub(super) fn advances_bit(parent: Option<u64>, next: u64) -> (advances: bool)
    ensures advances == (parent matches Some(previous) ==> previous < next),
{
    match parent { Some(previous) => previous < next, None => true }
}

/// A completed lookup returns its result; a branch supplies the next object.
pub(super) enum LookupStep<C,V> {
    Done(Option<V>),
    Branch(C),
}

/// Run one catalog step using the exact requested object and key.
pub(super) fn lookup_step<C,V,E,Read>(
    object: ObjectId, name: &super::ContentName, read: Read,
) -> (out: Result<LookupStep<C,V>,E>)
    where Read: FnOnce(ObjectId,&super::ContentName)->Result<LookupStep<C,V>,E>,
    requires read.requires((object,name)),
    ensures read.ensures((object,name),out),
{
    read(object,name)
}

/// Keep the owner and object identity through a scoped record read.
pub(crate) fn required_record<P,E,Load,Missing>(
    owner: &P, object: ObjectId, load: Load, missing: Missing,
) -> (out: Result<ObjectRecord,E>)
    where Load: FnOnce(&P,ObjectId)->Result<Option<ObjectRecord>,E>,
        Missing: FnOnce(ObjectId)->E,
    requires load.requires((owner,object)), missing.requires((object,)),
    ensures match out {
        Ok(record) => load.ensures((owner,object),Ok(Some(record))),
        Err(error) => load.ensures((owner,object),Err(error))
            || (load.ensures((owner,object),Ok(None)) && missing.ensures((object,),error)),
    },
{
    match load(owner,object)? {
        Some(record) => Ok(record),
        None => Err(missing(object)),
    }
}

}
