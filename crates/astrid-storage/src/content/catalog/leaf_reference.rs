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

}
