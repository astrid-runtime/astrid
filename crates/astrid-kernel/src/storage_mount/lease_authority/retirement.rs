//! Bind registry removal and cleanup to the drained lease.

use vstd::prelude::*;

verus! {

/// Select cleanup after a gate-specific drain. The removal adapter
/// returns true only when it removes the selected registry entry, or
/// when the issuing registry has already been destroyed.
pub(crate) fn cleanup_target<'a, I, L, Remove>(
    id: &I,
    lease: &'a L,
    remove: Remove,
) -> (target: Option<&'a L>)
    where Remove: FnOnce(&I, &L) -> bool,
    requires remove.requires((id, lease)),
    ensures
        target.is_some() ==> target == Some(lease),
        remove.ensures((id, lease), target.is_some()),
{
    if remove(id, lease) { Some(lease) } else { None }
}

}
