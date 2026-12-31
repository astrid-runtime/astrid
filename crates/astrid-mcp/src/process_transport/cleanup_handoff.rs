//! Preserve the first cleanup request for the child actor.
use vstd::prelude::*;

verus! {

pub(super) fn request<M>(pending: &mut Option<M>, mode: M) -> (changed: bool)
    ensures changed == old(pending).is_none(),
        *final(pending) == if changed { Some(mode) } else { *old(pending) },
{
    if pending.is_some() {
        return false;
    }
    *pending = Some(mode);
    true
}

}
