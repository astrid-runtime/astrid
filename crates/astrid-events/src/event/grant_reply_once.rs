//! Consume one grant effect even if a release scope invokes its callback twice.
use vstd::prelude::*;

verus! {

pub(super) fn take<T>(pending: &mut Option<T>) -> (out: Option<T>)
    ensures out == *old(pending), final(pending).is_none(),
{
    pending.take()
}

}
