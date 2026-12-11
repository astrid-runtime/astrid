//! The captured caller belongs to the current invocation.
use vstd::prelude::*;

verus! {

/// Replace the previous caller even when the current invocation has no caller context.
pub(super) fn replace<C>(slot: &mut Option<C>, captured: Option<C>)
    ensures *final(slot) == captured,
{
    *slot = captured;
}

}
