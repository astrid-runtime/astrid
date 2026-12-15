//! Count connection closes and identify when to clear session state.
use vstd::prelude::*;

verus! {

pub(crate) fn decrement(active: usize) -> (next: Option<usize>)
    ensures next == if active == 0 { None } else { Some((active - 1) as usize) },
{
    if active == 0 { None } else { Some(active.saturating_sub(1)) }
}

/// Return the closing principal only after its final connection was counted.
pub(crate) fn cleanup_owner<P>(previous: Result<usize, usize>, principal: P) -> (owner: Option<P>)
    ensures owner == if previous == Ok(1usize) { Some(principal) } else { None },
{
    if matches!(previous, Ok(1)) { Some(principal) } else { None }
}

}
