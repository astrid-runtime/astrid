//! Count connection closes and identify when to clear session state.
use vstd::prelude::*;

verus! {

pub(crate) fn decrement(active: usize) -> (next: Option<usize>)
    ensures next == if active == 0 { None } else { Some((active - 1) as usize) },
{
    if active == 0 { None } else { Some(active.saturating_sub(1)) }
}

pub(crate) fn clears_session(previous: Result<usize, usize>) -> (clear: bool)
    ensures clear == (previous == Ok(1usize)),
{
    matches!(previous, Ok(1))
}

}
