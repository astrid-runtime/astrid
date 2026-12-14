//! Check remaining allowance uses and consume a use without underflow.
use vstd::prelude::*;

verus! {

pub(super) fn available(remaining:Option<u32>) -> (out:bool)
    ensures out == match remaining { None => true, Some(count) => count > 0 },
{
    match remaining { None => true, Some(count) => count > 0 }
}

pub(super) fn consume(remaining:&mut Option<u32>)
    ensures *final(remaining) == match *old(remaining) {
        None => None,
        Some(count) => Some(if count == 0 { 0 } else { (count - 1) as u32 }),
    },
{
    if let Some(count) = remaining {
        *count = count.saturating_sub(1);
    }
}

}
