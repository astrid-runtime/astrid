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

/// Reject expired or exhausted entries before testing the workspace and action.
pub(super) fn admits<T,U:Copy>(entry:&T, expired:bool, remaining:Option<u32>, request:U,
    workspace:impl FnOnce(&T,U)->bool,
    action:impl FnOnce(&T,U)->bool,
) -> (out:bool)
    requires workspace.requires((entry,request)), action.requires((entry,request)),
    ensures if expired || remaining==Some(0) { !out }
        else { (workspace.ensures((entry,request),false) && !out)
            || (workspace.ensures((entry,request),true) && action.ensures((entry,request),out)) },
{
    !expired && available(remaining) && workspace(entry,request) && action(entry,request)
}

}
