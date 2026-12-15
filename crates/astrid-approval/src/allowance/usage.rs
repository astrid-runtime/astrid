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

/// Take a snapshot and compute the next use count for the same matched entry.
pub(super) fn take_selected<T,R>(selected:&T, remaining:Option<u32>,
    snapshot:impl FnOnce(&T)->R,
) -> (out:(R,Option<u32>))
    requires snapshot.requires((selected,)),
    ensures snapshot.ensures((selected,),out.0),
        out.1 == match remaining {
            None => None,
            Some(count) => Some(if count == 0 { 0 } else { (count - 1) as u32 }),
        },
{
    let observation = snapshot(selected);
    assert(snapshot.ensures((selected,),observation));
    let mut next = remaining;
    consume(&mut next);
    (observation,next)
}

/// A closed or unavailable retirement observation refuses the selected lookup.
pub(super) fn retirement_lookup<P:Copy,G,R>(principal:P, guard:Option<G>,
    closed:impl FnOnce(&G,P)->bool,
    lookup:impl FnOnce(P,&G)->Option<R>,
) -> (out:Option<R>)
    requires guard matches Some(held) ==> closed.requires((&held,principal))
        && lookup.requires((principal,&held)),
    ensures match guard {
        None => out.is_none(),
        Some(held) => (closed.ensures((&held,principal),true) && out.is_none())
            || (closed.ensures((&held,principal),false) && lookup.ensures((principal,&held),out)),
    },
{
    let held = guard?;
    if closed(&held,principal) {return None;}
    let out = lookup(principal,&held);
    assert(lookup.ensures((principal,&held),out));
    out
}

}
