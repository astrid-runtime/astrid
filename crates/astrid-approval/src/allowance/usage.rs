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

/// Keep durable and workspace allowances when clearing session state.
pub(super) fn retain_after_session_clear(session_only: bool) -> (retain: bool)
    ensures retain == !session_only,
{
    !session_only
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

/// Forward the exact admitted allowance to insertion under the same guard.
pub(super) fn insert_for_owner<G,A,R,E>(
    held: &G, allowance: A,
    fenced: impl FnOnce(&G,&A) -> bool,
    refuse: impl FnOnce(&A) -> E,
    insert: impl FnOnce(&G,A) -> Result<R,E>,
) -> (out:Result<R,E>)
    requires fenced.requires((held,&allowance)), refuse.requires((&allowance,)),
        insert.requires((held,allowance)),
    ensures (fenced.ensures((held,&allowance),true)
            && (out matches Err(error) && refuse.ensures((&allowance,),error)))
        || (fenced.ensures((held,&allowance),false) && insert.ensures((held,allowance),out)),
{
    if fenced(held,&allowance) {
        let error = refuse(&allowance);
        assert(refuse.ensures((&allowance,),error));
        return Err(error);
    }
    let out = insert(held,allowance);
    assert(insert.ensures((held,allowance),out));
    out
}

/// Use the keys selected from this allowance for the nested map insertion.
pub(super) fn insert_selected<A,K,R>(
    allowance:A, keys:impl FnOnce(&A)->K,
    insert:impl FnOnce(K,A)->R,
) -> (out:R)
    requires keys.requires((&allowance,)),
        forall|key:K| #[trigger] keys.ensures((&allowance,),key) ==> insert.requires((key,allowance)),
    ensures exists|key:K| #[trigger] keys.ensures((&allowance,),key)
        && insert.ensures((key,allowance),out),
{
    let key = keys(&allowance);
    let out = insert(key,allowance);
    assert(insert.ensures((key,allowance),out));
    out
}

}
