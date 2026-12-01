//! Observe the exact signed owner at the management admission boundary.
use vstd::prelude::*;

verus! {
pub(super) fn check<P,U,F>(caller:&P, expected:Option<U>, observe:F) -> (accepted:bool)
    where F:FnOnce(&P,U)->bool,
    requires expected matches Some(uid) ==> observe.requires((caller,uid)),
    ensures match expected {
        Some(uid) => observe.ensures((caller,uid),accepted),
        None => accepted,
    },
{
    match expected {
        Some(uid) => observe(caller,uid),
        None => true,
    }
}
/// Reuse the captured UID only for the target named at admission.
pub(super) fn target<P,U,F>(requested:&P, captured:&P, uid:U, matches:F) -> (owner:Option<U>)
    where F:FnOnce(&P,&P)->bool,
    requires matches.requires((requested,captured)),
    ensures matches.ensures((requested,captured),owner.is_some()),
        owner matches Some(selected) ==> selected == uid,
{
    if matches(requested,captured) { Some(uid) } else { None }
}
}
