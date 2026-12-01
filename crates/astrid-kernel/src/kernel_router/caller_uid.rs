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
}
