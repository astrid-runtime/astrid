//! Decide a capability query using the requested source in the caller's registry scope.
use vstd::prelude::*;

verus! {

pub(super) fn allowed<P: Copy, S: Copy, N: Copy, C, Find, Check>(
    principal: P, source: S, name: N, find: Find, check: Check,
) -> (out: bool)
    where Find: FnOnce(P, S) -> Option<C>, Check: FnOnce(C, N) -> bool,
    requires find.requires((principal, source)),
        forall|capsule: C| #[trigger] find.ensures((principal, source), Some(capsule))
            ==> check.requires((capsule, name)),
    ensures (find.ensures((principal, source), None) && !out)
        || (exists|capsule: C| #[trigger] find.ensures((principal, source), Some(capsule))
            && check.ensures((capsule, name), out)),
{
    match find(principal, source) {
        Some(capsule) => check(capsule, name),
        None => false,
    }
}

}
