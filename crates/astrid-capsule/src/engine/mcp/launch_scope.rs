//! Submit the prepared native start through the reserved runtime scope.
use super::{PrincipalUid, RuntimeScope};
use vstd::prelude::*;

verus! {

pub(crate) fn dispatch<T, R, System, Principal>(
    scope: RuntimeScope,
    start: T,
    system: System,
    principal: Principal,
) -> (result: R)
    where System: FnOnce(T) -> R, Principal: FnOnce(PrincipalUid, T) -> R,
    requires match scope {
        RuntimeScope::Principal(uid) => principal.requires((uid, start)),
        RuntimeScope::SystemResident => system.requires((start,)),
    },
    ensures match scope {
        RuntimeScope::Principal(uid) => principal.ensures((uid, start), result),
        RuntimeScope::SystemResident => system.ensures((start,), result),
    },
{
    match scope {
        RuntimeScope::Principal(uid) => principal(uid, start),
        RuntimeScope::SystemResident => system(start),
    }
}

}
