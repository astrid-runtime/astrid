//! Invoke the selected install operation once after a successful admission check.

use vstd::prelude::*;

verus! {

pub(super) fn run<U, P, T, C, F>(owner: U, check: C, effect: F) -> (output: Option<T>)
    where C: FnOnce(U) -> Option<P>, F: FnOnce(U) -> T, U: Copy,
    requires
        check.requires((owner,)),
        effect.requires((owner,)),
    ensures
        output.is_none() ==> check.ensures((owner,), None),
        output matches Some(result) ==> {
            &&& exists|permit: P| check.ensures((owner,), Some(permit))
            &&& effect.ensures((owner,), result)
        },
{
    if let Some(_permit) = check(owner) {
        Some(effect(owner))
    } else {
        None
    }
}

}
