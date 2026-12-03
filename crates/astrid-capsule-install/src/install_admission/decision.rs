//! Invoke the selected install operation once after a successful admission check.

use vstd::prelude::*;

verus! {

pub(super) fn run<U, T, C, F>(owner: U, check: C, effect: F) -> (output: Option<T>)
    where C: FnOnce(U) -> bool, F: FnOnce(U) -> T, U: Copy,
    requires
        check.requires((owner,)),
        effect.requires((owner,)),
    ensures
        output.is_none() ==> check.ensures((owner,), false),
        output matches Some(result) ==> {
            &&& check.ensures((owner,), true)
            &&& effect.ensures((owner,), result)
        },
{
    if check(owner) {
        Some(effect(owner))
    } else {
        None
    }
}

}
