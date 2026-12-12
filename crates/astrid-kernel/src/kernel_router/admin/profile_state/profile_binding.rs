//! Run a profile effect only for the admitted alias, UID and operation.

use vstd::prelude::*;

verus! {

pub(super) open spec fn same_binding(expected: Option<&[u8]>, live: Option<&[u8]>) -> bool {
    match (expected, live) {
        (None, None) => true,
        (Some(expected), Some(live)) => expected@ == live@,
        _ => false,
    }
}

fn matches(expected: Option<&[u8]>, live: Option<&[u8]>) -> (same: bool)
    ensures same == same_binding(expected, live),
{
    match (expected, live) {
        (None, None) => true,
        (Some(expected), Some(live)) => {
            let equal = expected == live;
            proof {
                if equal {
                    assert(expected@ =~= live@);
                }
            }
            equal
        },
        _ => false,
    }
}

pub(super) fn apply<'a, P, O, T, E, A, F>(
    principal: &'a P,
    operation: &'a O,
    expected: Option<&[u8]>,
    live: Option<&[u8]>,
    authorize: A,
    effect: F,
) -> (out: Result<Option<T>, E>)
    where A: FnOnce() -> Result<(), E>, F: FnOnce(&'a P, &'a O) -> T,
    requires authorize.requires(()), effect.requires((principal, operation)),
    ensures match out {
        Ok(Some(value)) => authorize.ensures((), Ok(()))
            && same_binding(expected, live) && effect.ensures((principal, operation), value),
        Ok(None) => authorize.ensures((), Ok(())) && !same_binding(expected, live),
        Err(error) => authorize.ensures((), Err(error)),
    },
{
    authorize()?;
    if matches(expected, live) {
        Ok(Some(effect(principal, operation)))
    } else {
        Ok(None)
    }
}

}
