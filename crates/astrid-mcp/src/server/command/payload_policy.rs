//! Keep a prepared package launch on its selected descriptor path.

use vstd::prelude::*;

verus! {

pub(crate) fn prepare<P, T, E, Bound: FnOnce(P) -> Result<T, E>, Lookup: FnOnce() -> Result<T, E>>(
    package: Option<P>,
    bound: Bound,
    lookup: Lookup,
) -> (out: Result<T, E>)
    requires match package {
        Some(pin) => bound.requires((pin,)),
        None => lookup.requires(()),
    },
    ensures match package {
        Some(pin) => bound.ensures((pin,), out),
        None => lookup.ensures((), out),
    },
{
    match package {
        Some(pin) => bound(pin),
        None => lookup(),
    }
}

}
