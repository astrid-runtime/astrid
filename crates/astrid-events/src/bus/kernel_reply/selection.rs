//! Select only the identity originally installed for this bus.
use vstd::prelude::*;

verus! {

pub(crate) fn select<'a, T, F>(
    configured: Option<&'a T>, presented: Option<&T>, equal: F,
) -> (stamp: Option<&'a T>)
    where F: FnOnce(&T, &T) -> bool,
    requires match (configured, presented) {
        (Some(a), Some(b)) => equal.requires((a, b)),
        _ => true,
    },
    ensures
        match (configured, presented) {
            (Some(a), Some(b)) => equal.ensures((a, b), stamp.is_some()),
            _ => stamp.is_none(),
        },
        stamp.is_some() ==> stamp == configured,
{
    let expected = configured?;
    let actual = presented?;
    if equal(expected, actual) { Some(expected) } else { None }
}

}
