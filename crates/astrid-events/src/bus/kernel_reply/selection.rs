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

/// Select the stamp written onto an IPC event and decide whether it may enter.
pub(crate) fn prepare_ipc<'a, T, F>(
    configured: Option<&'a T>, presented: Option<&T>, equal: F,
) -> (prepared: (Option<&'a T>, bool))
    where F: FnOnce(&T, &T) -> bool,
    requires match (configured, presented) {
        (Some(a), Some(b)) => equal.requires((a, b)),
        _ => true,
    },
    ensures
        presented.is_none() ==> prepared == (None, true),
        presented.is_some() ==> prepared.1 == prepared.0.is_some(),
        prepared.0.is_some() ==> prepared.0 == configured,
        match (configured, presented) {
            (Some(a), Some(b)) => equal.ensures((a, b), prepared.1),
            (None, Some(_)) => !prepared.1,
            _ => true,
        },
{
    let stamp = select(configured, presented, equal);
    (stamp, presented.is_none() || stamp.is_some())
}

}
