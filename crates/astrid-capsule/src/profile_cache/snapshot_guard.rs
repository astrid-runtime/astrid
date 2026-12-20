//! Retain a read view only for the exact cached response profile.
use vstd::prelude::*;

verus! {

/// Why a response could not retain the profile snapshot used for authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotGuardError {
    /// A cache writer currently holds the lock.
    Contended,
    /// A cache writer panicked while holding the lock.
    Poisoned,
    /// The admitted profile is no longer cached.
    Missing,
    /// The cache now holds a different profile snapshot.
    Changed,
}

/// Carry the original read guard through the identity comparison.
pub(super) fn retain_snapshot<Guard, Match>(
    held: Result<Guard, SnapshotGuardError>, matches: Match,
) -> (out: Result<Guard, SnapshotGuardError>)
    where Match: FnOnce(&Guard) -> Option<bool>,
    requires held matches Ok(guard) ==> matches.requires((&guard,)),
    ensures
        forall|reason: SnapshotGuardError| held == Err(reason) ==> out == Err(reason),
        forall|retained: Guard| out == Ok(retained) ==> held == Ok(retained)
            && matches.ensures((&retained,), Some(true)),
        forall|guard: Guard| held == Ok(guard) ==> match out {
            Ok(retained) => retained == guard && matches.ensures((&guard,), Some(true)),
            Err(SnapshotGuardError::Missing) => matches.ensures((&guard,), None),
            Err(SnapshotGuardError::Changed) => matches.ensures((&guard,), Some(false)),
            _ => false,
        },
{
    let guard = held?;
    match matches(&guard) {
        Some(true) => Ok(guard),
        Some(false) => Err(SnapshotGuardError::Changed),
        None => Err(SnapshotGuardError::Missing),
    }
}

}
