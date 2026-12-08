//! Match the decoded launch record to the projection root observed at boot.

use vstd::prelude::*;

verus! {

pub(super) const RECORD_VERSION: u8 = 3;

pub(super) fn matches(
    version: u8,
    projection: u128,
    root_projection: u128,
    parent_pid: u32,
    valid_start_identity: bool,
    recorded_directory_matches: bool,
) -> (matches: bool)
    ensures matches == (
        version == RECORD_VERSION && projection == root_projection && parent_pid > 1 && valid_start_identity
        && recorded_directory_matches
    ),
{
    version == RECORD_VERSION && projection == root_projection && parent_pid > 1 && valid_start_identity
        && recorded_directory_matches
}

/// Attach identities in the same order as the prepared mountpoints.
pub(super) fn mountpoint_identities<I>(
    workspace: I, owner: I, shared: Option<I>,
) -> (identities: (I, I, Option<I>))
    ensures identities == (workspace, owner, shared),
{
    (workspace, owner, shared)
}

/// Recheck the identity returned by the held read after the record matches.
pub(super) fn confirm_directory<I, E, Confirm: FnOnce(&I) -> Result<bool, E>>(
    record_matches: bool, held_identity: &I, confirm: Confirm,
) -> (result: Result<bool, E>)
    requires record_matches ==> confirm.requires((held_identity,)),
    ensures
        !record_matches ==> result == Ok(false),
        record_matches ==> confirm.ensures((held_identity,), result),
{
    if record_matches { confirm(held_identity) } else { Ok(false) }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParentObservation {
    SameInstance,
    DifferentInstance,
    Unavailable,
}

/// Keep an unavailable lookup distinct from a positive observation of PID reuse.
pub(super) fn classify_parent(
    expected: &str, observed: Option<&str>,
) -> (result: ParentObservation)
    ensures
        result is Unavailable <==> observed.is_none(),
        result is SameInstance <==> (observed matches Some(start) && start@ == expected@),
        result is DifferentInstance <==> (observed matches Some(start) && start@ != expected@),
{
    match observed {
        Some(start) if start == expected => ParentObservation::SameInstance,
        Some(_) => ParentObservation::DifferentInstance,
        None => ParentObservation::Unavailable,
    }
}

}
