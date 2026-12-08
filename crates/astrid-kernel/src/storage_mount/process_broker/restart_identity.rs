//! Match the decoded launch record to the projection root observed at boot.

use vstd::prelude::*;

verus! {

pub(super) fn matches(
    version: u8,
    projection: u128,
    root_projection: u128,
    parent_pid: u32,
    valid_start_identity: bool,
    recorded_directory_matches: bool,
) -> (matches: bool)
    ensures matches == (
        version == 2 && projection == root_projection && parent_pid > 1 && valid_start_identity
        && recorded_directory_matches
    ),
{
    version == 2 && projection == root_projection && parent_pid > 1 && valid_start_identity
        && recorded_directory_matches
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
