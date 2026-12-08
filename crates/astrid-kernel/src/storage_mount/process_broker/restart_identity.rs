//! Match the decoded launch record to the projection root observed at boot.

use vstd::prelude::*;

verus! {

pub(super) fn matches(
    version: u8,
    projection: u128,
    root_projection: u128,
    parent_pid: u32,
    valid_start_identity: bool,
) -> (matches: bool)
    ensures matches == (
        version == 1 && projection == root_projection && parent_pid > 1 && valid_start_identity
    ),
{
    version == 1 && projection == root_projection && parent_pid > 1 && valid_start_identity
}

}
