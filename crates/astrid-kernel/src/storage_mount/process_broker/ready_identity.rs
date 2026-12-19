//! Validate the decoded readiness identity before authenticating its challenge.

use vstd::prelude::*;

verus! {

pub(super) fn matches(
    schema: u16,
    expected_schema: u16,
    provider: &str,
    expected_provider: &str,
    mount: u128,
    expected_mount: u128,
    control_path_matches: bool,
) -> (accepted: bool)
    ensures accepted == (
        schema == expected_schema && provider@ == expected_provider@
        && mount == expected_mount && control_path_matches
    ),
{
    schema == expected_schema && provider == expected_provider
        && mount == expected_mount && control_path_matches
}

}
