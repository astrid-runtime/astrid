//! Compare a provider launch's parent identity with the current OS observation.
use vstd::prelude::*;

verus! {

/// Require positive liveness and a present, exact process-start identity.
#[must_use]
pub fn provider_parent_is_current(
    alive: bool, expected: Option<&str>, observed: Option<&str>,
) -> (current: bool)
    ensures current == (alive && match (expected, observed) {
        (Some(expected), Some(observed)) => expected@ == observed@,
        _ => false,
    }),
{
    if !alive { return false; }
    match (expected, observed) {
        (Some(expected), Some(observed)) => expected == observed,
        _ => false,
    }
}

}
