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

/// Continue serving only if the parent observation and callback both succeeded.
#[must_use]
pub fn provider_may_serve(parent_current: bool, callback_healthy: bool) -> (serve: bool)
    ensures serve == (parent_current && callback_healthy),
{
    parent_current && callback_healthy
}

/// Invoke a startup operation only after a successful current-parent observation.
pub fn start_for_current_parent<T, Start: FnOnce() -> T>(
    parent_current: bool, start: Start,
) -> (result: Option<T>)
    requires parent_current ==> start.requires(()),
    ensures
        !parent_current ==> result.is_none(),
        parent_current ==> (result matches Some(value) && start.ensures((), value)),
{
    if parent_current { Some(start()) } else { None }
}

}
