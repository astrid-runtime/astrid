//! Correlate decoded native admin responses before returning a result.

use vstd::prelude::*;

verus! {

pub(super) fn matches_topic(expected: &str, actual: &str) -> (matches: bool)
    ensures matches == (expected@ == actual@),
{
    expected == actual
}

pub(super) fn matches_request(expected: &str, actual: Option<&str>) -> (matches: bool)
    ensures matches == (actual matches Some(id) && id@ == expected@),
{
    match actual {
        Some(id) => expected == id,
        None => false,
    }
}

/// Return the decoded body unchanged, only for its own request ID.
pub(super) fn select_body<Body>(expected: &str, actual: Option<&str>, body: Body)
    -> (selected: Option<Body>)
    ensures
        selected == if actual matches Some(id) && id@ == expected@ {
            Some(body)
        } else {
            None
        },
{
    if matches_request(expected, actual) { Some(body) } else { None }
}

}
