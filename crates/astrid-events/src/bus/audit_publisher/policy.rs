//! Select the bus-bound audit publisher for exactly the reserved topic.
use vstd::prelude::*;

verus! {

pub(super) fn admitted(
    is_audit: bool,
    configured: bool,
    supplied_match: Option<bool>,
) -> (allowed: bool)
    ensures allowed == match supplied_match {
        Some(matched) => is_audit && configured && matched,
        None => !is_audit || !configured,
    },
{
    match supplied_match {
        Some(matched) => is_audit && configured && matched,
        None => !is_audit || !configured,
    }
}

}
