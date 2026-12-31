//! A response can close only its own durable request within the selected chain.

use vstd::prelude::*;

verus! {

pub(super) fn linked(
    request: u128, reference: Option<u128>, sequence: u64, reply_sequence: u64,
    same_run: bool, same_uid: bool, same_actor: bool,
) -> (matches: bool)
    ensures matches == (reference == Some(request) && sequence == reply_sequence
        && same_run && same_uid && same_actor),
{
    reference == Some(request) && sequence == reply_sequence
        && same_run && same_uid && same_actor
}

/// A deletion plan may be published only after every selected request is matched.
pub(crate) fn allow_prune(pending: usize) -> (allowed: bool)
    ensures allowed == (pending == 0),
{
    pending == 0
}

/// The last relevant signed event determines whether the request is pending.
pub(crate) fn project(prior: bool, request: bool, linked_response: bool)
    -> (pending: bool)
    requires !(request && linked_response),
    ensures pending == (request || (prior && !linked_response)),
{
    if request { true } else if linked_response { false } else { prior }
}

/// A response's attribution comes from its request receipt, even if that
/// receipt explicitly recorded an unresolved principal.
pub fn response_attribution<T>(receipt: Option<T>) -> (pinned: Option<T>)
    ensures pinned == receipt,
{
    receipt
}

/// Use the original request identity whenever it accompanies the response.
pub fn select_response_identity<T>(recorded: Option<T>, fallback: T) -> (identity: T)
    ensures identity == match recorded { Some(original) => original, None => fallback },
{
    match recorded {
        Some(original) => original,
        None => fallback,
    }
}

}
