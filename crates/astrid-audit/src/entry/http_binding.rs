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

}
