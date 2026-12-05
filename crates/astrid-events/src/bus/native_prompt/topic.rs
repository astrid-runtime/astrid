//! Classify the address excluded from all general IPC publication.
use vstd::prelude::*;

verus! {

pub(super) fn is_private_prompt(topic: &str, canonical: &str) -> (private: bool)
    ensures private == (topic@ == canonical@),
{
    topic == canonical
}

/// An offered frame may carry only the original request's lifetime.
pub(super) fn matches_request(request: u128, lease: u128) -> (matched: bool)
    ensures matched == (request == lease),
{
    request == lease
}

}
