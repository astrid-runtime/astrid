//! Classify the address excluded from all general IPC publication.
use vstd::prelude::*;

verus! {

pub(super) fn is_private_prompt(topic: &str, canonical: &str) -> (private: bool)
    ensures private == (topic@ == canonical@),
{
    topic == canonical
}

}
