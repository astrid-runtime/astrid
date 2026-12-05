//! Carry the selected image forward only if the archive observations match.

use vstd::prelude::*;

verus! {

pub(super) fn private_readonly(links: u64, readonly: bool) -> (accepted: bool)
    ensures accepted <==> links == 0 && readonly,
{
    links == 0 && readonly
}

pub(super) fn admit<T, E>(
    image: T,
    remaining: u64,
    extra: usize,
    digest_matches: bool,
    refusal: E,
) -> (decision: Result<T, E>)
    ensures decision == if remaining == 0 && extra == 0 && digest_matches {
        Ok(image)
    } else {
        Err(refusal)
    },
{
    if remaining == 0 && extra == 0 && digest_matches {
        Ok(image)
    } else {
        Err(refusal)
    }
}

}
