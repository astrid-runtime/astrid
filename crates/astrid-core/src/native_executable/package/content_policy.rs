//! Decide whether a read from the held executable matches the admitted content.

use vstd::prelude::*;

verus! {

pub(super) fn matches(remaining: u64, extra: usize, digest_matches: bool) -> (accepted: bool)
    ensures accepted <==> remaining == 0 && extra == 0 && digest_matches,
{
    remaining == 0 && extra == 0 && digest_matches
}

}
