//! Bound an export read by the sampled retained count.

use vstd::prelude::*;

verus! {
pub(crate) fn available(count: u64, from: u64, limit: u32) -> (entries: u32)
    ensures
        entries <= limit,
        from <= count ==> from as int + entries as int <= count as int,
        entries as int == if from >= count {
            0int
        } else if (count as int - from as int) < limit as int {
            count as int - from as int
        } else {
            limit as int
        },
{
    let remaining = count.saturating_sub(from);
    if remaining < u64::from(limit) {
        // The branch proves remaining is below the u32 page limit.
        #[allow(clippy::cast_possible_truncation)]
        let bounded = remaining as u32;
        bounded
    } else {
        limit
    }
}
}
