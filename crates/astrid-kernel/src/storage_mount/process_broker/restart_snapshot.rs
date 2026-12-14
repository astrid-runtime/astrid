//! Admit only a complete, bounded mount-table observation for restart recovery.
use vstd::prelude::*;

verus! {

pub(super) const SNAPSHOT_ATTEMPTS: u8 = 4;

pub(super) fn complete_count(written: usize, capacity: usize) -> (complete: bool)
    ensures complete == (0 < written && written < capacity),
{
    written != 0 && written < capacity
}

/// Stop at the first complete observation or observation error.
pub(super) fn observe_snapshot<T, E, Read: Fn(u8) -> Result<Option<T>, E>>(
    read: Read,
) -> (out: Result<Option<T>, E>)
    requires forall|i: u8| i < SNAPSHOT_ATTEMPTS ==> read.requires((i,)),
    ensures match out {
        Ok(None) => forall|i: u8| i < SNAPSHOT_ATTEMPTS ==> #[trigger] read.ensures((i,), Ok(None)),
        _ => exists|i: u8| i < SNAPSHOT_ATTEMPTS && #[trigger] read.ensures((i,), out)
            && forall|j: u8| j < i ==> #[trigger] read.ensures((j,), Ok(None)),
    },
{
    let mut attempt = 0;
    while attempt < SNAPSHOT_ATTEMPTS
        invariant attempt <= SNAPSHOT_ATTEMPTS,
            forall|i: u8| i < SNAPSHOT_ATTEMPTS ==> read.requires((i,)),
            forall|j: u8| j < attempt ==> #[trigger] read.ensures((j,), Ok(None)),
        decreases SNAPSHOT_ATTEMPTS - attempt,
    {
        let observed = read(attempt);
        if !matches!(observed, Ok(None)) {
            assert(read.ensures((attempt,), observed));
            return observed;
        }
        assert(read.ensures((attempt,), Ok(None)));
        attempt = attempt.saturating_add(1);
    }
    Ok(None)
}

}
