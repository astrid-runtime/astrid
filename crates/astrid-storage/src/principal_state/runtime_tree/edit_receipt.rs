//! Publish the active receipt and retire its exact intent before acknowledging.
use vstd::prelude::*;

verus! {

pub(super) fn flush_after_replace<E, Flush>(
    replaced: Result<(), E>, flush: Flush,
) -> (result: Result<(), E>)
    where Flush: FnOnce() -> Result<(), E>,
    requires replaced.is_ok() ==> flush.requires(()),
    ensures match replaced {
        Ok(()) => flush.ensures((), result),
        Err(error) => result == Err(error),
    },
{
    match replaced {
        Ok(()) => flush(),
        Err(error) => Err(error),
    }
}

}
