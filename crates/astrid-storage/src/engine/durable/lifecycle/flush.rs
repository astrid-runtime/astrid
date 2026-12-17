//! Ordering for the durable engine's explicit flush.
use vstd::prelude::*;

verus! {

/// Acknowledge only after the authority flush and the index checkpoint.
pub(super) fn authority_then_checkpoint<S, E, Checkpoint>(
    authority: Result<(), E>, state: S, checkpoint: Checkpoint,
) -> (result: Result<(), E>)
    where Checkpoint: FnOnce(S) -> Result<(), E>,
    requires authority.is_ok() ==> checkpoint.requires((state,)),
    ensures match authority {
        Err(error) => result == Err(error),
        Ok(()) => checkpoint.ensures((state,), result),
    },
{
    authority?;
    checkpoint(state)
}

}
