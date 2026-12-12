//! Interpret the native cleanup observation without discarding its failure.

use vstd::prelude::*;

verus! {

pub(super) enum CleanupOutcome<E> {
    Clean,
    Failed(E),
    Lingering,
}

/// A missing join observation leaves ownership with the cleanup task.
pub(super) fn classify<E, J, Decode: FnOnce(J) -> E>(
    joined: Option<Result<Result<(), E>, J>>, decode: Decode,
) -> (out: CleanupOutcome<E>)
    requires forall|error: J| joined == Some(Err(error)) ==> decode.requires((error,)),
    ensures match joined {
        None => out is Lingering,
        Some(Ok(Ok(()))) => out is Clean,
        Some(Ok(Err(error))) => out == CleanupOutcome::Failed(error),
        Some(Err(error)) => out matches CleanupOutcome::Failed(failure)
            && decode.ensures((error,), failure),
    },
{
    match joined {
        None => CleanupOutcome::Lingering,
        Some(Ok(Ok(()))) => CleanupOutcome::Clean,
        Some(Ok(Err(error))) => CleanupOutcome::Failed(error),
        Some(Err(error)) => CleanupOutcome::Failed(decode(error)),
    }
}

}
