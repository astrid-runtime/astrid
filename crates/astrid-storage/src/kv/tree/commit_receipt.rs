//! Validate an engine receipt against the submitted KV transaction.
use crate::storage_model::{ObjectId, RootState};
use vstd::prelude::*;

verus! {
pub(super) enum Mismatch {
    Commit,
    Generation,
}

pub(super) fn validate(expected: Option<RootState>, commit: ObjectId, root: RootState)
    -> (out: Result<RootState, Mismatch>)
    ensures out == if root.commit != commit { Err(Mismatch::Commit) }
        else if root.generation.value() as int != match expected {
            Some(prior) => prior.generation.value() as int + 1,
            None => 0int,
        } { Err(Mismatch::Generation) }
        else { Ok(root) },
{
    if !root.commit.same(&commit) {
        return Err(Mismatch::Commit);
    }
    let generation = match expected {
        Some(prior) => prior.generation.get().checked_add(1),
        None => Some(0),
    };
    match generation {
        Some(generation) if root.generation.get() == generation => Ok(root),
        _ => Err(Mismatch::Generation),
    }
}
}
