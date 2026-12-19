//! Validate an engine receipt against the submitted KV transaction.
use crate::storage_model::{ObjectId, RootState};
use vstd::prelude::*;

verus! {
pub(super) enum Mismatch {
    Commit,
    Generation,
}

pub(super) enum CommitResult<P> {
    Published {owner:P, root:RootState},
    Retry,
}

pub(super) enum SubmitError<E> {
    Engine(E),
    Receipt(Mismatch),
}

/// Submit the transaction once and release only the receipt that matches its captured target.
pub(super) fn submit<P,T,E,Commit,Conflict>(
    owner:P, expected:Option<RootState>, commit:ObjectId, transaction:T,
    publish:Commit, conflict:Conflict,
) -> (out:Result<CommitResult<P>,SubmitError<E>>)
    where Commit:FnOnce(T)->Result<RootState,E>, Conflict:FnOnce(&E)->bool,
    requires publish.requires((transaction,)),
        forall|error:&E| #[trigger] conflict.requires((error,)),
    ensures match out {
        Ok(CommitResult::Published {owner: admitted, root}) =>
            admitted == owner && publish.ensures((transaction,),Ok(root))
            && root.commit == commit && root.generation.value() as int == match expected {
                Some(prior) => prior.generation.value() as int + 1,
                None => 0int,
            },
        Ok(CommitResult::Retry) => exists|error:&E|
            #[trigger] publish.ensures((transaction,),Err(*error)) && conflict.ensures((error,),true),
        Err(SubmitError::Engine(error)) =>
            publish.ensures((transaction,),Err(error)) && conflict.ensures((&error,),false),
        Err(SubmitError::Receipt(mismatch)) => exists|root:RootState|
            #[trigger] publish.ensures((transaction,),Ok(root)) && match mismatch {
                Mismatch::Commit => root.commit != commit,
                Mismatch::Generation => root.commit == commit && root.generation.value() as int != match expected {
                    Some(prior) => prior.generation.value() as int + 1,
                    None => 0int,
                },
            },
    },
{
    match publish(transaction) {
        Ok(root) => match validate(expected,commit,root) {
            Ok(root) => Ok(CommitResult::Published {owner,root}),
            Err(mismatch) => Err(SubmitError::Receipt(mismatch)),
        },
        Err(error) => {
            if conflict(&error) {
                assert(exists|cause:&E|
                    #[trigger] publish.ensures((transaction,),Err(*cause)) && conflict.ensures((cause,),true));
                Ok(CommitResult::Retry)
            } else {
                Err(SubmitError::Engine(error))
            }
        },
    }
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
