//! Guard removal of recovery artifacts with active-file identity and durability checks.
use vstd::prelude::*;

verus! {

#[cfg(any(windows,verus_keep_ghost))]
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(super) enum RestoreState { NotRequired, Required }

/// Keep rollback pending until the old active name has been restored and synced.
#[cfg(any(windows,verus_keep_ghost))]
pub(super) fn finish_rollback<E,R,S,C>(state:&mut RestoreState,restore:R,sync:S,cleanup:C)
    -> (out:Result<(),E>)
    where R:FnOnce()->Result<(),E>, S:FnOnce()->Result<(),E>, C:FnOnce()->Result<(),E>,
    requires *old(state) is Required ==> restore.requires(()) && sync.requires(()) && cleanup.requires(()),
    ensures out.is_err() ==> *final(state)==*old(state),
        out.is_ok() ==> *final(state) is NotRequired,
        *old(state) is Required && out.is_ok() ==> restore.ensures((),Ok(()))
            && sync.ensures((),Ok(())) && cleanup.ensures((),Ok(())),
{
    if matches!(*state,RestoreState::Required) {
        restore()?;
        sync()?;
        cleanup()?;
        *state=RestoreState::NotRequired;
    }
    Ok(())
}

pub(super) enum CleanupError<E> {
    BeforeRemoval(E),
    Removing(E),
}

/// Use the retained handle to check and synchronize the active name before
/// letting the caller remove any recovery sibling.
pub(super) fn cleanup_confirmed<T,E,B,S,A,R>(
    file:&T,before:B,sync:S,after:A,remove:R,
) -> (out:Result<(),CleanupError<E>>)
    where B:FnOnce(&T)->Result<(),E>, S:FnOnce(&T)->Result<(),E>,
        A:FnOnce(&T)->Result<(),E>, R:FnOnce()->Result<(),E>,
    requires before.requires((file,)),
        before.ensures((file,),Ok(())) ==> sync.requires((file,)),
        before.ensures((file,),Ok(())) && sync.ensures((file,),Ok(())) ==> after.requires((file,)),
        before.ensures((file,),Ok(())) && sync.ensures((file,),Ok(()))
            && after.ensures((file,),Ok(())) ==> remove.requires(()),
    ensures match out {
        Ok(())=>before.ensures((file,),Ok(())) && sync.ensures((file,),Ok(()))
            && after.ensures((file,),Ok(())) && remove.ensures((),Ok(())),
        Err(CleanupError::BeforeRemoval(error))=>before.ensures((file,),Err(error))
            || (before.ensures((file,),Ok(())) && sync.ensures((file,),Err(error)))
            || (before.ensures((file,),Ok(())) && sync.ensures((file,),Ok(()))
                && after.ensures((file,),Err(error))),
        Err(CleanupError::Removing(error))=>before.ensures((file,),Ok(()))
            && sync.ensures((file,),Ok(())) && after.ensures((file,),Ok(()))
            && remove.ensures((),Err(error)),
    },
{
    match before(file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(CleanupError::BeforeRemoval(error)),
    }
    match sync(file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(CleanupError::BeforeRemoval(error)),
    }
    match after(file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(CleanupError::BeforeRemoval(error)),
    }
    match remove() {
        Ok(_value)=>{ assert(_value==()); Ok(()) },
        Err(error)=>Err(CleanupError::Removing(error)),
    }
}

}
