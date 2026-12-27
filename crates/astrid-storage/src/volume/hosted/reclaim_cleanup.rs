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

/// Return the retained source only after the active name resolves to that
/// same locked handle. Each phase may require the preceding checks to succeed.
#[allow(clippy::question_mark, reason = "Verus uses the explicit Result branch facts")]
pub(super) fn promote_locked<T,E,L,C,P,A>(
    file:T,lock:L,check_source:C,promote:P,check_active:A,
) -> (out:Result<T,E>)
    where L:FnOnce(&T)->Result<(),E>, C:FnOnce(&T)->Result<(),E>,
        P:FnOnce(&T)->Result<(),E>, A:FnOnce(&T)->Result<(),E>,
    requires lock.requires((&file,)),
        lock.ensures((&file,),Ok(())) ==> check_source.requires((&file,)),
        lock.ensures((&file,),Ok(())) && check_source.ensures((&file,),Ok(()))
            ==> promote.requires((&file,)),
        lock.ensures((&file,),Ok(())) && check_source.ensures((&file,),Ok(()))
            && promote.ensures((&file,),Ok(())) ==> check_active.requires((&file,)),
    ensures match out {
        Ok(handle)=>handle==file && lock.ensures((&file,),Ok(()))
            && check_source.ensures((&file,),Ok(())) && promote.ensures((&file,),Ok(()))
            && check_active.ensures((&file,),Ok(())),
        Err(error)=>lock.ensures((&file,),Err(error))
            || (lock.ensures((&file,),Ok(())) && check_source.ensures((&file,),Err(error)))
            || (lock.ensures((&file,),Ok(())) && check_source.ensures((&file,),Ok(()))
                && (promote.ensures((&file,),Err(error)) || (promote.ensures((&file,),Ok(()))
                    && check_active.ensures((&file,),Err(error))))),
    },
{
    match lock(&file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(error),
    }
    match check_source(&file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(error),
    }
    match promote(&file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(error),
    }
    match check_active(&file) {
        Ok(_value)=>{ assert(_value==()); Ok(file) },
        Err(error)=>Err(error),
    }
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

/// Confirm the namespace before acknowledging the selected container's bytes.
pub(super) fn sync_published<S,E,N,D>(state:S,namespace:N,durable:D)
    -> (out:Result<(),E>)
    where N:FnOnce(S)->Result<S,E>, D:FnOnce(S)->Result<(),E>,
    requires namespace.requires((state,)),
        forall|prepared:S| namespace.ensures((state,), Ok(prepared))
            ==> #[trigger] durable.requires((prepared,)),
    ensures (out matches Err(error) && namespace.ensures((state,),Err(error)))
        || exists|prepared:S| #[trigger] namespace.ensures((state,),Ok(prepared))
            && #[trigger] durable.ensures((prepared,),out),
{
    let prepared=namespace(state)?;
    let result=durable(prepared);
    proof {
        assert(exists|witness:S| #[trigger] namespace.ensures((state,),Ok(witness))
            && #[trigger] durable.ensures((witness,),result)) by {
            assert(namespace.ensures((state,),Ok(prepared)));
            assert(durable.ensures((prepared,),result));
        }
    }
    result
}

}
