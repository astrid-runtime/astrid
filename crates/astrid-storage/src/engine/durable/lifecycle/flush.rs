//! Ordering for the durable engine's explicit flush.
use vstd::prelude::*;

verus! {

/// Reject a WAL on any backing other than the canonical files' backing.
pub(super) fn validate_wal_backing<E>(matches: bool, mismatch: E) -> (out: Result<(), E>)
    ensures out == if matches { Ok(()) } else { Err(mismatch) },
{
    if matches { Ok(()) } else { Err(mismatch) }
}

/// Admit a container fence only when all authority files use that backing.
pub(super) fn validate_authority_backing<E>(
    arena_matches: bool, roots_match: bool, representations_match: bool, mismatch: E,
) -> (out: Result<(), E>)
    ensures out == if arena_matches && roots_match && representations_match { Ok(()) } else { Err(mismatch) },
{
    if arena_matches && roots_match && representations_match { Ok(()) } else { Err(mismatch) }
}

/// Validate and then carry the same selected container into the direct
/// authority barriers. An absent container denotes native file backing.
pub(super) fn retain_flush_backing<V, E, Check>(
    volume: Option<V>, check: Check,
) -> (out: Result<Option<V>, E>)
    where Check: FnOnce(&Option<V>) -> Result<(), E>,
    requires check.requires((&volume,)),
    ensures match out {
        Ok(selected) => selected == volume && check.ensures((&volume,), Ok(())),
        Err(error) => check.ensures((&volume,), Err(error)),
    },
{
    check(&volume)?;
    Ok(volume)
}

/// Fence the retained container when the engine is volume-backed.
pub(super) fn flush_selected_volume<V, E, Sync>(
    volume: Option<V>, sync: Sync,
) -> (out: Result<(), E>)
    where Sync: FnOnce(V) -> Result<(), E>,
    requires volume matches Some(selected) ==> sync.requires((selected,)),
    ensures match volume {
        Some(selected) => sync.ensures((selected,), out),
        None => out == Ok(()),
    },
{
    match volume {
        Some(selected) => sync(selected),
        None => Ok(()),
    }
}

/// Carry the state that completed the authority barrier into checkpointing.
pub(super) fn flush_then_checkpoint<S, E, Authority, Checkpoint>(
    state: S, authority: Authority, checkpoint: Checkpoint,
) -> (out: Result<(), E>)
    where Authority: FnOnce(S) -> Result<S, E>, Checkpoint: FnOnce(S) -> Result<(), E>,
    requires
        authority.requires((state,)),
        forall|flushed: S| #[trigger] authority.ensures((state,), Ok(flushed))
            ==> checkpoint.requires((flushed,)),
    ensures
        (exists|error: E| out == Err(error) && #[trigger] authority.ensures((state,), Err(error)))
        || (exists|flushed: S| #[trigger] authority.ensures((state,), Ok(flushed))
            && checkpoint.ensures((flushed,), out)),
{
    let completed = authority(state);
    let ghost observed = completed;
    match completed {
        Ok(flushed) => {
            let ghost selected = flushed;
            let out = checkpoint(flushed);
            proof {
                assert(authority.ensures((state,), observed));
                assert(observed == Ok(selected));
            }
            out
        },
        Err(error) => Err(error),
    }
}

/// Order the direct authority barriers before the index checkpoint.
pub(super) fn flush_direct_authority<E, Arena, Retain, Roots, Volume>(
    arena: Arena, retain: Retain, roots: Roots, volume: Volume,
) -> (out: Result<(), E>)
    where Arena: FnOnce() -> Result<(), E>, Retain: FnOnce() -> Result<(), E>,
        Roots: FnOnce() -> Result<(), E>, Volume: FnOnce() -> Result<(), E>,
    requires
        arena.requires(()),
        (exists|success: Result<(), E>| #[trigger] arena.ensures((), success) && success.is_ok()) ==> retain.requires(()),
        (exists|success: Result<(), E>| #[trigger] arena.ensures((), success) && success.is_ok()) && (exists|success: Result<(), E>| #[trigger] retain.ensures((), success) && success.is_ok()) ==> roots.requires(()),
        (exists|success: Result<(), E>| #[trigger] arena.ensures((), success) && success.is_ok()) && (exists|success: Result<(), E>| #[trigger] retain.ensures((), success) && success.is_ok())
            && (exists|success: Result<(), E>| #[trigger] roots.ensures((), success) && success.is_ok()) ==> volume.requires(()),
    ensures
        out.is_ok() ==> {
            &&& (exists|success: Result<(), E>| #[trigger] arena.ensures((), success) && success.is_ok())
            &&& (exists|success: Result<(), E>| #[trigger] retain.ensures((), success) && success.is_ok())
            &&& (exists|success: Result<(), E>| #[trigger] roots.ensures((), success) && success.is_ok())
            &&& (exists|success: Result<(), E>| #[trigger] volume.ensures((), success) && success.is_ok())
        },
        out matches Err(error) ==> {
            ||| arena.ensures((), Err(error))
            ||| (exists|success: Result<(), E>| #[trigger] arena.ensures((), success) && success.is_ok()) && retain.ensures((), Err(error))
            ||| (exists|success: Result<(), E>| #[trigger] arena.ensures((), success) && success.is_ok()) && (exists|success: Result<(), E>| #[trigger] retain.ensures((), success) && success.is_ok())
                && roots.ensures((), Err(error))
            ||| (exists|success: Result<(), E>| #[trigger] arena.ensures((), success) && success.is_ok()) && (exists|success: Result<(), E>| #[trigger] retain.ensures((), success) && success.is_ok())
                && (exists|success: Result<(), E>| #[trigger] roots.ensures((), success) && success.is_ok()) && volume.ensures((), Err(error))
        },
{
    let arena_result = arena();
    let ghost arena_observed = arena_result;
    arena_result?;
    assert(arena_observed.is_ok());
    let retained = retain();
    let ghost retain_observed = retained;
    retained?;
    assert(retain_observed.is_ok());
    let roots_result = roots();
    let ghost roots_observed = roots_result;
    roots_result?;
    assert(roots_observed.is_ok());
    let result = volume();
    assert(volume.ensures((), result));
    result
}

}
