//! The last guard may close only the projection it was issued for.
use vstd::prelude::*;

verus! {

pub(super) fn begin_close(previous_refs: u64, matches_cache: bool) -> (admitted: bool)
    ensures admitted == (previous_refs == 1 && matches_cache),
{
    previous_refs == 1 && matches_cache
}

/// Only a selected entry without a cleanup fence may be reused.
pub(super) fn reuse_projection<P>(selected: Option<P>, cleanup_failed: bool)
    -> (reusable: Option<P>)
    ensures reusable == if cleanup_failed { None } else { selected },
{
    if cleanup_failed { None } else { selected }
}

/// Retain the selected projection only after observing its providers.
pub(super) fn retain_live_projection<P: ?Sized, E, Closed, Observe, Retain>(
    selected: &P, closing: bool, closed: Closed, observe: Observe, retain: Retain,
) -> (result: Result<(), E>)
    where Closed: FnOnce() -> E, Observe: FnOnce(&P) -> Result<(), E>, Retain: FnOnce(&P),
    requires closing ==> closed.requires(()),
        !closing ==> observe.requires((selected,)),
        !closing && observe.ensures((selected,), Ok(())) ==> retain.requires((selected,)),
    ensures if closing { result matches Err(error) && closed.ensures((), error) } else {
        observe.ensures((selected,), result)
            && (result.is_ok() ==> retain.ensures((selected,), ()))
    },
{
    if closing {
        return Err(closed());
    }
    observe(selected)?;
    retain(selected);
    Ok(())
}

/// Publish a mount handle only after retaining the exact selected projection.
pub(super) fn retain_then_publish<P, E, R, Retain, Publish>(
    selected: P, retain: Retain, publish: Publish,
) -> (result: Result<R, E>)
    where Retain: FnOnce(&P) -> Result<(), E>, Publish: FnOnce(P) -> R,
    requires retain.requires((&selected,)),
        retain.ensures((&selected,), Ok(())) ==> publish.requires((selected,)),
    ensures match result {
        Ok(handle) => retain.ensures((&selected,), Ok(()))
            && publish.ensures((selected,), handle),
        Err(error) => retain.ensures((&selected,), Err(error)),
    },
{
    retain(&selected)?;
    Ok(publish(selected))
}

/// Remove only the observed cache row after successful cleanup.
pub(super) fn evict_if_closed<P: ?Sized, Evict>(
    selected: &P, cleanup_ok: bool, matches_cache: bool, evict: Evict,
) -> (evicted: bool)
    where Evict: FnOnce(&P),
    requires cleanup_ok && matches_cache ==> evict.requires((selected,)),
    ensures evicted == (cleanup_ok && matches_cache),
        evicted ==> evict.ensures((selected,), ()),
{
    if !remove_closed_projection(cleanup_ok, matches_cache) {
        return false;
    }
    evict(selected);
    true
}

pub(super) fn remove_closed_projection(cleanup_ok: bool, matches_cache: bool) -> (remove: bool)
    ensures remove == (cleanup_ok && matches_cache),
{
    cleanup_ok && matches_cache
}

}
