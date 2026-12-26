//! The last guard may close only the projection it was issued for.
use vstd::prelude::*;

verus! {

/// A full cache row cannot account for another mount handle.
pub(super) fn increment_refs(previous: u64) -> (next: Option<u64>)
    ensures next == if previous == u64::MAX { None } else { Some((previous + 1) as u64) },
{
    previous.checked_add(1)
}

/// A stale release cannot wrap the reference count or manufacture another guard.
pub(super) fn decrement_refs(previous: u64) -> (next: Option<u64>)
    ensures next == if previous == 0 { None } else { Some((previous - 1) as u64) },
{
    previous.checked_sub(1)
}

/// Fence the original row before the native caller releases its cache guard.
pub(super) fn fence_last_reference<Cache, Key, P: ?Sized, Matches, Fence>(
    cache: &Cache, key: &Key, selected: &P, previous_refs: u64, matches: Matches, fence: Fence,
) -> (admitted: bool)
    where Matches: FnOnce(&Cache, &Key, &P) -> bool, Fence: FnOnce(&P),
    requires previous_refs == 1 ==> matches.requires((cache, key, selected)),
        previous_refs == 1 && matches.ensures((cache, key, selected), true)
            ==> fence.requires((selected,)),
    ensures previous_refs != 1 ==> !admitted,
        previous_refs == 1 ==> matches.ensures((cache, key, selected), admitted),
        admitted ==> fence.ensures((selected,), ()),
{
    if previous_refs != 1 || !matches(cache, key, selected) {
        return false;
    }
    fence(selected);
    true
}

/// The exact cached row admitted to final teardown.
pub(super) struct ClosingProjection<'a, P: ?Sized> {
    selected: &'a P,
}

impl<'a, P: ?Sized> ClosingProjection<'a, P> {
    pub(super) closed spec fn selected_spec(&self) -> &'a P { self.selected }

    pub(super) fn selected(&self) -> (selected: &'a P)
        ensures selected == self.selected_spec(),
    {
        self.selected
    }

    /// Allow eviction only after the admitted row reports completed teardown.
    pub(super) fn finish<Failed: FnOnce(&P)>(
        self, cleanup_ok: bool, failed: Failed,
    ) -> (completed: Option<&'a P>)
        requires !cleanup_ok ==> failed.requires((self.selected_spec(),)),
        ensures completed == if cleanup_ok { Some(self.selected_spec()) } else { None },
            !cleanup_ok ==> failed.ensures((self.selected_spec(),), ()),
    {
        if complete_teardown(self.selected, cleanup_ok, failed) {
            Some(self.selected)
        } else {
            None
        }
    }

}

/// Carry the exact retry destination across the native teardown awaits.
pub(super) struct ProjectionRetry<'a, P> {
    selected: Option<&'a P>,
}

impl<'a, P> ProjectionRetry<'a, P> {
    pub(super) closed spec fn target(&self) -> Option<&'a P> { self.selected }

    pub(super) fn arm(selected: &'a P) -> (retry: Self)
        ensures retry.target() == Some(selected),
    {
        Self { selected: Some(selected) }
    }

    /// Run after eviction has checked that its cache row still matches.
    pub(super) fn disarm(&mut self)
        ensures final(self).target().is_none(),
    {
        self.selected = None;
    }

    /// Consume an interrupted worker's retry destination at most once.
    pub(super) fn take(&mut self) -> (selected: Option<&'a P>)
        ensures selected == old(self).target(), final(self).target().is_none(),
    {
        self.selected.take()
    }
}

/// Consume one reference on the same row examined by the final-close gate.
pub(super) fn release_reference<'a, Cache, Key, P: ?Sized, Decrement, Matches, Fence>(
    cache: &Cache, key: &Key, selected: &'a P, decrement: Decrement, matches: Matches, fence: Fence,
) -> (outcome: Result<Option<ClosingProjection<'a, P>>, u64>)
    where Decrement: FnOnce(&P) -> Result<u64, u64>,
        Matches: FnOnce(&Cache, &Key, &P) -> bool, Fence: FnOnce(&P),
    requires decrement.requires((selected,)),
        decrement.ensures((selected,), Ok(1)) ==> matches.requires((cache, key, selected)),
        decrement.ensures((selected,), Ok(1)) && matches.ensures((cache, key, selected), true)
            ==> fence.requires((selected,)),
    ensures match outcome {
        Err(count) => decrement.ensures((selected,), Err(count)),
        Ok(closing) => exists|previous: u64|
            #[trigger] decrement.ensures((selected,), Ok(previous))
            && (previous != 1 ==> closing.is_none())
            && (previous == 1 ==> matches.ensures((cache, key, selected), closing.is_some()))
            && (closing matches Some(ticket) ==> ticket.selected_spec() == selected
                && fence.ensures((selected,), ())),
    },
{
    let previous = decrement(selected)?;
    let admitted = fence_last_reference(cache, key, selected, previous, matches, fence);
    let closing = if admitted { Some(ClosingProjection { selected }) } else { None };
    proof {
        assert(exists|count: u64| #[trigger] decrement.ensures((selected,), Ok(count))
            && (count != 1 ==> closing.is_none())
            && (count == 1 ==> matches.ensures((cache, key, selected), closing.is_some()))
            && (closing matches Some(ticket) ==> ticket.selected_spec() == selected
                && fence.ensures((selected,), ()))) by {
            assert(decrement.ensures((selected,), Ok(previous)));
        }
    }
    Ok(closing)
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
    where Closed: FnOnce() -> E, Observe: FnOnce(&P) -> Result<(), E>, Retain: FnOnce(&P) -> Result<(), E>,
    requires closing ==> closed.requires(()),
        !closing ==> observe.requires((selected,)),
        !closing && observe.ensures((selected,), Ok(())) ==> retain.requires((selected,)),
    ensures if closing { result matches Err(error) && closed.ensures((), error) } else {
        (result.is_err() && observe.ensures((selected,), result))
            || (observe.ensures((selected,), Ok(())) && retain.ensures((selected,), result))
    },
{
    if closing {
        return Err(closed());
    }
    observe(selected)?;
    retain(selected)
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

/// Preserve a failed teardown as a retry fence on the original row.
pub(super) fn complete_teardown<P: ?Sized, Failed: FnOnce(&P)>(
    selected: &P, cleanup_ok: bool, failed: Failed,
) -> (can_evict: bool)
    requires !cleanup_ok ==> failed.requires((selected,)),
    ensures can_evict == cleanup_ok,
        !cleanup_ok ==> failed.ensures((selected,), ()),
{
    if !cleanup_ok {
        failed(selected);
    }
    cleanup_ok
}

/// Remove only the observed cache row after successful cleanup.
pub(super) fn evict_if_closed<M, K, P: ?Sized, Matches, Evict>(
    cache: M, key: &K, selected: &P, cleanup_ok: bool, matches: Matches, evict: Evict,
) -> (evicted: bool)
    where Matches: FnOnce(&M, &K, &P) -> bool, Evict: FnOnce(M, &K, &P),
    requires cleanup_ok ==> matches.requires((&cache, key, selected)),
        cleanup_ok && matches.ensures((&cache, key, selected), true) ==> evict.requires((cache, key, selected)),
    ensures !cleanup_ok ==> !evicted,
        cleanup_ok ==> matches.ensures((&cache, key, selected), evicted),
        evicted ==> evict.ensures((cache, key, selected), ()),
{
    if !cleanup_ok || !remove_closed_projection(cleanup_ok, matches(&cache, key, selected)) {
        return false;
    }
    evict(cache, key, selected);
    true
}

/// A retry may clear its fence only after removing its selected cache row.
pub(super) fn remove_then_clear_fence<M, K, P: ?Sized, Remove, Clear>(
    cache: M, key: &K, selected: &P, clear_fence: bool, remove: Remove, clear: Clear,
)
    where Remove: FnOnce(M, &K, &P), Clear: FnOnce(&P),
    requires remove.requires((cache, key, selected)),
        clear_fence && remove.ensures((cache, key, selected), ()) ==> clear.requires((selected,)),
    ensures remove.ensures((cache, key, selected), ()),
        clear_fence ==> clear.ensures((selected,), ()),
{
    remove(cache, key, selected);
    if clear_fence {
        clear(selected);
    }
}

pub(super) fn remove_closed_projection(cleanup_ok: bool, matches_cache: bool) -> (remove: bool)
    ensures remove == (cleanup_ok && matches_cache),
{
    cleanup_ok && matches_cache
}

/// Remove each selected name with its exact saved bytes, in receipt order.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn remove_reclaim_receipts<N, B, E, Remove, Finish>(
    workspace: (N, B), owner: (N, B), shared: Option<(N, B)>, launch: (N, B),
    remove: Remove, finish: Finish,
) -> (result: Result<(), E>)
    where Remove: Fn((N, B)) -> Result<(), E>, Finish: FnOnce() -> Result<(), E>,
    requires remove.requires((workspace,)), remove.requires((owner,)),
        shared matches Some(receipt) ==> remove.requires((receipt,)),
        remove.requires((launch,)), finish.requires(()),
    ensures result.is_ok() ==>
        (exists|out: Result<(), E>| out.is_ok() && remove.ensures((workspace,), out))
        && (exists|out: Result<(), E>| out.is_ok() && remove.ensures((owner,), out))
        && (exists|out: Result<(), E>| out.is_ok() && remove.ensures((launch,), out))
        && finish.ensures((), result)
        && (shared matches Some(receipt) ==>
            (exists|out: Result<(), E>| out.is_ok() && remove.ensures((receipt,), out))),
{
    let workspace_result = remove(workspace);
    assert(remove.ensures((workspace,), workspace_result));
    let ghost workspace_outcome = workspace_result;
    workspace_result?;
    assert(workspace_outcome.is_ok());
    let owner_result = remove(owner);
    assert(remove.ensures((owner,), owner_result));
    let ghost owner_outcome = owner_result;
    owner_result?;
    assert(owner_outcome.is_ok());
    if let Some(receipt) = shared {
        let shared_result = remove(receipt);
        assert(remove.ensures((receipt,), shared_result));
        let ghost shared_outcome = shared_result;
        shared_result?;
        assert(shared_outcome.is_ok());
    }
    let result = remove(launch);
    assert(remove.ensures((launch,), result));
    let ghost launch_outcome = result;
    result?;
    assert(launch_outcome.is_ok());
    finish()
}

/// Reconcile the selected root before retiring its durable records.
/// An observed root without an intent remains untouched.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn finish_reclaim_root<T, E, Drain, Remove, Retire, Missing>(
    target: &T, present: bool, has_intent: bool, drain: Drain, remove: Remove,
    retire: Retire, missing: Missing,
) -> (result: Result<(), E>)
    where Drain: FnOnce(&T) -> Result<(), E>, Remove: FnOnce(&T) -> Result<(), E>,
        Retire: FnOnce(&T) -> Result<(), E>, Missing: FnOnce() -> E,
    requires
        present && has_intent ==> drain.requires((target,)),
        present && has_intent && drain.ensures((target,), Ok(())) ==> remove.requires((target,)),
        !present || (present && has_intent && drain.ensures((target,), Ok(()))
            && remove.ensures((target,), Ok(()))) ==> retire.requires((target,)),
        present && !has_intent ==> missing.requires(()),
    ensures
        present && !has_intent ==> (result matches Err(error) && missing.ensures((), error)),
        result.is_ok() ==> retire.ensures((target,), result)
            && (present ==> has_intent && drain.ensures((target,), Ok(()))
                && remove.ensures((target,), Ok(()))),
{
    if present {
        if !has_intent {
            return Err(missing());
        }
        let drained = drain(target);
        assert(drain.ensures((target,), drained));
        let ghost observation = drained;
        drained?;
        assert(observation.is_ok());
        let removed = remove(target);
        assert(remove.ensures((target,), removed));
        let ghost removal = removed;
        removed?;
        assert(removal.is_ok());
    }
    retire(target)
}

}
