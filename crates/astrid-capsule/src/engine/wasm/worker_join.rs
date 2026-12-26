//! Select the tracked worker and release its slot only after a join completes.

use vstd::prelude::*;

verus! {

pub(super) fn joined_index(len: usize) -> (index: Option<usize>)
    ensures
        index.is_some() == (len != 0),
        index matches Some(i) ==> i + 1 == len,
{
    if len == 0 { None } else { Some(len - 1) }
}

pub(super) fn release_joined<T>(workers: &mut Vec<T>, completed: bool) -> (removed: Option<T>)
    ensures
        if completed && old(workers)@.len() > 0 {
            removed == Some(old(workers)@.last())
                && final(workers)@ == old(workers)@.drop_last()
        } else {
            removed.is_none() && final(workers)@ == old(workers)@
        },
{
    if completed { workers.pop() } else { None }
}

pub(super) fn after_workers_join<R, W, S, F: FnOnce() -> R>(
    workers: &[W],
    services: &[S],
    finish: F,
) -> (result: Option<R>)
    requires workers@.len() == 0 && services@.len() == 0 ==> finish.requires(()),
    ensures
        result.is_some() == (workers@.len() == 0 && services@.len() == 0),
        result matches Some(value) ==> finish.ensures((), value),
{
    if workers.is_empty() && services.is_empty() { Some(finish()) } else { None }
}

/// Observe completion for each Store-owning worker before declaring quiescence.
pub(super) fn all_workers_finished<W, F: Fn(&W) -> bool>(
    workers: &[W], finished: F,
) -> (done: bool)
    requires forall|worker: &W| #[trigger] finished.requires((worker,)),
    ensures
        done ==> forall|i: int| 0 <= i < workers@.len()
            ==> #[trigger] finished.ensures((&workers@[i],), true),
        !done ==> exists|i: int| 0 <= i < workers@.len()
            && #[trigger] finished.ensures((&workers@[i],), false),
{
    let mut index = 0;
    while index < workers.len()
        invariant
            index <= workers@.len(),
            forall|worker: &W| #[trigger] finished.requires((worker,)),
            forall|i: int| 0 <= i < index
                ==> #[trigger] finished.ensures((&workers@[i],), true),
        decreases workers@.len() - index,
    {
        if !finished(&workers[index]) {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(verus_keep_ghost)]
fn quiescence_observes_each_selected_worker(workers: &[u64], completed_through: u64)
    -> (done: bool)
    ensures done == (forall|i: int| 0 <= i < workers@.len()
        ==> #[trigger] workers@[i] <= completed_through),
{
    let observe = |worker: &u64| -> (finished: bool)
        ensures finished == (*worker <= completed_through),
    { *worker <= completed_through };
    let done = all_workers_finished(workers, observe);
    proof {
        if done {
            assert forall|i: int| 0 <= i < workers@.len()
                implies #[trigger] workers@[i] <= completed_through by {
                assert(observe.ensures((&workers@[i],), true));
            };
        } else {
            let pending = choose|i: int| 0 <= i < workers@.len()
                && #[trigger] observe.ensures((&workers@[i],), false);
            assert(workers@[pending] > completed_through);
        }
    }
    done
}

/// Select the exact pool kept in the engine during asynchronous retirement.
pub(super) fn retained_pool<P>(self_pool: &Option<P>) -> (out: Option<&P>)
    ensures out.is_some() == self_pool.is_some(),
        out matches Some(pool) ==> *pool == self_pool.unwrap(),
{
    self_pool.as_ref()
}

/// Clear the pool slot only after retirement returns to the native waiter.
pub(super) fn release_retired_pool<P>(pool: &mut Option<P>, retired: bool)
    ensures *final(pool) == if retired { None } else { *old(pool) },
{
    if retired { *pool = None; }
}

#[cfg(verus_keep_ghost)]
fn cancelled_pool_retirement_preserves_retry(pool: &mut Option<u64>, completed: bool)
    -> (selected: Option<u64>)
    ensures selected == *old(pool),
        *final(pool) == if completed { None } else { *old(pool) },
{
    let selected = retained_pool(pool);
    let observed = match selected { Some(value) => Some(*value), None => None };
    release_retired_pool(pool, completed);
    observed
}

/// Transfer the original idle queue, replacing it with the supplied empty queue.
pub(super) fn detach_idle_stores<Q>(queue: &mut Q, empty: Q) -> (detached: Q)
    ensures detached == *old(queue), *final(queue) == empty,
{
    let mut replacement = empty;
    std::mem::swap(queue, &mut replacement);
    replacement
}

/// Release idle Stores only after completion of the selected eviction task.
pub(super) fn finish_pool_retirement<T, R, Finished, Release>(
    task: &Option<T>, finished: Finished, release: Release,
) -> (out: Option<R>)
    where Finished: FnOnce(&T) -> bool, Release: FnOnce() -> R,
    requires task matches Some(task) ==> finished.requires((task,)),
        (task.is_none() || (task matches Some(id) && finished.ensures((id,), true)))
            ==> release.requires(()),
    ensures match *task {
        None => out matches Some(stores) && release.ensures((), stores),
        Some(task) => finished.ensures((&task,), out.is_some())
            && (out matches Some(stores) ==> release.ensures((), stores)),
    },
{
    match task.as_ref() {
        Some(task) if !finished(task) => None,
        _ => Some(release()),
    }
}

#[cfg(verus_keep_ghost)]
fn pool_waits_for_its_own_evictor(task: Option<u64>, completed: u64, idle_stores: u64)
    -> (out: Option<u64>)
    ensures out == if task.is_none() || task == Some(completed) { Some(idle_stores) } else { None },
{
    finish_pool_retirement(&task,
        |observed: &u64| -> (done: bool) ensures done == (*observed == completed),
        { *observed == completed },
        || -> (released: u64) ensures released == idle_stores, {
            let mut queue = idle_stores;
            let stores = detach_idle_stores(&mut queue, 0);
            assert(queue == 0);
            stores
        },
    )
}

pub(super) fn shut_down_processes_then_reset<T, S, C, R, H, F>(
    registry: &Option<T>,
    channels: C,
    shutdown: S,
    reset: R,
) -> (out: (Option<H>, F))
    where S: FnOnce(&T) -> H, R: FnOnce(C) -> F,
    requires
        registry matches Some(processes) ==> shutdown.requires((processes,)),
        reset.requires((channels,)),
    ensures
        match registry {
            Some(processes) => out.0 matches Some(receipt)
                && shutdown.ensures((processes,), receipt),
            None => out.0.is_none(),
        },
        reset.ensures((channels,), out.1),
{
    let Some(processes) = registry.as_ref() else {
        return (None, reset(channels));
    };
    let stopped = shutdown(processes);
    (Some(stopped), reset(channels))
}

/// A join observation can release only the selected worker. Finalization
/// remains unavailable while either join list still owns a handle.
#[cfg(verus_keep_ghost)]
fn join_one_then_finalize(
    workers:&mut Vec<u64>, services:&[u64], completed:bool,
) -> (out:(Option<u64>,Option<u64>))
    ensures
        if completed && old(workers)@.len() > 0 {
            out.0 == Some(old(workers)@.last())
                && final(workers)@ == old(workers)@.drop_last()
        } else {
            out.0.is_none() && final(workers)@ == old(workers)@
        },
        out.1 == if final(workers)@.len() == 0 && services@.len() == 0 {
            Some(1u64)
        } else { None },
{
    let removed = match joined_index(workers.len()) {
        Some(index) => {
            let selected = workers[index];
            let removed = release_joined(workers,completed);
            assert(completed ==> removed == Some(selected));
            removed
        },
        None => None,
    };
    let finalized = after_workers_join(workers.as_slice(),services,
        || -> (receipt:u64) ensures receipt == 1, { 1 });
    (removed,finalized)
}

/// Capture the exact process registry retained through worker finalization
/// and the channel state passed to the reset operation.
#[cfg(verus_keep_ghost)]
fn reset_preserves_shutdown_operands(
    registry:&Option<u64>, channels:(u64,u64),
) -> (receipt:(Option<u64>,(u64,u64)))
    ensures receipt == (*registry,channels),
{
    shut_down_processes_then_reset(
        registry,channels,
        |processes:&u64| -> (out:u64) ensures out == *processes, { *processes },
        |selected:(u64,u64)| -> (out:(u64,u64)) ensures out == selected, { selected },
    )
}

/// A shutdown attempt still has its exact registry after the sweep, so the
/// same registry can be passed to the drain when a caller retries unload.
#[cfg(verus_keep_ghost)]
fn joined_shutdown_preserves_registry_for_retry(
    workers:&[u64], services:&[u64], registry:Option<u64>, channels:(u64,u64),
) -> (out:(Option<(Option<u64>,(u64,u64))>,Option<(Option<u64>,(u64,u64))>))
    ensures out == if workers@.len() == 0 && services@.len() == 0 {
        (Some((registry,channels)),Some((registry,channels)))
    } else { (None,None) },
{
    let first = after_workers_join(workers,services,
        || -> (receipt:(Option<u64>,(u64,u64))) ensures receipt == (registry,channels),
        { reset_preserves_shutdown_operands(&registry,channels) });
    let retry = after_workers_join(workers,services,
        || -> (receipt:(Option<u64>,(u64,u64))) ensures receipt == (registry,channels),
        { reset_preserves_shutdown_operands(&registry,channels) });
    (first,retry)
}

/// Construct a wait for the retained tracker without taking its slot.
pub(super) fn wait_for_retained<'a, T, W, Wait: FnOnce(&'a T) -> W>(
    tracker: &'a Option<T>, wait: Wait,
) -> (out: Option<W>)
    requires tracker matches Some(selected) ==> wait.requires((selected,)),
    ensures match (tracker, out) {
        (None, None) => true,
        (Some(selected), Some(work)) => wait.ensures((selected,), work),
        _ => false,
    },
{
    let selected = tracker.as_ref()?;
    Some(wait(selected))
}

#[cfg(verus_keep_ghost)]
fn repeated_wait_keeps_retained_tracker(tracker: &Option<u64>) -> (out: (Option<u64>, Option<u64>))
    ensures out.0 == *tracker, out.1 == *tracker,
{
    let first = wait_for_retained(tracker, |selected: &u64| -> (work: u64)
        ensures work == *selected, { *selected });
    let retry = wait_for_retained(tracker, |selected: &u64| -> (work: u64)
        ensures work == *selected, { *selected });
    (first, retry)
}

}
