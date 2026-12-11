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

pub(super) fn shut_down_processes_then_reset<T, S, C, R>(
    registry: &mut Option<T>,
    channels: C,
    shutdown: S,
    reset: R,
)
    where S: FnOnce(T), R: FnOnce(C),
    requires
        *old(registry) matches Some(processes) ==> shutdown.requires((processes,)),
        reset.requires((channels,)),
    ensures
        final(registry).is_none(),
        *old(registry) matches Some(processes) ==> shutdown.ensures((processes,), ()),
        reset.ensures((channels,), ()),
{
    if let Some(processes) = registry.take() {
        shutdown(processes);
    }
    reset(channels);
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

}
