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

}
