//! Transfer the owned native cleanup work to the task at most once.
use vstd::prelude::*;

verus! {

pub(super) fn schedule<T, M, R, F: FnOnce(T, M) -> R>(
    owned: &mut Option<T>, mode: M, spawn: F,
) -> (task: Option<R>)
    requires match *old(owned) {
        Some(work) => spawn.requires((work, mode)),
        None => true,
    },
    ensures
        final(owned).is_none(),
        match *old(owned) {
            Some(work) => task matches Some(result) && spawn.ensures((work, mode), result),
            None => task.is_none(),
        },
{
    let work = owned.take()?;
    Some(spawn(work, mode))
}

}
