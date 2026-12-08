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

}
