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

pub(super) fn remove_closed_projection(cleanup_ok: bool, matches_cache: bool) -> (remove: bool)
    ensures remove == (cleanup_ok && matches_cache),
{
    cleanup_ok && matches_cache
}

}
