//! The last guard may close only the projection it was issued for.
use vstd::prelude::*;

verus! {

pub(super) fn begin_close(previous_refs: u64, matches_cache: bool) -> (admitted: bool)
    ensures admitted == (previous_refs == 1 && matches_cache),
{
    previous_refs == 1 && matches_cache
}

pub(super) fn remove_closed_projection(cleanup_ok: bool, matches_cache: bool) -> (remove: bool)
    ensures remove == (cleanup_ok && matches_cache),
{
    cleanup_ok && matches_cache
}

}
