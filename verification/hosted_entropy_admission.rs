//! The production entropy selector bounds allocation before the trusted OS read.

use vstd::prelude::*;

verus! {
fn accepted_length(requested: u64) -> (out: Option<usize>)
    ensures match out {
        Some(length) => requested <= 4096 && length as int == requested as int && length <= 4096,
        None => requested > 4096,
    },
{
    crate::entropy_admission::random_length(requested)
}

fn boundary_witness() {
    let empty = accepted_length(0);
    let maximum = accepted_length(4096);
    let over = accepted_length(4097);
    let extreme = accepted_length(u64::MAX);
    assert(empty == Some(0));
    assert(maximum == Some(4096));
    assert(over.is_none());
    assert(extreme.is_none());
}
}
