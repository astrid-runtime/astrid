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

fn admitted_read_binds_the_native_length(
    requested: u64, fail: bool,
) -> (result: Result<usize, u64>)
    ensures result == if requested > 4096 { Err(1) } else if fail { Err(2) } else { Ok(requested as usize) },
{
    crate::entropy_admission::admitted_random(requested, 1,
        |selected: usize| -> (generated: Result<usize, u64>)
            requires selected as int == requested as int
            ensures generated == if fail { Err(2) } else { Ok(selected) }
        { if fail { Err(2) } else { Ok(selected) } })
}

}
