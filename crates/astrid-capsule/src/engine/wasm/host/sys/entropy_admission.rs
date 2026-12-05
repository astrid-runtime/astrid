//! Public ambient entropy has a fixed per-call allocation bound.

use vstd::prelude::*;

verus! {
/// Select the exact guest-visible allocation length before calling the OS CSPRNG.
/// This does not prove the OS primitive or total repeated-call resource use.
pub(super) fn random_length(requested: u64) -> (out: Option<usize>)
    ensures match out {
        Some(length) => requested <= 4096 && length as int == requested as int && length <= 4096,
        None => requested > 4096,
    },
{
    if requested > 4096 {
        None
    } else {
        Some(requested as usize)
    }
}
}
