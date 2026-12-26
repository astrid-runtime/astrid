//! Guest clock representation at the native time boundary.
use vstd::prelude::*;

verus! {

/// Saturate a native duration to the guest ABI width.
pub(super) fn guest_ticks(value: u128) -> (ticks: u64)
    ensures ticks as int == if value > u64::MAX as u128 { u64::MAX as int } else { value as int },
{
    if value > u64::MAX as u128 { u64::MAX } else { value as u64 }
}

/// Wall clock samples before the Unix epoch report zero.
pub(super) fn wall_ticks(sample: Option<u128>) -> (ticks: u64)
    ensures ticks as int == match sample {
        None => 0,
        Some(value) if value > u64::MAX as u128 => u64::MAX as int,
        Some(value) => value as int,
    },
{
    match sample {
        Some(value) => guest_ticks(value),
        None => 0,
    }
}

}
