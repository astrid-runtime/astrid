//! Project native time samples to the guest's clock representation.
use vstd::prelude::*;

verus! {

/// Ordered native samples remain ordered after conversion, including saturation.
fn monotonic_samples_keep_order(first: u128, second: u128) -> (out: (u64, u64))
    requires first <= second,
    ensures out.0 <= out.1,
{
    (crate::guest_clock::guest_ticks(first), crate::guest_clock::guest_ticks(second))
}

fn wall_sample_boundaries() {
    use crate::guest_clock::wall_ticks;
    let before_epoch = wall_ticks(None);
    let ordinary = wall_ticks(Some(42));
    let last = wall_ticks(Some(u64::MAX as u128));
    let beyond = wall_ticks(Some(u128::MAX));
    assert(before_epoch == 0);
    assert(ordinary == 42);
    assert(last == u64::MAX);
    assert(beyond == u64::MAX);
}

}
