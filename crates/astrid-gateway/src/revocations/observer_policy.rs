//! Select legacy audit observers only for fences without a native owner.
use vstd::prelude::*;

verus! {

pub(super) fn observers(
    kernel_principal: bool,
    kernel_device: bool,
) -> (observe: (bool, bool))
    ensures
        observe.0 == !kernel_principal,
        observe.1 == !kernel_device,
{
    (!kernel_principal, !kernel_device)
}

}
