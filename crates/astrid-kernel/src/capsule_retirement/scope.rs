//! Bind the runtime or view retirement selected by the registry.

use vstd::prelude::*;

verus! {

pub(crate) enum RetirementTarget<R> {
    Runtime(R),
    View(R),
}

/// Full-instance retirement closes this exact handle's routes before async
/// custody transfers. A shared view removal must leave the instance live.
pub(crate) fn fence<R, F: FnOnce(&R)>(
    runtime: R,
    torn_down: bool,
    retire: F,
) -> (target: RetirementTarget<R>)
    requires torn_down ==> retire.requires((&runtime,)),
    ensures
        torn_down ==> target == RetirementTarget::Runtime(runtime) && retire.ensures((&runtime,), ()),
        !torn_down ==> target == RetirementTarget::View(runtime),
{
    if torn_down {
        retire(&runtime);
        RetirementTarget::Runtime(runtime)
    } else {
        RetirementTarget::View(runtime)
    }
}

}
