//! A lease does not transfer when a caller or target alias is rebound.
use crate::install_batch_identity::{Binding, matches};
use vstd::prelude::*;

verus! {

fn reject_replaced_uid(
    caller: Binding<'_>,
    target: Binding<'_>,
    replacement_caller: Binding<'_>,
    replacement_target: Binding<'_>,
) -> (admitted: bool)
    requires
        caller.alias@ == replacement_caller.alias@,
        target.alias@ == replacement_target.alias@,
        caller.uid@ != replacement_caller.uid@ || target.uid@ != replacement_target.uid@,
    ensures !admitted,
{
    matches(replacement_caller, replacement_target, caller, target)
}

}
