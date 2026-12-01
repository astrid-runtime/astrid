//! Keep the installed tool catalog unchanged unless its connection sent the update.
use vstd::prelude::*;

verus! {

pub(super) fn publish<I, T, Same: Fn(&I, &I) -> bool>(
    installed: Option<&I>,
    origin: &I,
    tools: &mut T,
    replacement: T,
    same: Same,
) -> (accepted: bool)
    requires match installed {
        Some(connection) => same.requires((connection, origin)),
        None => true,
    },
    ensures
        match installed {
            Some(connection) => same.ensures((connection, origin), accepted),
            None => !accepted,
        },
        *final(tools) == if accepted { replacement } else { *old(tools) },
{
    let Some(connection) = installed else {
        return false;
    };
    if !same(connection, origin) {
        return false;
    }
    *tools = replacement;
    true
}

}
