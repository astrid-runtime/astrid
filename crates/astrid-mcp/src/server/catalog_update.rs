//! Keep the installed tool catalog unchanged unless its connection sent the update.
use vstd::prelude::*;

verus! {

pub(super) fn origin_matches<I, Same: Fn(&I, &I) -> bool>(
    installed: Option<&I>,
    origin: &I,
    same: Same,
) -> (accepted: bool)
    requires match installed {
        Some(connection) => same.requires((connection, origin)),
        None => true,
    },
    ensures match installed {
        Some(connection) => same.ensures((connection, origin), accepted),
        None => !accepted,
    },
{
    match installed {
        Some(connection) => same(connection, origin),
        None => false,
    }
}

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
    if !origin_matches(installed, origin, same) {
        return false;
    }
    *tools = replacement;
    true
}

}
