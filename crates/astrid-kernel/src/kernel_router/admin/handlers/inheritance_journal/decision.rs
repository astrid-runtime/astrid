//! Select the recovery action from the profile observed for the exact owner.
use vstd::prelude::*;

verus! {
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Recovery { Keep, Undo, Refuse }

pub(super) fn select(owner_present: bool, before: bool, after: bool) -> (out: Recovery)
    ensures
        (out is Keep) == (owner_present && after && !before),
        (out is Undo) == (!owner_present || (before && !after)),
        (out is Refuse) == (owner_present && before == after),
{
    if !owner_present || (before && !after) {
        Recovery::Undo
    } else if after && !before {
        Recovery::Keep
    } else {
        Recovery::Refuse
    }
}

pub(super) fn undo_value<K, V>(
    key: K, current: Option<V>, matches_staged: bool,
) -> (out: Option<(K, V)>)
    ensures out == match current {
        Some(value) if matches_staged => Some((key, value)),
        _ => None,
    },
{
    match current {
        Some(value) if matches_staged => Some((key, value)),
        _ => None,
    }
}
}
