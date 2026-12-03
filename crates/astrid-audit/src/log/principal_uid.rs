//! Select the UID once before the append waits for the audit chain.

use vstd::prelude::*;

verus! {

pub(super) fn select<T, F: FnOnce() -> Option<T>>(
    captured: Option<T>,
    resolve: F,
) -> (selected: Option<T>)
    requires captured.is_none() ==> resolve.requires(()),
    ensures
        if captured.is_some() { selected == captured }
        else { resolve.ensures((), selected) },
{
    match captured {
        Some(uid) => Some(uid),
        None => resolve(),
    }
}

}
