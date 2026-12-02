//! Only a complete successful scan can clear prior launch evidence.

use vstd::prelude::*;

verus! {

pub(super) fn after_scan<E, F: FnOnce() -> Result<(), E>>(
    scanned: Result<bool, E>,
    clear: F,
) -> (out: Result<(), E>)
    requires scanned == Ok(true) ==> clear.requires(()),
    ensures match scanned {
        Err(error) => out == Err(error),
        Ok(false) => out == Ok(()),
        Ok(true) => clear.ensures((), out),
    },
{
    if scanned? {
        clear()
    } else {
        Ok(())
    }
}

}
