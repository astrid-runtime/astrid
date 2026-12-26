//! Settle an environment refresh using the original key and ticket.

use vstd::prelude::*;

verus! {

pub(super) fn finish<K, T, E, R, F>(
    key: &K, ticket: &T, refresh: Result<(), E>, clear: F,
) -> (out: Result<R, E>)
    where F: FnOnce(&K, &T) -> R,
    requires clear.requires((key, ticket)),
    ensures match refresh {
        Ok(()) => out matches Ok(result) && clear.ensures((key, ticket), result),
        Err(error) => out == Err(error),
    },
{
    refresh?;
    Ok(clear(key, ticket))
}

}
