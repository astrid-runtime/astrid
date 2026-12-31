//! Run a device profile operation only through both policy decisions.

use vstd::prelude::*;

verus! {

pub(super) fn run<T, R, E, A, L, F>(target: &T, admitted: A, live: L, effect: F)
    -> (out: Result<R, E>)
    where A: FnOnce(&T) -> Result<(), E>, L: FnOnce(&T) -> Result<(), E>, F: FnOnce(&T) -> R,
    requires admitted.requires((target,)), live.requires((target,)), effect.requires((target,)),
    ensures match out {
        Ok(value) => admitted.ensures((target,), Ok(())) && live.ensures((target,), Ok(()))
            && effect.ensures((target,), value),
        Err(error) => admitted.ensures((target,), Err(error))
            || (admitted.ensures((target,), Ok(())) && live.ensures((target,), Err(error))),
    },
{
    admitted(target)?;
    live(target)?;
    Ok(effect(target))
}

}
