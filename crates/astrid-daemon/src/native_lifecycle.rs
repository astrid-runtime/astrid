//! Acquire lifecycle custody and reconcile it before handing it to boot.

use vstd::prelude::*;

verus! {

pub(crate) fn acquire_for_boot<H, L, E, Acquire, Reconcile>(
    home: H,
    acquire: Acquire,
    reconcile: Reconcile,
) -> (out: Result<(H, L), E>)
    where Acquire: FnOnce(&H) -> Result<L, E>,
          Reconcile: FnOnce(&L) -> Result<(), E>,
    requires
        acquire.requires((&home,)),
        forall|lifecycle: L| #[trigger] acquire.ensures((&home,), Ok(lifecycle))
            ==> reconcile.requires((&lifecycle,)),
    ensures match out {
        Ok((selected_home, lifecycle)) => selected_home == home
            && acquire.ensures((&home,), Ok(lifecycle))
            && reconcile.ensures((&lifecycle,), Ok(())),
        Err(error) => acquire.ensures((&home,), Err(error))
            || exists|lifecycle: L| #[trigger] acquire.ensures((&home,), Ok(lifecycle))
                && reconcile.ensures((&lifecycle,), Err(error)),
    },
{
    let lifecycle = acquire(&home)?;
    reconcile(&lifecycle)?;
    Ok((home, lifecycle))
}

}
