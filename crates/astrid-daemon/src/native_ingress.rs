//! Carry the kernel used to claim the listener into native ingress startup.

use vstd::prelude::*;

verus! {

pub(crate) struct ClaimedIngress<K, L> {
    kernel: K,
    listener: L,
}

impl<K, L> ClaimedIngress<K, L> {
    pub(crate) closed spec fn pair(self) -> (K, L) {
        (self.kernel, self.listener)
    }

    pub(crate) fn start<T, Start: FnOnce(K, L) -> T>(self, start: Start) -> (out: T)
        requires start.requires(self.pair()),
        ensures start.ensures(self.pair(), out),
    {
        start(self.kernel, self.listener)
    }
}

pub(crate) fn claim_for_ingress<K, L, E, Claim: FnOnce(&K) -> Result<L, E>>(
    kernel: K, claim: Claim,
) -> (out: Result<ClaimedIngress<K, L>, E>)
    requires claim.requires((&kernel,)),
    ensures match out {
        Err(error) => claim.ensures((&kernel,), Err(error)),
        Ok(ingress) => ingress.pair().0 == kernel
            && claim.ensures((&kernel,), Ok(ingress.pair().1)),
    },
{
    let listener = claim(&kernel)?;
    Ok(ClaimedIngress { kernel, listener })
}

}
