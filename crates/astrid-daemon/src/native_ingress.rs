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

    /// Select the bus from the same kernel that owns the claimed listener.
    pub(crate) fn start_on_bus<B, T, Select, Start>(self, select: Select, start: Start) -> (out: (T, Ghost<B>))
        where Select: FnOnce(&K) -> B, Start: FnOnce(K, L, B) -> T,
        requires
            select.requires((&self.pair().0,)),
            forall|bus: B| #[trigger] select.ensures((&self.pair().0,), bus)
                ==> start.requires((self.pair().0, self.pair().1, bus)),
        ensures select.ensures((&self.pair().0,), out.1@)
            && start.ensures((self.pair().0, self.pair().1, out.1@), out.0),
    {
        let bus = select(&self.kernel);
        let ghost selected = bus;
        (start(self.kernel, self.listener, bus), Ghost(selected))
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
