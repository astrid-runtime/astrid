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

    /// Require boot policy to succeed before this listener can start ingress.
    pub(crate) fn configure<P, E, Configure>(self, configure: Configure)
        -> (out: Result<ConfiguredIngress<K, L, P>, E>)
        where Configure: FnOnce(&K) -> Result<P, E>,
        requires configure.requires((&self.pair().0,)),
        ensures match out {
            Ok(ingress) => ingress.parts().0 == self.pair()
                && configure.ensures((&self.pair().0,), Ok(ingress.parts().1)),
            Err(error) => configure.ensures((&self.pair().0,), Err(error)),
        },
    {
        let policy = configure(&self.kernel)?;
        Ok(ConfiguredIngress { claimed: self, policy })
    }
}

pub(crate) struct ConfiguredIngress<K, L, P> {
    claimed: ClaimedIngress<K, L>,
    policy: P,
}

impl<K, L, P> ConfiguredIngress<K, L, P> {
    pub(crate) closed spec fn parts(self) -> ((K, L), P) {
        (self.claimed.pair(), self.policy)
    }

    /// Select the bus from the same kernel that owns the claimed listener.
    pub(crate) fn start_on_bus<B, T, Select, Start>(self, select: Select, start: Start) -> (out: (T, Ghost<B>))
        where Select: FnOnce(&K) -> B, Start: FnOnce(K, L, B, P) -> T,
        requires
            select.requires((&self.parts().0.0,)),
            forall|bus: B| #[trigger] select.ensures((&self.parts().0.0,), bus)
                ==> start.requires((self.parts().0.0, self.parts().0.1, bus, self.parts().1)),
        ensures select.ensures((&self.parts().0.0,), out.1@)
            && start.ensures((self.parts().0.0, self.parts().0.1, out.1@, self.parts().1), out.0),
    {
        let bus = select(&self.claimed.kernel);
        let ghost selected = bus;
        (start(self.claimed.kernel, self.claimed.listener, bus, self.policy), Ghost(selected))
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

/// Supply the selected kernel's runtime home to the native uplink constructor.
pub(crate) fn with_runtime_home<K, H, L, B, U, Home, Build>(
    kernel: &K, listener: L, bus: B, home: Home, build: Build,
) -> (out: U)
    where Home: FnOnce(&K) -> H, Build: FnOnce(&K, L, B, H) -> U,
    requires home.requires((kernel,)),
        forall|selected: H| #[trigger] home.ensures((kernel,), selected)
            ==> build.requires((kernel, listener, bus, selected)),
    ensures exists|selected: H| #[trigger] home.ensures((kernel,), selected)
        && #[trigger] build.ensures((kernel, listener, bus, selected), out),
{
    let selected = home(kernel);
    let out = build(kernel, listener, bus, selected);
    proof {
        assert(home.ensures((kernel,), selected));
        assert(build.ensures((kernel, listener, bus, selected), out));
    }
    out
}

}
