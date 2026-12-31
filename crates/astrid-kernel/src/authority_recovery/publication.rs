//! Create shared authority handles after the ownership read and retirement replay succeed.
use std::sync::Arc;
use vstd::prelude::*;

verus! {
/// Restore every admission fence for one alias before replay advances.
pub(super) fn restore_alias<K,R,E,Capability,Allowance,Device>(
    alias: &K, capability: Capability, allowance: Allowance, device: Device,
) -> (out: Result<(), E>)
    where Capability: FnOnce(&K) -> R,
        Allowance: FnOnce(R) -> Result<(), E>, Device: FnOnce(&K) -> Result<(), E>,
    requires capability.requires((alias,)),
        forall|receipt:R| capability.ensures((alias,), receipt) ==> allowance.requires((receipt,)),
        device.requires((alias,)),
    ensures exists|receipt:R| #[trigger] capability.ensures((alias,), receipt)
        && (allowance.ensures((receipt,), out) && out.is_err()
            || allowance.ensures((receipt,), Ok(())) && device.ensures((alias,), out)),
{
    let receipt = capability(alias);
    allowance(receipt)?;
    device(alias)
}

/// Keep all three recovered stores private until the same replay succeeds.
pub(super) fn publish<G,S,C,A,D,E,F:FnOnce(G,S)->Result<(C,A,D),E>>(
    read:Result<G,E>,private:S,restore:F,
) -> (out:Result<(Arc<C>,Arc<A>,D),E>)
    requires read matches Ok(graph) ==> restore.requires((graph,private)),
    ensures match read {
        Err(e) => out == Err(e),
        Ok(graph) => match out {
            Ok((capabilities,allowances,devices)) =>
                restore.ensures((graph,private),Ok((*capabilities,*allowances,devices))),
            Err(e) => restore.ensures((graph,private),Err(e)),
        },
    },
{
    let graph = read?;
    let (capabilities,allowances,devices) = restore(graph,private)?;
    Ok((Arc::new(capabilities),Arc::new(allowances),devices))
}
}
