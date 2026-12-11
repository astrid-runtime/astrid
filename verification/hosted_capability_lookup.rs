//! A guest capability query is scoped to the exact caller, source and capability.
use vstd::prelude::*;

verus! {

fn query_binds_registry_scope_and_capability(
    query: (u64, u64, u64), registered: (u64, u64, u64), held: bool,
) -> (out: bool)
    ensures out == (query == registered && held),
{
    crate::guest_capability_lookup::allowed(query.0, query.1, query.2,
        |principal: u64, source: u64| -> (out: Option<u64>)
            ensures out == if principal == registered.0 && source == registered.1 {
                Some(registered.2)
            } else { None },
        { if principal == registered.0 && source == registered.1 {
            Some(registered.2)
        } else { None } },
        |capsule: u64, capability: u64| -> (out: bool)
            ensures out == (held && capsule == capability),
        { held && capsule == capability },
    )
}

}
