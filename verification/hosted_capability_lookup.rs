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

fn enumeration_preserves_only_admitted_snapshot(
    captured: u64, principal_live: bool, device_live: bool,
) -> (out: Option<u64>)
    ensures out == if principal_live && device_live { Some(captured) } else { None },
{
    crate::guest_capability_lookup::enumerate(captured,
        || -> (admission: Result<(), u8>)
            ensures admission == if principal_live { Ok(()) } else { Err(1) },
        { if principal_live { Ok(()) } else { Err(1) } },
        || -> (admission: Result<(), u8>)
            ensures admission == if device_live { Ok(()) } else { Err(2) },
        { if device_live { Ok(()) } else { Err(2) } },
        |snapshot: u64| -> (out: u64) ensures out == snapshot,
        { snapshot },
    ).ok()
}

/// For each serialized field, enumeration and named lookup share the same held decision.
fn manifest_field_introspection(
    value: crate::capability_value::CapabilityValue, name_matches: bool,
) -> (out: (bool, bool))
    ensures out.1 == (name_matches && out.0),
        out.0 == match value {
            crate::capability_value::CapabilityValue::Flag(enabled) => enabled,
            crate::capability_value::CapabilityValue::Allowlist(count) => count > 0,
            crate::capability_value::CapabilityValue::Other => false,
        },
{
    let held = crate::capability_value::is_held(value);
    (held, name_matches && held)
}

}
