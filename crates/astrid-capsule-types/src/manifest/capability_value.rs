//! Shared held-capability classification used by both manifest introspection paths.
use vstd::prelude::*;

verus! {

pub(super) enum CapabilityValue {
    Flag(bool),
    Allowlist(usize),
    Other,
}

pub(super) fn is_held(value: CapabilityValue) -> (held: bool)
    ensures held == match value {
        CapabilityValue::Flag(enabled) => enabled,
        CapabilityValue::Allowlist(count) => count > 0,
        CapabilityValue::Other => false,
    },
{
    match value {
        CapabilityValue::Flag(enabled) => enabled,
        CapabilityValue::Allowlist(count) => count > 0,
        CapabilityValue::Other => false,
    }
}

}
