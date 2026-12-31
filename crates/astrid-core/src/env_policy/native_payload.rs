//! The namespace shared by the native launch command and its trusted gate.

use vstd::prelude::*;

/// Restore the name of a payload variable carried through the native gate.
#[must_use]
pub fn decode_key(key: &str) -> Option<&str> {
    key.strip_prefix(PAYLOAD_PREFIX)
}

verus! {

/// Prefix for settings transported through the native launch gate.
pub const PAYLOAD_PREFIX: &str = "ASTRID_NATIVE_PAYLOAD_ENV_";

/// Encode a variable name for the wrapper or an ordinary payload command.
#[must_use]
pub fn spawn_key(name: &str, gated: bool) -> (key: String)
    ensures
        key@ == if gated { PAYLOAD_PREFIX@ + name@ } else { name@ },
{
    let mut key = String::new();
    if gated {
        key.push_str(PAYLOAD_PREFIX);
    }
    key.push_str(name);
    key
}

}
