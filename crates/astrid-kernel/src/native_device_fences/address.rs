//! Shared native registration address and release decision.
use vstd::prelude::*;

verus! {
pub(super) const NAMESPACE: &str = "system:native:retired-devices";
pub(super) const LEGACY: &str = "legacy";
pub(super) const MARKER: [u8; 1] = [1];

pub(super) fn key(owner: &str, fingerprint: &str, generation: Option<&str>) -> (out: String)
    ensures out@ == owner@ + "/"@ + fingerprint@ + "/"@ +
        match generation { Some(value) => value@, None => LEGACY@ },
{
    let mut out = owner.to_owned();
    #[expect(clippy::single_char_add_str, reason = "Verus models string concatenation")]
    out.push_str("/");
    out.push_str(fingerprint);
    #[expect(clippy::single_char_add_str, reason = "Verus models string concatenation")]
    out.push_str("/");
    out.push_str(match generation { Some(value) => value, None => LEGACY });
    out
}

pub(super) fn valid_marker(namespace: &str, marker: &[u8]) -> (valid: bool)
    ensures valid == (namespace@ == NAMESPACE@ && marker.len() == 1 && marker[0] == 1),
{
    namespace == NAMESPACE && marker.len() == 1 && marker[0] == 1
}

pub(super) fn release<T, F: FnOnce() -> T>(retired: bool, operation: F) -> (out: Option<T>)
    requires !retired ==> operation.requires(()),
    ensures
        retired ==> out.is_none(),
        !retired ==> (out matches Some(value) && operation.ensures((), value)),
{
    if retired { None } else { Some(operation()) }
}
}
