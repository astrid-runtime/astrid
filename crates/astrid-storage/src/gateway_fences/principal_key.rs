//! Principal fence addresses written by the gateway and parsed during hydration.
use vstd::prelude::*;
use vstd::string::StrSliceExecFns;

verus! {
/// Durable key prefix for principal aliases.
pub const PREFIX: &str = "principal/";

pub(crate) fn encode(alias: &str) -> (key: String)
    ensures key@ == PREFIX@ + alias@,
{
    let mut key = PREFIX.to_owned();
    key.push_str(alias);
    key
}

/// Read the alias from a canonical principal fence address.
#[must_use]
pub fn owner(key: &str) -> (out: Option<&str>)
    ensures
        out.is_some() == (key.is_ascii() && key@.len() > PREFIX@.len()
            && key@.take(PREFIX@.len() as int) == PREFIX@),
        out matches Some(alias) ==> key@ == PREFIX@ + alias@,
{
    proof { reveal_strlit("principal/"); }
    if !key.is_ascii() { return None; }
    proof { vstd::string::is_ascii_spec_bytes(key); }
    proof { vstd::string::is_ascii_spec_bytes(PREFIX); }
    let n = PREFIX.len();
    assert(n == PREFIX@.len());
    #[expect(clippy::needless_as_bytes, reason = "the slice length supplies the verifier with the usize bound")]
    let len = key.as_bytes().len();
    assert(len == key@.len());
    if len <= n { return None; }
    let head = key.substring_ascii(0, n);
    assert(head@ =~= key@.take(n as int));
    if head != PREFIX { return None; }
    assert(head@ == PREFIX@);
    let alias = key.substring_ascii(n, len);
    assert(alias@ =~= key@.skip(n as int));
    assert(key@ =~= PREFIX@ + alias@);
    Some(alias)
}
}
