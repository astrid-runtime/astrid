//! Check the address of the one-shot receiver before its sender is consumed.

use vstd::prelude::*;

verus! {
fn same(a: &[u8], b: &[u8]) -> (matches: bool)
    ensures matches == (a@ == b@),
{
    if a != b {
        return false;
    }
    assert(a@ =~= b@);
    true
}

pub(super) fn matches(
    request: u128,
    principal: &[u8],
    uid: &[u8],
    received_request: u128,
    received_principal: Option<&[u8]>,
    received_uid: Option<&[u8]>,
    producer: bool,
) -> (matches: bool)
    ensures matches == (
        producer && request == received_request
        && (received_principal matches Some(alias) && alias@ == principal@)
        && (received_uid matches Some(owner) && owner@ == uid@)
    ),
{
    let (Some(alias), Some(owner)) = (received_principal, received_uid) else {
        return false;
    };
    producer && request == received_request && same(alias, principal) && same(owner, uid)
}
}
