//! Correlate the selected answer with its host-authenticated source and waiter.

use vstd::prelude::*;

verus! {
pub(super) enum Producer {
    Gateway,
    Native,
    Other,
}

fn same_bytes(a: &[u8], b: &[u8]) -> (same: bool)
    ensures same == (a@ == b@),
{
    if a != b {
        return false;
    }
    assert(a@ =~= b@);
    true
}

pub(super) fn matches(
    expected_request: u128,
    expected_alias: &[u8],
    expected_uid: Option<&[u8]>,
    request: u128,
    alias: Option<&[u8]>,
    uid: Option<&[u8]>,
    producer: Producer,
) -> (accept: bool)
    ensures accept == (
        expected_request == request
        && (alias matches Some(name) && name@ == expected_alias@)
        && match expected_uid {
            None => true,
            Some(owner) => (uid matches Some(stamped) && stamped@ == owner@) && !(producer is Other),
        }
    ),
{
    if expected_request != request {
        return false;
    }
    let Some(alias) = alias else {
        return false;
    };
    if !same_bytes(alias, expected_alias) {
        return false;
    }
    match expected_uid {
        None => true,
        Some(owner) => {
            let Some(stamped) = uid else {
                return false;
            };
            same_bytes(stamped, owner) && !matches!(producer, Producer::Other)
        },
    }
}
}
