//! Decisions shared by grant-result publication and native recipient selection.

use vstd::prelude::*;

verus! {

pub(crate) fn reserves_result(result_topic: bool, result_payload: bool) -> (reserved: bool)
    ensures reserved == (result_topic || result_payload),
{
    result_topic || result_payload
}

pub(crate) open spec fn present_equal(left: Option<&[u8]>, right: &[u8]) -> bool {
    left matches Some(value) && value@ == right@
}

fn same(left: Option<&[u8]>, right: &[u8]) -> (equal: bool)
    ensures equal == present_equal(left, right),
{
    match left {
        Some(left) => {
            if left != right { return false; }
            assert(left@ =~= right@);
            true
        },
        None => false,
    }
}

/// Require the exact result correlation and recipient before socket queueing.
pub(crate) fn owner_matches(
    source: u128,
    stamp: Option<u128>,
    client: u128,
    owner: (&[u8], &[u8]),
    request: (Option<&[u8]>, &[u8]),
    principal: (Option<&[u8]>, &[u8]),
) -> (allowed: bool)
    ensures allowed == (source == 0 && stamp == Some(client) && owner.0@ == owner.1@
        && present_equal(request.0, request.1)
        && present_equal(principal.0, principal.1)),
{
    source == 0 && stamp == Some(client) && same(Some(owner.0), owner.1)
        && same(request.0, request.1) && same(principal.0, principal.1)
}

#[derive(Clone, Copy)]
pub(crate) enum ResultOrigin {
    LocalSocket,
    RemoteGateway,
    System,
}

pub(crate) fn accepts_native(
    origin: ResultOrigin,
    uid: bool,
    key: bool,
    generation: bool,
) -> (accepted: bool)
    ensures accepted == (
        (origin is LocalSocket && uid && key)
        || (origin is System && !uid && (key || !generation))
    ),
{
    match origin {
        ResultOrigin::LocalSocket => uid && key,
        ResultOrigin::RemoteGateway => false,
        ResultOrigin::System => !uid && (key || !generation),
    }
}

pub(crate) fn deliver_native<T, F: FnOnce() -> T>(
    native_transport: bool,
    exact_envelope: bool,
    delivery: F,
) -> (result: Option<T>)
    requires native_transport && exact_envelope ==> delivery.requires(()),
    ensures
        if native_transport && exact_envelope {
            result matches Some(value) && delivery.ensures((), value)
        } else { result.is_none() },
{
    if native_transport && exact_envelope { Some(delivery()) } else { None }
}

}
