//! Match a consent reply to the host-stamped request.

use vstd::prelude::*;

verus! {

pub(super) fn matches(principal: &[u8], owner: u128, stamped: Option<&[u8]>, stamped_owner: Option<u128>) -> (accept: bool)
    ensures accept == (stamped matches Some(bytes) && bytes@ == principal@ && stamped_owner == Some(owner)),
{
    let Some(bytes) = stamped else { return false; };
    if bytes != principal { return false; }
    assert(bytes@ =~= principal@);
    match stamped_owner { Some(actual) => actual == owner, None => false }
}

/// Match the responder stamps and exact payload request together.
pub(super) fn matches_response(principal: &[u8], owner: u128, request: &[u8],
    stamped: Option<&[u8]>, stamped_owner: Option<u128>, response: Option<&[u8]>,
) -> (accept: bool)
    ensures accept == (stamped matches Some(bytes) && bytes@ == principal@
        && stamped_owner == Some(owner) && (response matches Some(actual) && actual@ == request@)),
{
    let Some(actual) = response else { return false; };
    if actual != request { return false; }
    assert(actual@ =~= request@);
    matches(principal, owner, stamped, stamped_owner)
}

/// Return the exact event whose host stamps match the pending approval.
pub(super) fn accept_event<'a,E>(
    event: &'a E, principal: &[u8], owner: u128, request: &[u8],
    stamp: impl FnOnce(&'a E) -> (Option<&'a [u8]>,Option<u128>,Option<&'a [u8]>),
) -> (out: Option<&'a E>)
    requires stamp.requires((event,)),
    ensures match out {
        Some(selected) => selected == event && exists|bytes: &[u8], response: &[u8]|
            #[trigger] stamp.ensures((event,),(Some(bytes),Some(owner),Some(response)))
            && bytes@ == principal@ && response@ == request@,
        None => true,
    },
{
    let (stamped,stamped_owner,response) = stamp(event);
    if matches_response(principal, owner, request, stamped, stamped_owner, response) {
        Some(event)
    } else {
        None
    }
}


}
