//! Owner-local control of a live native mount lease.
use vstd::prelude::*;

verus! {

pub(crate) fn same_requester(issued: Option<[u8; 32]>, caller: Option<[u8; 32]>) -> (accepted: bool)
    ensures accepted == (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@),
{
    let (Some(owner), Some(uid)) = (issued, caller) else { return false; };
    if uid.as_slice() != owner.as_slice() { return false; }
    assert(uid@ =~= owner@);
    true
}

/// Select the observed lease only for its requester or cross-owner authority.
pub(crate) fn select_management_lease<L, Resolve: FnOnce() -> Option<[u8; 32]>>(
    lease: L, issued: Option<[u8; 32]>, cross_owner: bool, resolve: Resolve,
) -> (selected: Option<L>)
    requires !cross_owner ==> resolve.requires(()),
    ensures
        cross_owner ==> selected == Some(lease),
        selected.is_some() ==> selected == Some(lease),
        !cross_owner ==> exists|caller: Option<[u8; 32]>|
            #[trigger] resolve.ensures((), caller) &&
            (selected.is_some() == (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@)),
{
    if cross_owner || same_requester(issued, resolve()) { Some(lease) } else { None }
}

}
