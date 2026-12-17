//! Select the reserved listener only after an exclusive claim.
use vstd::prelude::*;

verus! {

pub(super) fn claim_listener<L, Claim, Read>(claim: Claim, read: Read) -> (out: Option<L>)
    where Claim: FnOnce() -> bool, Read: FnOnce() -> Option<L>,
    requires
        claim.requires(()),
        claim.ensures((), true) ==> read.requires(()),
    ensures
        claim.ensures((), true) || claim.ensures((), false),
        out.is_some() ==> claim.ensures((), true) && read.ensures((), out),
        claim.ensures((), true) && !claim.ensures((), false) ==> read.ensures((), out),
        !claim.ensures((), true) ==> out.is_none(),
{
    if claim() { read() } else { None }
}

}
