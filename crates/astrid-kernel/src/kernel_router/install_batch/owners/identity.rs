//! Match the full authenticated alias and UID for both ends of an install lease.

use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(super) struct Binding<'a> {
    pub(super) alias: &'a [u8],
    pub(super) uid: &'a [u8],
}

impl Binding<'_> {
    pub(super) open spec fn same(self, other: Self) -> bool {
        self.alias@ == other.alias@ && self.uid@ == other.uid@
    }
}

fn equal_bytes(left: &[u8], right: &[u8]) -> (equal: bool)
    ensures equal == (left@ == right@),
{
    let equal = left == right;
    proof {
        if equal {
            assert(left@ =~= right@);
        }
    }
    equal
}

pub(super) fn matches(
    caller: Binding<'_>,
    target: Binding<'_>,
    expected_caller: Binding<'_>,
    expected_target: Binding<'_>,
) -> (accepted: bool)
    ensures accepted == (caller.same(expected_caller) && target.same(expected_target)),
{
    equal_bytes(caller.alias, expected_caller.alias)
        && equal_bytes(caller.uid, expected_caller.uid)
        && equal_bytes(target.alias, expected_target.alias)
        && equal_bytes(target.uid, expected_target.uid)
}

}
