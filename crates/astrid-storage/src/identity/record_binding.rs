//! Select a decoded identity row only at the address derived from that row.
use vstd::prelude::*;

verus! {

pub(super) fn bind_row<Row, Key: ?Sized, Actual, E, Compare, Address>(
    row: Row, expected: &Key, mismatch: E, address: Address, compare: Compare,
) -> (bound: Result<Row, E>)
    where Address: FnOnce(&Row) -> Actual, Compare: FnOnce(&Key, &Actual) -> bool,
    requires address.requires((&row,)),
        forall|actual: Actual| #[trigger] address.ensures((&row,), actual)
            ==> compare.requires((expected, &actual)),
    ensures exists|actual: Actual, same: bool|
        #[trigger] address.ensures((&row,), actual)
        && #[trigger] compare.ensures((expected, &actual), same)
        && bound == if same { Ok(row) } else { Err(mismatch) },
{
    let actual = address(&row);
    assert(address.ensures((&row,), actual));
    let same = compare(expected, &actual);
    assert(compare.ensures((expected, &actual), same));
    let bound = if same { Ok(row) } else { Err(mismatch) };
    proof {
        assert(exists|observed: Actual, equal: bool|
            #[trigger] address.ensures((&row,), observed)
            && #[trigger] compare.ensures((expected, &observed), equal)
            && bound == if equal { Ok(row) } else { Err(mismatch) })
            by { assert(address.ensures((&row,), actual) && compare.ensures((expected, &actual), same)); }
    }
    bound
}

}
