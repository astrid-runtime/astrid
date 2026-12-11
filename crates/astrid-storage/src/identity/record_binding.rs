//! Select a decoded identity row only at the address derived from that row.
use vstd::prelude::*;

verus! {

pub(crate) const LINK_PREFIX: &str = "link/";

pub(super) fn link_key(platform: &str, platform_user: &str) -> (key: String)
    ensures key@ == link_address(platform@, platform_user@),
{
    let mut key = LINK_PREFIX.to_owned();
    key.push_str(platform);
    #[expect(clippy::single_char_add_str, reason = "Verus models push_str as concatenation")]
    key.push_str("/");
    key.push_str(platform_user);
    key
}

pub(crate) open spec fn link_address(platform: Seq<char>, platform_user: Seq<char>) -> Seq<char> {
    LINK_PREFIX@ + platform + "/"@ + platform_user
}

pub(crate) proof fn same_address_identifies_same_link(
    left: Seq<char>, left_user: Seq<char>, right: Seq<char>, right_user: Seq<char>,
)
    requires
        forall|i: int| 0 <= i < left.len() ==> left[i] != '/',
        forall|i: int| 0 <= i < right.len() ==> right[i] != '/',
        link_address(left, left_user) == link_address(right, right_user),
    ensures left == right, left_user == right_user,
{
    reveal_strlit("/");
    let prefix = LINK_PREFIX@;
    let a = link_address(left, left_user);
    let b = link_address(right, right_user);
    if left.len() < right.len() {
        let separator = (prefix.len() + left.len()) as int;
        assert(a[separator] == '/');
        assert(b[separator] == right[left.len() as int]);
    } else if right.len() < left.len() {
        let separator = (prefix.len() + right.len()) as int;
        assert(b[separator] == '/');
        assert(a[separator] == left[right.len() as int]);
    }
    assert(left =~= right) by {
        assert forall|i: int| 0 <= i < left.len() implies left[i] == right[i] by {
            let index = prefix.len() as int + i;
            assert(a[index] == left[i]);
            assert(b[index] == right[i]);
        }
    }
    assert(a.len() == prefix.len() + left.len() + 1 + left_user.len());
    assert(b.len() == prefix.len() + right.len() + 1 + right_user.len());
    assert(left_user =~= right_user) by {
        assert forall|i: int| 0 <= i < left_user.len() implies left_user[i] == right_user[i] by {
            let index = (prefix.len() + left.len() + 1) as int + i;
            assert(a[index] == left_user[i]);
            assert(b[index] == right_user[i]);
        }
    }
}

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
