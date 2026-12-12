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

#[cfg(verus_keep_ghost)]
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

/// Refuse a decoded link unless its derived storage address matches the requested address.
pub(super) fn bind_link_key<Row,E,Address:FnOnce(&Row)->String>(
    row:Row,expected:&str,mismatch:E,address:Address,
) -> (out:Result<Row,E>)
    requires address.requires((&row,)),
    ensures exists|actual:String| #[trigger] address.ensures((&row,),actual) &&
        out == if actual@ == expected@ { Ok(row) } else { Err(mismatch) },
{
    let actual = address(&row);
    let same = actual.as_str() == expected;
    if same { assert(actual@ =~= expected@); }
    assert(same == (actual@ == expected@));
    let out = if same { Ok(row) } else { Err(mismatch) };
    proof {
        assert(exists|key:String| #[trigger] address.ensures((&row,),key) &&
            out == if key@ == expected@ { Ok(row) } else { Err(mismatch) }) by {
            assert(address.ensures((&row,),actual));
        }
    }
    out
}

/// Return the original decoded user row only when its UUID equals the addressed UUID.
pub(super) fn bind_user_uuid<Row,E,Address:FnOnce(&Row)->[u8;16]>(
    row:Row,expected:[u8;16],mismatch:E,address:Address,
) -> (out:Result<Row,E>)
    requires address.requires((&row,)),
    ensures exists|actual:[u8;16]| #[trigger] address.ensures((&row,),actual) &&
        out == if actual@ == expected@ { Ok(row) } else { Err(mismatch) },
{
    let actual = address(&row);
    let same = actual.as_slice() == expected.as_slice();
    if same { assert(actual@ =~= expected@); }
    assert(same == (actual@ == expected@));
    let out = if same { Ok(row) } else { Err(mismatch) };
    proof {
        assert(exists|id:[u8;16]| #[trigger] address.ensures((&row,),id) &&
            out == if id@ == expected@ { Ok(row) } else { Err(mismatch) }) by {
            assert(address.ensures((&row,),actual));
        }
    }
    out
}

/// Only retain an address-validated row whose observed user matches the query.
pub(super) fn select_link_for_user<Row, E, Owner: FnOnce(&Row) -> [u8; 16]>(
    bound: Result<Row, E>, expected: [u8; 16], owner: Owner,
) -> (selected: Result<Option<Row>, E>)
    requires forall|row: Row| bound == Ok(row) ==> owner.requires((&row,)),
    ensures match bound {
        Err(error) => selected == Err(error),
        Ok(row) => exists|id: [u8; 16]| #[trigger] owner.ensures((&row,), id)
            && selected == Ok(if id@ == expected@ { Some(row) } else { None }),
    },
{
    let row = bound?;
    let id = owner(&row);
    let matches = id.as_slice() == expected.as_slice();
    if matches { assert(id@ =~= expected@); }
    assert(matches == (id@ == expected@));
    let selected = if matches { Some(row) } else { None };
    proof {
        assert(exists|observed: [u8; 16]| #[trigger] owner.ensures((&row,), observed)
            && selected == if observed@ == expected@ { Some(row) } else { None })
            by { assert(owner.ensures((&row,), id)); }
    }
    Ok(selected)
}

/// Create user lookup work from the UUID of an address-validated link.
pub(super) fn resolve_link<Row, E, Id, Work, Owner, Read>(
    bound: Result<Option<Row>, E>, owner: Owner, read: Read,
) -> (selected: Result<Option<Work>, E>)
    where Owner: FnOnce(&Row) -> Id, Read: FnOnce(Id) -> Work,
    requires
        forall|row: Row| bound == Ok(Some(row)) ==> owner.requires((&row,)),
        forall|row: Row, id: Id| bound == Ok(Some(row))
            && #[trigger] owner.ensures((&row,), id) ==> read.requires((id,)),
    ensures match bound {
        Err(error) => selected == Err(error),
        Ok(None) => selected == Ok(None),
        Ok(Some(row)) => exists|id: Id, work: Work|
            #[trigger] owner.ensures((&row,), id)
            && #[trigger] read.ensures((id,), work)
            && selected == Ok(Some(work)),
    },
{
    let Some(row) = bound? else { return Ok(None); };
    let id = owner(&row);
    assert(owner.ensures((&row,), id));
    let work = read(id);
    assert(read.ensures((id,), work));
    let selected = Ok(Some(work));
    proof {
        assert(bound == Ok(Some(row)));
        assert(exists|exact: Id, pending: Work|
            #[trigger] owner.ensures((&row,), exact)
            && #[trigger] read.ensures((exact,), pending)
            && selected == Ok(Some(pending))) by {
            assert(owner.ensures((&row,), id) && read.ensures((id,), work));
        }
    }
    selected
}

/// Derive a dependent lookup only from the exact first row after decoding and binding.
pub(super) fn decode_link<K: ?Sized, Row, Id, Target, E, Decode, Bind, Owner, Key>(
    address: &K, value: &[u8], decode: Decode, bind: Bind, owner: Owner, key: Key,
) -> (out: Result<Target, E>)
    where Decode: FnOnce(&[u8]) -> Result<Row, E>, Bind: FnOnce(&K, Row) -> Result<Row, E>,
        Owner: FnOnce(&Row) -> Id, Key: FnOnce(Id) -> Target,
    requires decode.requires((value,)),
        forall|row: Row| #[trigger] decode.ensures((value,), Ok(row)) ==> bind.requires((address, row)),
        forall|row: Row, bound: Row| #[trigger] bind.ensures((address, row), Ok(bound)) ==> owner.requires((&bound,)),
        forall|bound: Row, id: Id| #[trigger] owner.ensures((&bound,), id) ==> key.requires((id,)),
    ensures match out {
        Ok(_) => exists|row: Row, bound: Row, id: Id, target: Target|
            #[trigger] decode.ensures((value,), Ok(row)) && #[trigger] bind.ensures((address, row), Ok(bound))
            && #[trigger] owner.ensures((&bound,), id) && #[trigger] key.ensures((id,), target)
            && out == Ok(target),
        Err(error) => decode.ensures((value,), Err(error)) || exists|row: Row|
            #[trigger] decode.ensures((value,), Ok(row)) && #[trigger] bind.ensures((address, row), Err(error)),
    },
{
    let row = decode(value)?;
    let bound = bind(address, row)?;
    let id = owner(&bound);
    let target = key(id);
    let out = Ok(target);
    proof {
        assert(exists|decoded: Row, matched: Row, linked: Id, selected: Target|
            #[trigger] decode.ensures((value,), Ok(decoded)) && #[trigger] bind.ensures((address, decoded), Ok(matched))
            && #[trigger] owner.ensures((&matched,), linked) && #[trigger] key.ensures((linked,), selected)
            && out == Ok(selected)) by {
            assert(decode.ensures((value,), Ok(row)) && bind.ensures((address, row), Ok(bound))
                && owner.ensures((&bound,), id) && key.ensures((id,), target));
        }
    }
    out
}

}
