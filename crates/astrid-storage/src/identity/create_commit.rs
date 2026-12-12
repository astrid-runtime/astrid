//! Pair the identity row with its display-name index before the atomic append.
use vstd::prelude::*;

verus! {

pub(super) fn named_rows<U, N, Row, Index, R, UserRow, NameRow, Commit>(
    user: &U, name: N, user_row: UserRow, name_row: NameRow, commit: Commit,
) -> (out: R)
    where UserRow: FnOnce(&U) -> Row,
        NameRow: FnOnce(&U, N) -> Index,
        Commit: FnOnce(Row, Index) -> R,
    requires
        user_row.requires((user,)),
        name_row.requires((user, name)),
        forall|row: Row, index: Index| user_row.ensures((user,), row)
            && name_row.ensures((user, name), index) ==> commit.requires((row, index)),
    ensures exists|row: Row, index: Index|
        user_row.ensures((user,), row) && name_row.ensures((user, name), index)
            && #[trigger] commit.ensures((row, index), out),
{
    let row = user_row(user);
    let index = name_row(user, name);
    assert(user_row.ensures((user,), row));
    assert(name_row.ensures((user, name), index));
    commit(row, index)
}

}
