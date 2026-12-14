//! Pair the identity row with its display-name index before the atomic append.
use vstd::prelude::*;

verus! {

pub(super) fn named_rows<U, N, Row, Index, R, E, UserRow, NameRow, Commit>(
    user: &U, name: N, user_row: UserRow, name_row: NameRow, commit: Commit,
) -> (out: Result<R,E>)
    where UserRow: FnOnce(&U) -> Result<Row,E>,
        NameRow: FnOnce(&U, N) -> Result<Index,E>,
        Commit: FnOnce(Row, Index) -> Result<R,E>,
    requires
        user_row.requires((user,)),
        forall|row:Row| #[trigger] user_row.ensures((user,),Ok(row)) ==> name_row.requires((user,name)),
        forall|row:Row,index:Index| user_row.ensures((user,),Ok(row))
            && name_row.ensures((user,name),Ok(index)) ==> #[trigger] commit.requires((row,index)),
    ensures
        (out matches Err(e) && user_row.ensures((user,),Err(e))) ||
        exists|row:Row| #[trigger] user_row.ensures((user,),Ok(row)) && (
            (out matches Err(e) && name_row.ensures((user,name),Err(e))) ||
            exists|index:Index| #[trigger] name_row.ensures((user,name),Ok(index))
                && commit.ensures((row,index),out)
        ),
{
    let row = user_row(user)?;
    let index = name_row(user,name)?;
    commit(row,index)
}

/// Only an applied atomic batch acknowledges creation of its named user.
pub(super) fn acknowledge<E, Refuse:FnOnce()->E>(
    result:Result<bool,E>, refuse:Refuse,
) -> (out:Result<(),E>)
    requires result == Ok(false) ==> refuse.requires(()),
    ensures match result {
        Ok(true) => out == Ok(()),
        Ok(false) => out matches Err(error) && refuse.ensures((),error),
        Err(error) => out == Err(error),
    },
{
    if result? {Ok(())} else {Err(refuse())}
}

}
