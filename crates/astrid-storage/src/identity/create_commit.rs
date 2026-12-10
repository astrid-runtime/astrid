//! Pair the identity row with its display-name index before the atomic append.
pub(super) fn named_rows<U, N, Row, Index, R>(
    user: &U,
    name: N,
    user_row: impl FnOnce(&U) -> Row,
    name_row: impl FnOnce(&U, N) -> Index,
    commit: impl FnOnce(Row, Index) -> R,
) -> R {
    let row = user_row(user);
    let index = name_row(user, name);
    commit(row, index)
}
