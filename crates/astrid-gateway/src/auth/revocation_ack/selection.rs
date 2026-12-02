//! Select only the acknowledgement corresponding to this request.
use vstd::prelude::*;

verus! {
pub(super) fn select<T, R, S, E>(
    expected: &T, completed: Option<T>, same_request: S, empty: E,
) -> (out: Option<R>)
    where S: FnOnce(&T, &T) -> bool, E: FnOnce() -> R,
    requires completed matches Some(ticket) ==> same_request.requires((expected, &ticket)),
        empty.requires(()),
    ensures
        completed.is_none() ==> out.is_none(),
        completed matches Some(ticket) ==> same_request.ensures((expected, &ticket), out.is_some()),
        out matches Some(response) ==> empty.ensures((), response),
{
    let ticket = completed?;
    if same_request(expected, &ticket) { Some(empty()) } else { None }
}
}
