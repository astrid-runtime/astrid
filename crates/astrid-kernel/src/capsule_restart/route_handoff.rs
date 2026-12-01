//! Close the retired runtime's admission before opening a ready replacement.

use vstd::prelude::*;

verus! {

pub(super) fn handoff<P, N, R, C, O>(
    previous: P, replacement: N, close: C, open: O,
) -> (out: (P, N))
    where C: FnOnce(&P) -> R, O: FnOnce(&N, R),
    requires
        close.requires((&previous,)),
        forall|closed: R| #[trigger] close.ensures((&previous,), closed)
            ==> open.requires((&replacement, closed)),
    ensures
        out == (previous, replacement),
        exists|closed: R| close.ensures((&previous,), closed) && open.ensures((&replacement, closed), ()),
{
    let closed = close(&previous);
    let ghost observed = closed;
    open(&replacement, closed);
    assert(close.ensures((&previous,), observed));
    assert(open.ensures((&replacement, observed), ()));
    assert(exists|done: R| close.ensures((&previous,), done)
        && open.ensures((&replacement, done), ()));
    (previous, replacement)
}

}
