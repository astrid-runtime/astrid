//! Move the original teardown guard into the callback that owns cleanup.
use vstd::prelude::*;

verus! {

pub(super) fn retain<C, G, F, Wrap, Finish>(
    slot: &mut Option<C>, guard: G, finish: F, wrap: Wrap, complete: Finish,
)
    where Wrap: FnOnce(C, G, F) -> C, Finish: FnOnce(G, F),
    requires
        *old(slot) matches Some(callback) ==> wrap.requires((callback, guard, finish)),
        old(slot).is_none() ==> complete.requires((guard, finish)),
    ensures match *old(slot) {
        Some(callback) => *final(slot) matches Some(wrapped)
            && wrap.ensures((callback, guard, finish), wrapped),
        None => final(slot).is_none() && complete.ensures((guard, finish), ()),
    },
{
    match slot.take() {
        Some(callback) => *slot = Some(wrap(callback, guard, finish)),
        None => complete(guard, finish),
    }
}

}
