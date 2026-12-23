//! Select the invocation's scoped store and retain owner admission through a host call.
use vstd::prelude::*;

verus! {

pub(crate) fn select<S>(invocation: Option<S>, runtime: S) -> (selected: S)
    ensures selected == match invocation { Some(store) => store, None => runtime },
{
    match invocation { Some(store) => store, None => runtime }
}

/// Translate the guest limit and bound the selected page to its captured listing.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "Verus checks start is within the listing and count fits in the remainder"
)]
pub(crate) fn page_end(length: usize, start: usize, requested: u32) -> (end: usize)
    requires start <= length,
    ensures start <= end <= length,
        end as int - start as int == if length - start < page_limit(requested) {
            length - start
        } else { page_limit(requested) },
{
    let limit = if requested == 0 || requested > 1024 { 1024usize } else { requested as usize };
    let remaining = length - start;
    let count = if remaining < limit { remaining } else { limit };
    start + count
}

pub(crate) open spec fn page_limit(requested: u32) -> int {
    if requested == 0 || requested > 1024 { 1024 } else { requested as int }
}

/// A continuation may refer only to the final selected key of a nonterminal page.
pub(crate) fn page_continuation<K, CloneKey: FnOnce(&K) -> K>(
    keys: &[K], end: usize, length: usize, clone_key: CloneKey,
) -> (out: Option<K>)
    requires end <= length,
        end < length && keys.len() > 0 ==> clone_key.requires((&keys[keys.len() - 1],)),
    ensures end == length || keys.len() == 0 ==> out.is_none(),
        end < length && keys.len() > 0 ==> (out matches Some(key)
            && clone_key.ensures((&keys[keys.len() - 1],),key)),
{
    if end < length { keys.last().map(clone_key) } else { None }
}

/// The host sink returns only after the awaited store operation completes.
/// Borrowing the owned guard keeps the admission in this frame for the call.
pub(crate) fn dispatch<G, S, E, R, F>(guard: G, store: S, effect: E, sink: F) -> (result: R)
    where F: FnOnce(&G, S, E) -> R,
    requires sink.requires((&guard, store, effect)),
    ensures sink.ensures((&guard, store, effect), result),
{
    sink(&guard, store, effect)
}

}
