//! Select the invocation's scoped store and retain owner admission through a host call.
use vstd::prelude::*;

verus! {

pub(crate) fn select<S>(invocation: Option<S>, runtime: S) -> (selected: S)
    ensures selected == match invocation { Some(store) => store, None => runtime },
{
    match invocation { Some(store) => store, None => runtime }
}

/// Find the first key outside the prefix skipped by the cursor.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "Verus checks the search interval and the midpoint bounds"
)]
pub(crate) fn page_start<K, Skip: Fn(&K) -> bool>(
    keys: &[K], skip: Skip, Ghost(skipped): Ghost<spec_fn(K) -> bool>,
) -> (start: usize)
    requires
        forall|i: int| 0 <= i < keys.len() ==> #[trigger] skip.requires((&keys[i],)),
        forall|i: int, result: bool| 0 <= i < keys.len()
            && #[trigger] skip.ensures((&keys[i],),result) ==> result == skipped(keys[i]),
        forall|i: int, j: int| 0 <= i <= j < keys.len()
            && #[trigger] skipped(keys[j]) ==> #[trigger] skipped(keys[i]),
    ensures
        start <= keys.len(),
        forall|i: int| 0 <= i < start ==> #[trigger] skipped(keys[i]),
        forall|i: int| start <= i < keys.len() ==> !#[trigger] skipped(keys[i]),
{
    let mut low = 0usize;
    let mut high = keys.len();
    while low < high
        invariant
            low <= high <= keys.len(),
            forall|i: int| 0 <= i < keys.len() ==> #[trigger] skip.requires((&keys[i],)),
            forall|i: int, result: bool| 0 <= i < keys.len()
                && #[trigger] skip.ensures((&keys[i],),result) ==> result == skipped(keys[i]),
            forall|i: int, j: int| 0 <= i <= j < keys.len()
                && #[trigger] skipped(keys[j]) ==> #[trigger] skipped(keys[i]),
            forall|i: int| 0 <= i < low ==> #[trigger] skipped(keys[i]),
            forall|i: int| high <= i < keys.len() ==> !#[trigger] skipped(keys[i]),
        decreases high - low,
    {
        let mid = low + (high - low) / 2;
        assert(low <= mid < high);
        assert(skip.requires((&keys[mid as int],)));
        let skip_mid = skip(&keys[mid]);
        assert(skip.ensures((&keys[mid as int],),skip_mid));
        assert(skip_mid == skipped(keys[mid as int]));
        if skip_mid {
            assert forall|i: int| 0 <= i <= mid implies #[trigger] skipped(keys[i]) by {
                if !skipped(keys[i]) {}
            };
            low = mid + 1;
        } else {
            assert forall|i: int| mid <= i < keys.len() implies !#[trigger] skipped(keys[i]) by {
                if skipped(keys[i]) {}
            };
            high = mid;
        }
    }
    low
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
