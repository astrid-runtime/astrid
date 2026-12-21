//! Bind conditional registry removal to the requested key and allocation.

use vstd::prelude::*;

verus! {

/// Confirm the row returned by the conditional removal on the guarded table.
pub(crate) fn remove_from_live_table<Table, G, I, L, Remove, SameKey, SameLease>(
    table: &Table, guard: &G, id: &I, selected: &L, remove: Remove,
    same_key: SameKey, same_lease: SameLease,
) -> (removed: bool)
    where Remove: FnOnce(&Table, &G, &I, &L) -> Option<(I, L)>,
        SameKey: FnOnce(&I, &I) -> bool, SameLease: FnOnce(&L, &L) -> bool,
    requires remove.requires((table, guard, id, selected)),
        forall|key: &I, row: &L|
            #[trigger] remove.ensures((table, guard, id, selected), Some((*key, *row)))
            ==> same_key.requires((id, key))
                && (same_key.ensures((id, key), true) ==> same_lease.requires((selected, row))),
    ensures
        removed ==> exists|key: &I, row: &L|
            #[trigger] remove.ensures((table, guard, id, selected), Some((*key, *row)))
            && same_key.ensures((id, key), true) && same_lease.ensures((selected, row), true),
        !removed ==> remove.ensures((table, guard, id, selected), None)
            || exists|key: &I, row: &L|
                #[trigger] remove.ensures((table, guard, id, selected), Some((*key, *row)))
                && (same_key.ensures((id, key), false) || (same_key.ensures((id, key), true)
                    && same_lease.ensures((selected, row), false))),
{
    let Some((key, row)) = remove(table, guard, id, selected) else {
        return false;
    };
    matches_registry_removal(id, &key, selected, &row, same_key, same_lease)
}

/// Check and consume one occupied entry while its shard remains exclusively held.
pub(crate) fn remove_occupied_registry_entry<Entry, Row, Inspect, Remove>(
    occupied: Entry, inspect: Inspect, remove: Remove,
) -> (out: Result<Row,Entry>)
    where Inspect: FnOnce(&Entry) -> bool, Remove: FnOnce(Entry) -> Row,
    requires inspect.requires((&occupied,)),
        inspect.ensures((&occupied,), true) ==> remove.requires((occupied,)),
    ensures match out {
        Ok(row) => inspect.ensures((&occupied,), true) && remove.ensures((occupied,), row),
        Err(entry) => entry == occupied && inspect.ensures((&occupied,), false),
    },
{
    if inspect(&occupied) { Ok(remove(occupied)) } else { Err(occupied) }
}

/// Authorize removal only for the requested key and selected allocation.
pub(crate) fn matches_registry_removal<K, L, SameKey, SameLease>(
    key: &K, observed_key: &K, selected: &L, observed: &L,
    same_key: SameKey, same_lease: SameLease,
) -> (matches: bool)
    where SameKey: FnOnce(&K, &K) -> bool, SameLease: FnOnce(&L, &L) -> bool,
    requires
        same_key.requires((key, observed_key)),
        same_key.ensures((key, observed_key), true) ==> same_lease.requires((selected, observed)),
    ensures
        matches ==> same_key.ensures((key, observed_key), true)
            && same_lease.ensures((selected, observed), true),
        !matches ==> same_key.ensures((key, observed_key), false)
            || (same_key.ensures((key, observed_key), true)
                && same_lease.ensures((selected, observed), false)),
{
    same_key(key, observed_key) && same_lease(selected, observed)
}

}
