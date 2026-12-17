//! Select the visible value slot when compacting a checkpoint and its deltas.
use std::collections::BTreeMap;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_deep_eq},
    std_specs::btree::btree_map_inv,
};

verus! {

/// Record the first occurrence of a key while walking deltas newest first.
#[expect(clippy::map_entry, reason = "Verus specifies contains_key and insert")]
pub(super) fn retain_latest<T: DeepView>(
    updates: &mut BTreeMap<Vec<u8>, Option<T>>, key: Vec<u8>, value: Option<T>,
)
    requires btree_map_inv(old(updates)), obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures btree_map_inv(final(updates)),
        final(updates).deep_view() == if old(updates).deep_view().contains_key(key.deep_view()) {
            old(updates).deep_view()
        } else { old(updates).deep_view().insert(key.deep_view(), value.deep_view()) },
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    if !updates.contains_key(&key) {
        updates.insert(key, value);
    }
}

/// Apply the selected slot, including a tombstone, to the old checkpoint.
pub(super) fn apply_slot<T: DeepView>(entries: &mut BTreeMap<Vec<u8>, T>, key: Vec<u8>, value: Option<T>)
    requires btree_map_inv(old(entries)), obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures btree_map_inv(final(entries)),
        final(entries).deep_view() == match value {
            Some(value) => old(entries).deep_view().insert(key.deep_view(), value.deep_view()),
            None => old(entries).deep_view().remove(key.deep_view()),
        },
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    match value {
        Some(value) => { entries.insert(key, value); },
        None => { entries.remove(&key); },
    }
}

}
