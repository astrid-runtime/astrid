//! Select the visible value slot when compacting a checkpoint and its deltas.
use super::{checkpoint_value::ValueSlot, delta_mutation::Mutation};
use std::collections::BTreeMap;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_deep_eq},
    std_specs::{btree::btree_map_inv, iter::IteratorSpec},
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

#[cfg(verus_keep_ghost)]
pub(super) type SlotView = <ValueSlot as DeepView>::V;

pub(super) open spec fn retain_prefix(
    before: Map<Seq<u8>, Option<SlotView>>, rows: Seq<Mutation>, count: nat,
) -> Map<Seq<u8>, Option<SlotView>>
    decreases count,
{
    if count == 0 {
        before
    } else {
        let prior = retain_prefix(before, rows, (count - 1) as nat);
        let row = rows[count - 1];
        if prior.contains_key(row.key@) {
            prior
        } else {
            prior.insert(row.key@, row.value.deep_view())
        }
    }
}

/// A selected slot comes from the first matching row, unless a newer
/// delta already supplied the address.
pub(super) proof fn retained_slot(
    before: Map<Seq<u8>, Option<SlotView>>, rows: Seq<Mutation>, count: nat, address: Seq<u8>,
)
    requires count <= rows.len(),
    ensures
        before.contains_key(address) ==> retain_prefix(before, rows, count).contains_key(address)
            && retain_prefix(before, rows, count)[address] == before[address],
        !before.contains_key(address) ==> {
            let after = retain_prefix(before, rows, count);
            &&& after.contains_key(address) == (exists|i: int| 0 <= i < count && (#[trigger] rows[i]).key@ == address)
            &&& forall|i: int| 0 <= i < count && (#[trigger] rows[i]).key@ == address
                && (forall|j: int| 0 <= j < i ==> (#[trigger] rows[j]).key@ != address)
                ==> after[address] == rows[i].value.deep_view()
        },
    decreases count,
{
    if count != 0 {
        let last = count - 1;
        retained_slot(before, rows, last as nat, address);
        reveal_with_fuel(retain_prefix, 2);
        if !before.contains_key(address) {
            assert forall|i: int| 0 <= i < count && (#[trigger] rows[i]).key@ == address
                && (forall|j: int| 0 <= j < i ==> (#[trigger] rows[j]).key@ != address)
                implies retain_prefix(before, rows, count)[address] == rows[i].value.deep_view() by {
                if i == last {
                    assert(!retain_prefix(before, rows, last as nat).contains_key(address));
                }
            }
        }
    }
}

/// Fold a decoded delta into the newest-first slot selection.
pub(super) fn retain_delta(
    updates: &mut BTreeMap<Vec<u8>, Option<ValueSlot>>, rows: Vec<Mutation>,
)
    requires btree_map_inv(old(updates)), obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures btree_map_inv(final(updates)),
        final(updates).deep_view() == retain_prefix(old(updates).deep_view(), rows@, rows@.len()),
{
    let ghost original = rows@;
    let ghost before = updates.deep_view();
    let mut iter = rows.into_iter();
    let ghost mut processed = 0nat;
    loop
        invariant
            btree_map_inv(updates), obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
            original == rows@, before == old(updates).deep_view(),
            0 <= processed <= original.len(),
            IteratorSpec::remaining(&iter) == original.skip(processed as int),
            updates.deep_view() == retain_prefix(before, original, processed),
        decreases original.len() - processed,
    {
        let Some(row) = iter.next() else {
            assert(processed == original.len());
            return;
        };
        assert(row == original[processed as int]);
        assert(row.key.deep_view() =~= row.key@);
        retain_latest(updates, row.key, row.value);
        proof {
            processed = processed + 1;
            assert(retain_prefix(before, original, processed) == updates.deep_view());
        };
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
