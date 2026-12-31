//! Select the visible value slot when compacting a checkpoint and its deltas.
#[cfg(verus_keep_ghost)]
use super::delta_chain;
use super::{ObjectId, checkpoint_value::ValueSlot, delta_chain::Head, delta_mutation::Mutation};
use std::collections::{BTreeMap, BTreeSet};
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq, obeys_cmp_deep_eq},
    std_specs::{
        btree::{btree_map_inv, btree_set_inv},
        iter::IteratorSpec,
    },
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

pub(super) type SlotUpdates = BTreeMap<Vec<u8>, Option<ValueSlot>>;

pub(super) enum FoldError<E> {
    Cycle(ObjectId),
    Source(E),
    Overflow,
    Boundary,
}

pub(super) open spec fn chain_slots(steps: Seq<delta_chain::Step>)
    -> Map<Seq<u8>, Option<SlotView>>
    decreases steps.len(),
{
    if steps.len() == 0 {
        Map::empty()
    } else {
        let rows = steps.last().mutations@;
        retain_prefix(chain_slots(steps.drop_last()), rows, rows.len())
    }
}

/// The production fold uses the first occurrence across the authenticated
/// newest-first chain, including a tombstone. An untouched key falls through.
pub(super) proof fn selected_chain_slot(
    steps: Seq<delta_chain::Step>, address: Seq<u8>,
)
    ensures
        chain_slots(steps).contains_key(address) == (exists|i:int,j:int|
            0 <= i < steps.len() && 0 <= j < steps[i].mutations.len()
            && (#[trigger] steps[i].mutations@[j]).key@ == address),
        forall|i:int,j:int| 0 <= i < steps.len() && 0 <= j < steps[i].mutations.len()
            && (#[trigger] steps[i].mutations@[j]).key@ == address
            && (forall|k:int,l:int| 0 <= k < i && 0 <= l < steps[k].mutations.len()
                ==> (#[trigger] steps[k].mutations@[l]).key@ != address)
            && (forall|l:int| 0 <= l < j ==> (#[trigger] steps[i].mutations@[l]).key@ != address)
            ==> chain_slots(steps)[address] == steps[i].mutations@[j].value.deep_view(),
    decreases steps.len(),
{
    if steps.len() > 0 {
        let prefix = steps.drop_last();
        let last = steps.len() - 1;
        let rows = steps[last].mutations@;
        let prior = chain_slots(prefix);
        selected_chain_slot(prefix,address);
        retained_slot(prior,rows,rows.len(),address);
        assert forall|i:int,j:int| 0 <= i < prefix.len() && 0 <= j < prefix[i].mutations.len()
            implies (#[trigger] prefix[i].mutations@[j]) == steps[i].mutations@[j] by {
            assert(prefix[i] == steps[i]);
        }
        assert(chain_slots(steps).contains_key(address) == (exists|i:int,j:int|
            0 <= i < steps.len() && 0 <= j < steps[i].mutations.len()
            && (#[trigger] steps[i].mutations@[j]).key@ == address)) by {
            if chain_slots(steps).contains_key(address) {
                if prior.contains_key(address) {
                    let (i,j) = choose|i:int,j:int| 0 <= i < prefix.len()
                        && 0 <= j < prefix[i].mutations.len()
                        && (#[trigger] prefix[i].mutations@[j]).key@ == address;
                    assert(steps[i].mutations@[j].key@ == address);
                } else {
                    let j = choose|j:int| 0 <= j < rows.len() && (#[trigger] rows[j]).key@ == address;
                    assert(steps[last].mutations@[j].key@ == address);
                }
            } else if exists|i:int,j:int| 0 <= i < steps.len() && 0 <= j < steps[i].mutations.len()
                && (#[trigger] steps[i].mutations@[j]).key@ == address
            {
                let (i,j) = choose|i:int,j:int| 0 <= i < steps.len() && 0 <= j < steps[i].mutations.len()
                    && (#[trigger] steps[i].mutations@[j]).key@ == address;
                if i == last {
                    assert(rows[j].key@ == address);
                } else {
                    assert(prefix[i].mutations@[j].key@ == address);
                }
            }
        }
        assert forall|i:int,j:int| 0 <= i < steps.len() && 0 <= j < steps[i].mutations.len()
            && (#[trigger] steps[i].mutations@[j]).key@ == address
            && (forall|k:int,l:int| 0 <= k < i && 0 <= l < steps[k].mutations.len()
                ==> (#[trigger] steps[k].mutations@[l]).key@ != address)
            && (forall|l:int| 0 <= l < j ==> (#[trigger] steps[i].mutations@[l]).key@ != address)
            implies chain_slots(steps)[address] == steps[i].mutations@[j].value.deep_view() by {
            if i < last {
                assert(prefix[i].mutations@[j].key@ == address);
                assert(prior.contains_key(address));
            } else {
                assert(!prior.contains_key(address));
                assert(rows[j].key@ == address);
            }
        }
    }
}

pub(super) open spec fn follows<P, E, L: Fn(&P, ObjectId) -> Result<Head, E>>(
    owner: &P, head: Option<ObjectId>, steps: Seq<delta_chain::Step>,
    cursor: Option<ObjectId>, read: L,
) -> bool {
    match head {
        Some(head) => delta_chain::follows(owner, head, steps, cursor, read),
        None => steps.len() == 0 && cursor.is_none(),
    }
}

pub(super) open spec fn ends_at<P, E, L: Fn(&P, ObjectId) -> Result<Head, E>>(
    owner: &P, steps: Seq<delta_chain::Step>, cursor: Option<ObjectId>,
    tree: Option<ObjectId>, read: L,
) -> bool {
    match cursor {
        Some(id) => !delta_chain::ids(steps).contains(id)
            && exists|totals| #[trigger] read.ensures((owner, id), Ok(Head::Checkpoint { tree, totals })),
        None => tree.is_none(),
    }
}

fn same_tree(actual: Option<ObjectId>, expected: Option<ObjectId>) -> (same: bool)
    ensures same == (actual == expected),
{
    match (actual, expected) {
        (Some(actual), Some(expected)) => actual.same(&expected),
        (None, None) => true,
        _ => false,
    }
}

/// Stream the exact owner-scoped predecessor chain without retaining decoded
/// batches after their slots have been folded.
pub(super) fn collect<P, E, L: Fn(&P, ObjectId) -> Result<Head, E>>(
    owner: &P, head: Option<ObjectId>, expected_tree: Option<ObjectId>, expected_depth: u64, read: L,
) -> (out: Result<SlotUpdates, FoldError<E>>)
    requires
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|p: &P, id: ObjectId| #[trigger] read.requires((p, id)),
    ensures out matches Ok(updates) ==> btree_map_inv(&updates)
        && exists|steps: Seq<delta_chain::Step>, end: Option<ObjectId>|
            #[trigger] follows(owner, head, steps, end, read)
            && ends_at(owner, steps, end, expected_tree, read)
            && steps.len() == expected_depth
            && updates.deep_view() == chain_slots(steps),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut updates = BTreeMap::new();
    let mut cursor = head;
    let mut visited = BTreeSet::new();
    let mut depth = 0u64;
    let ghost mut steps = Seq::<delta_chain::Step>::empty();
    proof {
        vstd::std_specs::btree::lemma_btree_map_deepview_dom(updates);
        assert(updates.deep_view().dom() =~= Set::<Seq<u8>>::empty());
        assert(updates.deep_view() =~= Map::<Seq<u8>, Option<SlotView>>::empty());
    }
    loop
        invariant
            obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
            obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
            forall|p: &P, id: ObjectId| #[trigger] read.requires((p, id)),
            btree_map_inv(&updates), btree_set_inv(&visited),
            visited@ == delta_chain::ids(steps).to_set(), depth == steps.len(),
            follows(owner, head, steps, cursor, read),
            updates.deep_view() == chain_slots(steps),
        decreases u64::MAX - depth,
    {
        let Some(id) = cursor else {
            if expected_tree.is_some() || depth != expected_depth {
                return Err(FoldError::Boundary);
            }
            assert(ends_at(owner, steps, cursor, expected_tree, read));
            return Ok(updates);
        };
        if !visited.insert(id) {
            return Err(FoldError::Cycle(id));
        }
        let decoded = match read(owner, id) {
            Ok(decoded) => decoded,
            Err(error) => return Err(FoldError::Source(error)),
        };
        match decoded {
            Head::Checkpoint { tree, totals: _totals } => {
                if !same_tree(tree, expected_tree) || depth != expected_depth {
                    return Err(FoldError::Boundary);
                }
                assert(read.ensures((owner, id), Ok(Head::Checkpoint { tree, totals: _totals })));
                assert(tree == expected_tree);
                assert(ends_at(owner, steps, cursor, expected_tree, read));
                return Ok(updates);
            },
            Head::Delta { previous, depth: _row_depth, delta_bytes: _delta_bytes, mutations, totals: _totals } => {
                let Some(next_depth) = depth.checked_add(1) else {
                    return Err(FoldError::Overflow);
                };
                let ghost step = delta_chain::Step {
                    object: id, depth: _row_depth, delta_bytes: _delta_bytes, mutations, totals: _totals,
                };
                retain_delta(&mut updates, mutations);
                proof {
                    reveal_with_fuel(chain_slots, 2);
                    assert(steps.push(step).drop_last() =~= steps);
                    let start = head.unwrap();
                    delta_chain::extend(owner, start, steps, step, previous, read);
                    steps = steps.push(step);
                }
                cursor = previous;
                depth = next_depth;
            },
        }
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
