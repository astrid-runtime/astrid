//! Build recovered fence tables and merge them into the serving maps.
// The pinned Verus model for these table operations uses the default hasher.
#![allow(clippy::implicit_hasher)]

use std::{collections::HashMap, hash::Hash};
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::{hash_map_inv, obeys_key_model};
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;

/// Assemble a row in a recovered fence table.
pub fn install_row<K: Eq + Hash>(rows: &mut HashMap<K, u64>, principal: K, epoch: u64)
    requires hash_map_inv(old(rows)), obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures hash_map_inv(final(rows)), final(rows)@ == old(rows)@.insert(principal, epoch),
{
    rows.insert(principal, epoch);
}

pub open spec fn merged(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(a), Some(b)) => Some(if a >= b { a } else { b }),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

/// Publish an epoch while preserving any newer fence for the exact owner.
pub fn publish_one<K: Eq + Hash>(live: &mut HashMap<K, u64>, key: K, epoch: u64) -> (at: u64)
    requires hash_map_inv(old(live)), obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures hash_map_inv(final(live)),
        merged(old(live)@.get(key), Some(epoch)) == Some(at),
        final(live)@ == old(live)@.insert(key, at),
{
    let prior = lookup(live, &key);
    let at = match prior {
        Some(prior) if prior >= epoch => prior,
        _ => epoch,
    };
    install_row(live, key, at);
    at
}

/// Hydration can publish after a live revocation. Join epochs under the
/// caller's write lock so older recovery rows cannot retreat a fence.
pub fn publish<K: Eq + Hash>(live: &mut HashMap<K, u64>, recovered: HashMap<K, u64>)
    requires hash_map_inv(old(live)), hash_map_inv(&recovered),
        obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures hash_map_inv(final(live)),
        forall|key: K| #[trigger] final(live)@.get(key) == merged(old(live)@.get(key), recovered@.get(key)),
{
    let ghost initial = live@;
    let ghost source = recovered@;
    let mut rows = recovered.into_iter();
    let ghost mut done = Set::<K>::empty();
    proof {
        assert(rows.remaining().to_set() == source.kv_pairs());
        assert forall|k:K| #[trigger] source.contains_key(k) implies rows.remaining().contains((k,source[k])) by {
            assert(source.kv_pairs().contains((k,source[k])));
            assert(rows.remaining().to_set().contains((k,source[k])));
        }
        assert forall|i:int| 0 <= i < rows.remaining().len() implies ({
            let row = #[trigger] rows.remaining()[i];
            source.contains_key(row.0) && row.1 == source[row.0]
        }) by {
            let row = rows.remaining()[i];
            assert(rows.remaining().contains(row));
            assert(source.kv_pairs().contains(row));
            let k = choose|k:K| source.contains_key(k) && (k,source[k]) == row;
        }
    }
    let ghost mut left = vstd::std_specs::hash::into_iter_entries(rows).len() as int;
    loop
        invariant left == rows.remaining().len(), hash_map_inv(live), obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
            initial == old(live)@, source == recovered@,
            forall|k:K| #[trigger] source.contains_key(k) ==> done.contains(k) || rows.remaining().contains((k,source[k])),
            forall|i:int| 0 <= i < rows.remaining().len() ==> ({
                let row = #[trigger] rows.remaining()[i];
                source.contains_key(row.0) && row.1 == source[row.0]
            }),
            forall|k:K| #[trigger] live@.get(k) ==
                merged(initial.get(k), if done.contains(k) { source.get(k) } else { None }),
        decreases left,
    {
        let ghost before = rows.remaining();
        let Some((key, epoch)) = rows.next() else {
            assert(rows.remaining().len() == 0);
            assert forall|k:K| #[trigger] live@.get(k) == merged(initial.get(k),source.get(k)) by {
                if source.contains_key(k) && !done.contains(k) {
                    assert(rows.remaining().contains((k,source[k])));
                }
            }
            return;
        };
        assert(before[0] == (key,epoch));
        assert(source.get(key) == Some(epoch));
        let ghost previous = live@;
        let ghost processed = done;
        assert(previous.get(key) == merged(initial.get(key), if done.contains(key) { Some(epoch) } else { None }));
        let _at = publish_one(live, key, epoch);
        assert(merged(initial.get(key), Some(epoch)) == Some(_at)) by {
            match initial.get(key) { Some(v) => { if v >= epoch {} }, None => {} }
        }
        proof {
            left = left - 1;
            done = done.insert(key);
            assert forall|k:K| #[trigger] live@.get(k) ==
                merged(initial.get(k), if done.contains(k) { source.get(k) } else { None }) by {
                if k == key {
                    assert(done.contains(k));
                    assert(live@.get(k) == Some(_at));
                } else {
                    assert(live@.get(k) == previous.get(k));
                    assert(done.contains(k) == processed.contains(k));
                    assert(previous.get(k) ==
                        merged(initial.get(k), if processed.contains(k) { source.get(k) } else { None }));
                }
            }
            assert forall|k:K| #[trigger] source.contains_key(k) implies
                done.contains(k) || rows.remaining().contains((k,source[k])) by {
                if !done.contains(k) {
                    let i = choose|i:int| 0 <= i < before.len() && before[i] == (k,source[k]);
                    assert(i > 0);
                    assert(rows.remaining()[i-1] == before[i]);
                }
            }
        };
    }
}

/// Read the current fence for this exact owner.
#[must_use]
pub fn lookup<K: Eq + Hash>(live: &HashMap<K, u64>, principal: &K) -> (epoch: Option<u64>)
    requires hash_map_inv(live), obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures epoch == if live@.contains_key(*principal) { Some(live@[*principal]) } else { None },
{
    live.get(principal).copied()
}
}
