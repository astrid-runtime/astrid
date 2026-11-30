//! Build the recovered principal fence table and install it before serving.
use std::{collections::HashMap, hash::Hash};
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::{hash_map_inv, obeys_key_model};

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;

pub(crate) fn install_row<K: Eq + Hash>(rows: &mut HashMap<K, u64>, principal: K, epoch: u64)
    requires hash_map_inv(old(rows)), obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures hash_map_inv(final(rows)), final(rows)@ == old(rows)@.insert(principal, epoch),
{
    rows.insert(principal, epoch);
}

pub(crate) fn publish<K>(live: &mut HashMap<K, u64>, recovered: HashMap<K, u64>)
    ensures *final(live) == recovered,
{
    *live = recovered;
}

pub(crate) fn lookup<K: Eq + Hash>(live: &HashMap<K, u64>, principal: &K) -> (epoch: Option<u64>)
    requires hash_map_inv(live), obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures epoch == if live@.contains_key(*principal) { Some(live@[*principal]) } else { None },
{
    live.get(principal).copied()
}
}
