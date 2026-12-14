//! Dispatch owned persistent entries to the native reaper outside the registry lock.
use super::process_batch::Reaper;
use std::{collections::HashMap, hash::Hash};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::{
    hash::{hash_map_inv, obeys_key_model},
    iter::IteratorSpec,
};

verus! {
broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::seq_lib::group_seq_properties};

/// Return the exact tracker reservation after disposing of injection custody.
pub(super) fn finish_rejected_cleanup<I, R, Dispose: FnOnce(I)>(
    injection: I, reservation: R, dispose: Dispose,
) -> (retained: R)
    requires dispose.requires((injection,)),
    ensures retained == reservation, dispose.ensures((injection,), ()),
{
    dispose(injection);
    reservation
}

/// Observe and reserve the same tracker while retaining the registry guard.
pub(super) fn reserve_while_open<G, T, R, Closed, Reserve>(
    guard: G, tracker: &T, closed: Closed, reserve: Reserve,
) -> (out: Option<R>)
    where Closed: FnOnce(&G, &T) -> bool, Reserve: FnOnce(&G, &T) -> R,
    requires closed.requires((&guard, tracker)),
        closed.ensures((&guard, tracker), false) ==> reserve.requires((&guard, tracker)),
    ensures match out {
        Some(reservation) => closed.ensures((&guard, tracker), false)
            && reserve.ensures((&guard, tracker), reservation),
        None => closed.ensures((&guard, tracker), true),
    },
{
    if closed(&guard, tracker) {
        None
    } else {
        Some(reserve(&guard, tracker))
    }
}

/// Start the monitor wait only after the registry has been sealed and swept.
pub(super) fn seal_sweep_wait<I,T,Seal,Sweep,Wait>(
    registry:I, seal:Seal, sweep:Sweep, wait:Wait,
) -> (out:T)
    where I:Copy, Seal:FnOnce(I), Sweep:FnOnce(I), Wait:FnOnce(I)->T,
    requires seal.requires((registry,)), sweep.requires((registry,)), wait.requires((registry,)),
    ensures seal.ensures((registry,),()), sweep.ensures((registry,),()),
        wait.ensures((registry,),out),
{
    seal(registry);
    sweep(registry);
    wait(registry)
}

#[cfg(verus_keep_ghost)]
fn monitor_wait_uses_the_sealed_registry(registry:u64) -> (out:u64)
    ensures out == registry,
{
    seal_sweep_wait(registry,
        |_:u64| {},
        |_:u64| {},
        |selected:u64| -> (out:u64) ensures out == selected, { selected },
    )
}

/// Replace the live registry while holding its mutex. Reap the old map after unlock.
pub(super) fn take_all<K: Eq + Hash, T>(entries: &mut HashMap<K,T>) -> (drained: HashMap<K,T>)
    requires hash_map_inv(old(entries)),
    ensures hash_map_inv(final(entries)), hash_map_inv(&drained), drained@ == old(entries)@,
        final(entries)@ == Map::<K,T>::empty(),
{
    let mut drained = HashMap::new();
    std::mem::swap(entries, &mut drained);
    drained
}

pub(super) open spec fn values<K,T>(pairs: Seq<(K,T)>) -> Seq<T> {
    pairs.map(|_,pair:(K,T)| pair.1)
}

pub(super) fn reap_all<K: Eq + Hash, T, R: Reaper<T>>(drained: HashMap<K,T>, reaper: &mut R)
    requires hash_map_inv(&drained), obeys_key_model::<K>(),
    ensures exists|order:Seq<(K,T)>| order.no_duplicates() && order.to_set() == drained@.kv_pairs()
        && final(reaper).calls() == old(reaper).calls() + values(order),
{
    let ghost prior = reaper.calls();
    let mut iter = drained.into_iter();
    let ghost order = iter.remaining();
    loop
        invariant
            iter.decrease().is_some(), prior == old(reaper).calls(),
            order.no_duplicates(), order.to_set() == drained@.kv_pairs(),
            reaper.calls() + values(iter.remaining()) == prior + values(order),
        decreases iter.decrease().unwrap(),
    {
        let ghost remaining = iter.remaining();
        let Some((_,entry)) = iter.next() else {
            assert(values(remaining) =~= Seq::<T>::empty());
            assert(reaper.calls() + values(remaining) =~= reaper.calls());
            assert(reaper.calls() == prior + values(order));
            return;
        };
        assert(values(remaining) =~= seq![entry] + values(iter.remaining()));
        reaper.reap(entry);
        assert(reaper.calls() + values(iter.remaining()) =~= prior + values(order));
    }
}
}
