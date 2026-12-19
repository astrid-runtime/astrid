//! Selection of one persistent process while the caller holds its registry lock.
use std::{collections::HashMap, hash::Hash};
use vstd::prelude::*;

use super::registry_keys;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_eq::obeys_concrete_eq,
    std_specs::hash::{hash_map_inv, obeys_key_model},
};

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;

pub(super) fn empty_registry<K: Eq + Hash, T>() -> (entries: HashMap<K, T>)
    ensures hash_map_inv(&entries), entries@ == Map::empty(),
{
    HashMap::new()
}

pub(super) fn matches(principal: &[u8], capsule: &[u8], creator: &[u8], package: &[u8]) -> (yes: bool)
    ensures yes == (principal@ == creator@ && capsule@ == package@),
{
    if principal != creator || capsule != package { return false; }
    assert(principal@ =~= creator@);
    assert(capsule@ =~= package@);
    true
}

pub(super) enum Selection<'a,T> { Absent, Foreign, Owned(&'a T) }

pub(super) fn select<'a,K: Eq + Hash,T,F: FnOnce(&'a T) -> bool>(
    entries: &'a HashMap<K,T>, key: &K, owns: F,
) -> (out: Selection<'a,T>)
    requires hash_map_inv(entries), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        entries@.contains_key(*key) ==> owns.requires((&entries@[*key],)),
    ensures match out {
        Selection::Absent => !entries@.contains_key(*key),
        Selection::Foreign => entries@.contains_key(*key) && owns.ensures((&entries@[*key],),false),
        Selection::Owned(entry) => entries@.contains_key(*key) && *entry == entries@[*key]
            && owns.ensures((entry,),true),
    },
{
    let Some(entry) = entries.get(key) else { return Selection::Absent; };
    if owns(entry) { Selection::Owned(entry) } else { Selection::Foreign }
}

/// Project the selected row without exposing a foreign or absent entry.
pub(super) fn disclose<'a,K: Eq + Hash,T,R,O: FnOnce(&'a T)->bool,P: FnOnce(&'a T)->R>(
    entries:&'a HashMap<K,T>, key:&K, owns:O, project:P,
) -> (out:Option<R>)
    requires hash_map_inv(entries), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        entries@.contains_key(*key) ==> owns.requires((&entries@[*key],)),
        entries@.contains_key(*key) && owns.ensures((&entries@[*key],),true)
            ==> project.requires((&entries@[*key],)),
    ensures match out {
        Some(info) => entries@.contains_key(*key)
            && owns.ensures((&entries@[*key],),true)
            && project.ensures((&entries@[*key],),info),
        None => !entries@.contains_key(*key) || owns.ensures((&entries@[*key],),false),
    },
{
    match select(entries,key,owns) {
        Selection::Owned(entry) => Some(project(entry)),
        Selection::Absent | Selection::Foreign => None,
    }
}

/// Keep successful observations in input order, including repeated requests.
pub(super) fn disclose_many<Q,R,F:Fn(&Q)->Option<R>>(requests:&[Q], disclose:F)
    -> (out:Vec<R>)
    requires forall|i:int| 0 <= i < requests@.len() ==> disclose.requires((&requests@[i],)),
    ensures exists|observed:Seq<Option<R>>| #[trigger] observed.len() == requests@.len()
        && (forall|i:int| 0 <= i < observed.len()
            ==> #[trigger] disclose.ensures((&requests@[i],), observed[i]))
        && out@ == observed.filter(|reply:Option<R>| reply.is_some()).map_values(|reply:Option<R>| reply.unwrap()),
{
    let mut out = Vec::new();
    let mut i = 0;
    let ghost mut observed = Seq::<Option<R>>::empty();
    while i < requests.len()
        invariant i <= requests@.len(), observed.len() == i,
            forall|j:int| 0 <= j < requests@.len() ==> disclose.requires((&requests@[j],)),
            forall|j:int| 0 <= j < i ==> #[trigger] disclose.ensures((&requests@[j],), observed[j]),
            out@ == observed.filter(|reply:Option<R>| reply.is_some()).map_values(|reply:Option<R>| reply.unwrap()),
        decreases requests@.len() - i,
    {
        let reply = disclose(&requests[i]);
        let ghost previous = observed;
        let ghost saved = reply;
        if let Some(info) = reply {
            out.push(info);
        }
        proof {
            observed = observed.push(saved);
            assert forall|j:int| 0 <= j < i+1 implies
                #[trigger] disclose.ensures((&requests@[j],),observed[j]) by {
                if j < i { assert(observed[j] == previous[j]); }
                else { assert(observed[j] == saved); }
            }
            let keep = |item:Option<R>| item.is_some();
            let unwrap = |item:Option<R>| item.unwrap();
            previous.lemma_filter_push(saved,keep);
            assert(out@ =~= observed.filter(keep).map_values(unwrap));
        }
        i += 1;
    }
    out
}

/// Project each matching entry once, in the registry scan order.
pub(super) fn list<'a,K:Copy + Eq + Hash,T,R,F:Fn(&T)->bool,P:Fn(&'a T)->R>(
    entries:&'a HashMap<K,T>, matches:F, project:P,
) -> (out:Vec<R>)
    requires hash_map_inv(entries), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        forall|k:K| entries@.contains_key(k) ==> matches.requires((&entries@[k],)),
        forall|k:K| entries@.contains_key(k) && matches.ensures((&entries@[k],),true)
            ==> project.requires((&entries@[k],)),
    ensures exists|keys:Seq<K>| #[trigger] keys.len() == out@.len()
        && keys.no_duplicates()
        && (forall|k:K| entries@.contains_key(k) ==> matches.ensures((&entries@[k],),keys.contains(k)))
        && (forall|i:int| 0 <= i < keys.len() ==> entries@.contains_key(#[trigger] keys[i])
            && project.ensures((&entries@[keys[i]],),out@[i])),
{
    let keys = registry_keys::keys_for(entries,matches,|key:&K| -> (out:K) ensures out == *key, { *key });
    let mut out = Vec::with_capacity(keys.len());
    let mut i = 0;
    while i < keys.len()
        invariant i <= keys@.len(), i == out@.len(), keys@.no_duplicates(),
            hash_map_inv(entries), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
            forall|k:K| entries@.contains_key(k) ==> matches.ensures((&entries@[k],),keys@.contains(k)),
            forall|k:K| keys@.contains(k) ==> entries@.contains_key(k),
            forall|k:K| entries@.contains_key(k) && matches.ensures((&entries@[k],),true)
                ==> project.requires((&entries@[k],)),
            forall|j:int| 0 <= j < i ==> entries@.contains_key(#[trigger] keys@[j])
                && project.ensures((&entries@[keys@[j]],),out@[j]),
        decreases keys@.len() - i,
    {
        let key = keys[i];
        assert(keys@.contains(key));
        assert(entries@.contains_key(key));
        assert(matches.ensures((&entries@[key],),true));
        if let Some(entry) = entries.get(&key) {
            assert(*entry == entries@[key]);
            out.push(project(entry));
        } else {
            assert(false);
        }
        i += 1;
    }
    assert forall|i:int| 0 <= i < keys@.len() implies entries@.contains_key(#[trigger] keys@[i])
        && project.ensures((&entries@[keys@[i]],),out@[i]) by {
        assert(keys@.contains(keys@[i]));
    }
    out
}

/// Revalidate the selected entry under the removal guard after an async wait.
pub(super) fn remove_if_same<K: Eq + Hash, T, Same: FnOnce(&T) -> bool>(
    entries: &mut HashMap<K, T>, key: &K, same: Same,
) -> (out: Option<T>)
    requires hash_map_inv(old(entries)), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        old(entries)@.contains_key(*key) ==> same.requires((&old(entries)@[*key],)),
    ensures hash_map_inv(final(entries)),
        match out {
            Some(removed) => old(entries)@.contains_key(*key)
                && removed == old(entries)@[*key]
                && same.ensures((&old(entries)@[*key],), true)
                && final(entries)@ == old(entries)@.remove(*key),
            None => final(entries)@ == old(entries)@,
        },
{
    let entry = entries.get(key)?;
    if same(entry) { entries.remove(key) } else { None }
}

pub(super) enum Release<T> { Absent, Foreign, Live, Removed(T) }

/// Both observations and the removal run under the same registry guard.
pub(super) fn release<K: Eq + Hash,T,O:FnOnce(&T)->bool,L:FnOnce(&T)->bool>(
    entries:&mut HashMap<K,T>, key:&K, owns:O, live:L,
) -> (out:Release<T>)
    requires hash_map_inv(old(entries)), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        old(entries)@.contains_key(*key) ==> owns.requires((&old(entries)@[*key],)),
        old(entries)@.contains_key(*key) && owns.ensures((&old(entries)@[*key],),true)
            ==> live.requires((&old(entries)@[*key],)),
    ensures hash_map_inv(final(entries)), ({
        let before = old(entries)@;
        let e = before[*key];
        match out {
            Release::Absent => !before.contains_key(*key) && final(entries)@ == before,
            Release::Foreign => before.contains_key(*key) && owns.ensures((&e,),false)
                && final(entries)@ == before,
            Release::Live => before.contains_key(*key) && owns.ensures((&e,),true)
                && live.ensures((&e,),true) && final(entries)@ == before,
            Release::Removed(removed) => before.contains_key(*key) && removed == e
                && owns.ensures((&e,),true) && live.ensures((&e,),false)
                && final(entries)@ == before.remove(*key),
        }
    }),
{
    let Some(entry) = entries.get(key) else { return Release::Absent; };
    if !owns(entry) { return Release::Foreign; }
    if live(entry) { return Release::Live; }
    match entries.remove(key) {
        Some(removed) => Release::Removed(removed),
        None => Release::Absent,
    }
}

/// Dispatch retirement only for the exact entry removed by an owned release.
pub(super) fn finish_release<T, E, Reap: FnOnce(T)>(
    outcome: Release<T>, foreign: E, live: E, reap: Reap,
) -> (out: Result<(), E>)
    requires outcome matches Release::Removed(entry) ==> reap.requires((entry,)),
    ensures match outcome {
        Release::Absent => out == Ok(()),
        Release::Foreign => out == Err(foreign),
        Release::Live => out == Err(live),
        Release::Removed(entry) => out == Ok(()) && reap.ensures((entry,), ()),
    },
{
    match outcome {
        Release::Absent => Ok(()),
        Release::Foreign => Err(foreign),
        Release::Live => Err(live),
        Release::Removed(entry) => {
            reap(entry);
            Ok(())
        },
    }
}

}
