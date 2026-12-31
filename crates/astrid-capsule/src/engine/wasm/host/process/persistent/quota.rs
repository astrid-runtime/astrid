//! Admission from one locked persistent registry observation.
use std::{collections::HashMap, hash::Hash};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::{
    hash::{hash_map_inv, obeys_key_model},
    iter::IteratorSpec,
};

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::seq_lib::group_seq_properties};

pub(super) enum Charge {
    Foreign,
    Retained,
    Live,
}

/// Every locked registry entry contributes one observation to the owner quota.
pub(super) fn count<K:Eq + Hash,V,F:Fn(&V)->Charge>(entries:&HashMap<K,V>, classify:F)
    -> (out:(usize,usize))
    requires hash_map_inv(entries), obeys_key_model::<K>(),
        forall|k:K| entries@.contains_key(k) ==> classify.requires((&entries@[k],)),
    ensures exists|order:Seq<(&K,&V)>, charges:Seq<Charge>|
        #![trigger order.len(), charges.len()] order.len() == charges.len() && order.no_duplicates()
        && (forall|k:K| entries@.contains_key(k) ==> order.contains((&k,&entries@[k])))
        && (forall|i:int| 0 <= i < order.len() ==> entries@.contains_key(*#[trigger] order[i].0)
            && entries@[*order[i].0] == *order[i].1
            && classify.ensures((order[i].1,),charges[i]))
        && charges.len() <= usize::MAX
        && out.0 == charges.filter(|c:Charge| !(c is Foreign)).len()
        && out.1 == charges.filter(|c:Charge| c is Live).len(),
{
    let mut iter = entries.iter();
    let ghost order = iter.remaining();
    let ghost mut charges = Seq::<Charge>::empty();
    let (mut retained,mut live) = (0usize,0usize);
    loop
        invariant
            iter.decrease().is_some(),
            iter.remaining().len() <= order.len(),
            order.len() <= usize::MAX,
            iter.remaining() == order.skip(order.len() - iter.remaining().len()),
            charges.len() == order.len() - iter.remaining().len(),
            order.no_duplicates(),
            forall|k:K| entries@.contains_key(k) ==> classify.requires((&entries@[k],)),
            forall|k:K| entries@.contains_key(k) ==> order.contains((&k,&entries@[k])),
            forall|i:int| 0 <= i < order.len() ==> entries@.contains_key(*#[trigger] order[i].0)
                && entries@[*order[i].0] == *order[i].1,
            forall|i:int| 0 <= i < charges.len() ==> classify.ensures((#[trigger] order[i].1,),charges[i]),
            retained == charges.filter(|c:Charge| !(c is Foreign)).len(),
            live == charges.filter(|c:Charge| c is Live).len(),
            retained <= charges.len(), live <= charges.len(),
        decreases iter.decrease().unwrap(),
    {
        let ghost i = charges.len() as int;
        let Some((_key,row)) = iter.next() else {
            assert(iter.remaining().len() == 0);
            assert(charges.len() == order.len());
            assert forall|j:int| 0 <= j < order.len() implies entries@.contains_key(*#[trigger] order[j].0)
                && entries@[*order[j].0] == *order[j].1
                && classify.ensures((order[j].1,),charges[j]) by {
                assert(classify.ensures((order[j].1,),charges[j]));
            }
            return (retained,live);
        };
        assert(order[i] == (_key,row));
        let charge = classify(row);
        let ghost previous = charges;
        match charge {
            Charge::Foreign => {},
            Charge::Retained => { retained += 1; },
            Charge::Live => { retained += 1; live += 1; },
        }
        proof {
            charges = charges.push(charge);
            previous.lemma_filter_push(charge,|c:Charge| !(c is Foreign));
            previous.lemma_filter_push(charge,|c:Charge| c is Live);
            assert forall|j:int| 0 <= j < charges.len() implies
                classify.ensures((#[trigger] order[j].1,),charges[j]) by {
                if j < i { assert(charges[j] == previous[j]); }
                else { assert(charges[j] == charge); }
            }
        }
    }
}

pub(super) enum Refusal { Cancelled, RegistryFull, Quota }

/// Hand the exact rejected candidate to cleanup and preserve the admission refusal.
pub(super) fn reject<T,E,R,F:FnOnce(T)>(candidate:T, reason:E, cleanup:F)
    -> (out:Result<R,E>)
    requires cleanup.requires((candidate,)),
    ensures cleanup.ensures((candidate,),()), out == Err(reason),
{
    cleanup(candidate);
    Err(reason)
}

/// Reject global shutdown or exhaustion before inspecting the selected owner's rows.
pub(super) fn registry(closed:bool, entries:usize, limit:usize) -> (out:Result<(),Refusal>)
    ensures out == if closed { Err(Refusal::Cancelled) }
        else if entries >= limit { Err(Refusal::RegistryFull) }
        else { Ok(()) },
{
    if closed {
        Err(Refusal::Cancelled)
    } else if entries >= limit {
        Err(Refusal::RegistryFull)
    } else {
        Ok(())
    }
}

/// Retained rows consume the retained limit even after they have exited.
pub(super) fn owner(retained:usize, retained_limit:usize, live:usize, live_limit:usize)
    -> (out:Result<(),Refusal>)
    ensures out == if retained >= retained_limit { Err(Refusal::RegistryFull) }
        else if live >= live_limit { Err(Refusal::Quota) }
        else { Ok(()) },
{
    if retained >= retained_limit {
        Err(Refusal::RegistryFull)
    } else if live >= live_limit {
        Err(Refusal::Quota)
    } else {
        Ok(())
    }
}

}
