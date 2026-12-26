//! Retain the physical record and principal entry together while updating their recency.
use super::{ObjectId, ObjectRecord};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::{
        btree::{btree_map_inv, btree_set_inv},
        iter::IteratorSpec,
    },
};

verus! {
pub(super) enum InlineInsert { AlreadyPresent, Vacant(usize), Promote }

/// Prefer a matching entry anywhere in the inline set over filling a hole.
pub(super) fn inline_insert<P,Eq>(
    slots:&[Option<Arc<P>>;3], principal:&Arc<P>, equal:Eq,
) -> (out:InlineInsert)
    where Eq:Fn(&Arc<P>,&Arc<P>)->bool,
    requires forall|stored:&Arc<P>| #[trigger] equal.requires((stored,principal)),
    ensures match out {
        InlineInsert::AlreadyPresent => exists|i:int,stored:&Arc<P>|
            #![trigger slots@[i], equal.ensures((stored,principal),true)]
            0 <= i < 3 && slots@[i] == Some(*stored) && equal.ensures((stored,principal),true),
        InlineInsert::Vacant(i) => i < 3 && slots@[i as int].is_none() &&
            (forall|j:int| 0 <= j < i ==> #[trigger] slots@[j].is_some()) &&
            (forall|j:int| 0 <= j < 3 && #[trigger] slots@[j].is_some() ==>
                exists|s:&Arc<P>| slots@[j] == Some(*s) && #[trigger] equal.ensures((s,principal),false)),
        InlineInsert::Promote => forall|i:int| 0 <= i < 3 ==>
            #[trigger] slots@[i].is_some() && (exists|s:&Arc<P>| slots@[i] == Some(*s) && #[trigger] equal.ensures((s,principal),false)),
    },
{
    let mut vacancy: Option<usize> = None;
    let mut i = 0usize;
    while i < 3
        invariant i <= 3,
            forall|stored:&Arc<P>| #[trigger] equal.requires((stored,principal)),
            vacancy matches Some(j) ==> j < i && slots@[j as int].is_none(),
            forall|j:int| 0 <= j < i && (vacancy.is_none() || j < vacancy.unwrap()) ==> #[trigger] slots@[j].is_some(),
            forall|j:int| 0 <= j < i && #[trigger] slots@[j].is_some() ==>
                exists|s:&Arc<P>| slots@[j] == Some(*s) && #[trigger] equal.ensures((s,principal),false),
        decreases 3-i,
    {
        match &slots[i] {
            Some(stored) => {
                let same = equal(stored,principal);
                if same { return InlineInsert::AlreadyPresent; }
                assert(exists|s:&Arc<P>| slots@[i as int] == Some(*s) && #[trigger] equal.ensures((s,principal),false)) by {
                    assert(equal.ensures((stored,principal),false));
                };
            },
            None => if vacancy.is_none() { vacancy = Some(i); },
        }
        i = i.saturating_add(1);
    }
    match vacancy {
        Some(i) => InlineInsert::Vacant(i),
        None => InlineInsert::Promote,
    }
}

/// Find the first matching inline membership without changing the other slots.
pub(super) fn inline_member<P,Eq>(
    slots:&[Option<Arc<P>>;3], principal:&P, equal:Eq,
) -> (out:Option<usize>)
    where Eq:Fn(&P,&P)->bool,
    requires forall|stored:&P| #[trigger] equal.requires((stored,principal)),
    ensures
        out matches Some(i) ==> i < 3 && (exists|s:&P|
            slots@[i as int] matches Some(member) && *member == *s &&
                #[trigger] equal.ensures((s,principal),true)),
        forall|j:int| 0 <= j < 3 && (out.is_none() || j < out.unwrap()) &&
            #[trigger] slots@[j].is_some() ==> exists|s:&P|
                slots@[j] matches Some(member) && *member == *s &&
                #[trigger] equal.ensures((s,principal),false),
{
    let mut i = 0usize;
    while i < 3
        invariant i <= 3,
            forall|s:&P| #[trigger] equal.requires((s,principal)),
            forall|j:int| 0 <= j < i && #[trigger] slots@[j].is_some() ==>
                exists|s:&P| slots@[j] matches Some(member) && *member == *s &&
                    #[trigger] equal.ensures((s,principal),false),
        decreases 3-i,
    {
        if let Some(member) = &slots[i] {
            let stored = &**member;
            let matches = equal(stored,principal);
            if matches {
                assert(exists|s:&P| slots@[i as int] matches Some(key) && *key == *s &&
                    #[trigger] equal.ensures((s,principal),true)) by {
                    assert(equal.ensures((stored,principal),true));
                }
                return Some(i);
            }
            assert(exists|s:&P| slots@[i as int] matches Some(key) && *key == *s &&
                #[trigger] equal.ensures((s,principal),false)) by {
                assert(equal.ensures((stored,principal),false));
            };
        }
        i = i.saturating_add(1);
    }
    None
}

/// Clear only the slot identified by the checked inline search.
pub(super) fn remove_inline_member<P,Eq>(
    slots:[Option<Arc<P>>;3], principal:&P, equal:Eq,
) -> (out:[Option<Arc<P>>;3])
    where Eq:Fn(&P,&P)->bool,
    requires forall|stored:&P| #[trigger] equal.requires((stored,principal)),
    ensures if out@ =~= slots@ {
        forall|j:int| 0 <= j < 3 && #[trigger] slots@[j].is_some() ==>
            exists|s:&P| slots@[j] matches Some(member) && *member == *s
                && #[trigger] equal.ensures((s,principal),false)
    } else {
        exists|i:int,s:&P| #![trigger slots@[i], equal.ensures((s,principal),true)]
            0 <= i < 3 && (slots@[i] matches Some(member) &&
            *member == *s && equal.ensures((s,principal),true) &&
            out@ == slots@.update(i,None))
    },
{
    match inline_member(&slots,principal,equal) {
        Some(0) => {
            let [_,second,third] = slots;
            [None,second,third]
        },
        Some(1) => {
            let [first,_,third] = slots;
            [first,None,third]
        },
        Some(_) => {
            let [first,second,_] = slots;
            [first,second,None]
        },
        None => slots,
    }
}

/// Move every occupied inline slot and insert the requested principal.
pub(super) fn promote_members<P:Ord>(
    slots:[Option<Arc<P>>;3], principal:Arc<P>,
) -> (out:BTreeSet<Arc<P>>)
    requires obeys_cmp::<Arc<P>>(), obeys_cmp_concrete_eq::<Arc<P>>(),
    ensures btree_set_inv(&out),
        forall|member:Arc<P>| #[trigger] out@.contains(member) ==
            (member == principal || slots@[0] == Some(member) ||
                slots@[1] == Some(member) || slots@[2] == Some(member)),
{
    let [first,second,third] = slots;
    let mut shared = BTreeSet::new();
    if let Some(member) = first { shared.insert(member); }
    if let Some(member) = second { shared.insert(member); }
    if let Some(member) = third { shared.insert(member); }
    shared.insert(principal);
    shared
}

/// Presence in the compact inverse membership refers to one occupied slot.
pub(super) open spec fn inline_contains<P>(slots:Seq<Option<Arc<P>>>,member:Arc<P>) -> bool {
    slots[0] == Some(member) || slots[1] == Some(member) || slots[2] == Some(member)
}

pub(super) enum InlineMembership<P:Ord> {
    Inline([Option<Arc<P>>;3]),
    Shared(BTreeSet<Arc<P>>),
}
impl<P:Ord> InlineMembership<P> {
    pub(super) open spec fn contains(&self,member:Arc<P>) -> bool {
        match self {
            Self::Inline(slots) => inline_contains(slots@,member),
            Self::Shared(shared) => shared@.contains(member),
        }
    }
}

/// Preserve old members and add only the exact new key, including on promotion.
pub(super) fn insert_inline_member<P:Ord,Eq>(
    mut slots:[Option<Arc<P>>;3],principal:Arc<P>,equal:Eq,
) -> (out:InlineMembership<P>)
    where Eq:Fn(&Arc<P>,&Arc<P>)->bool,
    requires obeys_cmp::<Arc<P>>(),obeys_cmp_concrete_eq::<Arc<P>>(),
        forall|stored:&Arc<P>| #[trigger] equal.requires((stored,&principal)),
        forall|stored:&Arc<P>,requested:&Arc<P>,matched:bool|
            #[trigger] equal.ensures((stored,requested),matched) ==> matched == (*stored == *requested),
    ensures forall|member:Arc<P>| #[trigger] out.contains(member) ==
        (inline_contains(slots@,member) || member == principal),
{
    let ghost before = slots@;
    match inline_insert(&slots,&principal,equal) {
        InlineInsert::AlreadyPresent => {
            assert(inline_contains(before,principal));
            InlineMembership::Inline(slots)
        },
        InlineInsert::Vacant(index) => {
            slots[index] = Some(principal);
            assert(slots@ =~= before.update(index as int,Some(principal)));
            assert forall|member:Arc<P>| #[trigger] inline_contains(slots@,member)
                == (inline_contains(before,member) || member == principal) by {
                if member != principal {
                    assert(before[index as int].is_none());
                }
            }
            InlineMembership::Inline(slots)
        },
        InlineInsert::Promote => InlineMembership::Shared(promote_members(slots,principal)),
    }
}

/// Shared retirement and optional demotion describe exactly the same surviving set.
pub(super) fn retire_shared<P:Ord>(shared:&mut BTreeSet<Arc<P>>,principal:&P) -> (out:Option<[Option<Arc<P>>;3]>)
    requires btree_set_inv(old(shared)), obeys_cmp::<Arc<P>>(), obeys_cmp::<&P>(),
        obeys_cmp_concrete_eq::<Arc<P>>(), obeys_cmp_concrete_eq::<&P>(), obeys_cmp_concrete_eq::<P>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<P>,P>(),
    ensures btree_set_inv(final(shared)),
        forall|member:Arc<P>| #[trigger] final(shared)@.contains(member) ==
            (old(shared)@.contains(member) && *member != *principal),
        out matches Some(slots) ==> forall|member:Arc<P>| #[trigger] inline_contains(slots@,member) ==
            final(shared)@.contains(member),
{
    remove_shared_member(shared,principal);
    inline_after_removal(shared)
}

pub(super) fn insert_shared_member<P:Ord>(members:&mut BTreeSet<Arc<P>>,principal:Arc<P>)
    requires btree_set_inv(old(members)),obeys_cmp::<Arc<P>>(),obeys_cmp_concrete_eq::<Arc<P>>(),
    ensures btree_set_inv(final(members)),final(members)@ == old(members)@.insert(principal),
{
    members.insert(principal);
}

/// Remove only the requested principal from shared membership.
pub(super) fn remove_shared_member<P:Ord>(shared:&mut BTreeSet<Arc<P>>, principal:&P)
    requires btree_set_inv(old(shared)), obeys_cmp::<Arc<P>>(), obeys_cmp::<&P>(),
        obeys_cmp_concrete_eq::<Arc<P>>(), obeys_cmp_concrete_eq::<&P>(), obeys_cmp_concrete_eq::<P>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<P>,P>(),
    ensures btree_set_inv(final(shared)),
        forall|member:Arc<P>| #[trigger] final(shared)@.contains(member) ==
            (old(shared)@.contains(member) && *member != *principal),
{
    let ghost before = *shared;
    let _removed = shared.remove(principal);
    proof {
        use vstd::std_specs::{borrow::BorrowSpec, btree::btree_set_remove_ensures};
        use vstd::std_specs::cmp::OrdSpec;
        assert(btree_set_remove_ensures(&before,shared,principal,_removed));
        if _removed {
            let key = choose|key:Arc<P>| #[trigger] before@.contains(key) &&
                principal.cmp_spec(<Arc<P> as BorrowSpec<P>>::borrow_spec(&key)) is Equal &&
                shared@ == before@.remove(key);
            assert(*key == *principal);
        } else {
            assert forall|key:Arc<P>| #[trigger] before@.contains(key) implies *key != *principal by {
                assert(!(principal.cmp_spec(<Arc<P> as BorrowSpec<P>>::borrow_spec(&key)) is Equal));
            }
        }
    };
}

/// Return the exact remaining inline representation when a shared set has at most one member.
pub(super) fn inline_after_removal<P:Ord>(shared:&BTreeSet<Arc<P>>)
    -> (out:Option<[Option<Arc<P>>;3]>)
    requires btree_set_inv(shared), obeys_cmp::<Arc<P>>(),
    ensures out.is_some() == (shared@.len() <= 1),
        out matches Some(slots) ==> slots@[1].is_none() && slots@[2].is_none() &&
            (forall|member:Arc<P>| #[trigger] shared@.contains(member) == (slots@[0] == Some(member))),
{
    if shared.len() > 1 { return None; }
    let mut members = shared.iter();
    let ghost before = vstd::std_specs::iter::IteratorSpec::remaining(&members);
    let first = members.next();
    proof {
        if let Some(member) = first {
            assert(before.len() == 1);
            assert(before[0] == member);
            let singleton = Seq::<Arc<P>>::empty().push(*member);
            assert(before.unref() =~= singleton);
            Seq::<Arc<P>>::empty().lemma_push_to_set_commute(*member);
            assert(Seq::<Arc<P>>::empty().to_set() =~= Set::<Arc<P>>::empty());
            assert(before.unref().to_set() =~= Set::empty().insert(*member));
        } else {
            assert(before.len() == 0);
            assert(before.unref().to_set() == Set::<Arc<P>>::empty());
        }
    }
    let slot = match first {
        Some(member) => Some(Arc::clone(member)),
        None => None,
    };
    Some([slot,None,None])
}

/// Apply one release step for each occupied inline slot.
pub(super) fn release_inline_members<P,S,F>(slots:&[Option<Arc<P>>;3],state:S,release:F,Ghost(valid):Ghost<spec_fn(S)->bool>)
    -> (out:S)
    where F:Fn(S,&P)->S,
    requires valid(state),
        forall|s:S,p:&P| valid(s) ==> #[trigger] release.requires((s,p)),
        forall|s:S,p:&P,t:S| valid(s) && #[trigger] release.ensures((s,p),t) ==> valid(t),
    ensures valid(out), exists|trace:Seq<S>| #[trigger] trace.len() == 4
        && trace[0] == state && trace[3] == out
        && (forall|i:int| 0 <= i < 3 ==> match #[trigger] slots@[i] {
            Some(member) => exists|key:&P| *key == *member &&
                #[trigger] release.ensures((trace[i],key),trace[i+1]),
            None => trace[i+1] == trace[i],
        }),
{
    let mut current = state;
    let mut index = 0usize;
    let ghost mut trace = seq![state];
    while index < 3
        invariant index <= 3,trace.len() == index+1,trace[0] == state,trace[index as int] == current,
            valid(current),
            forall|s:S,p:&P| valid(s) ==> #[trigger] release.requires((s,p)),
            forall|s:S,p:&P,t:S| valid(s) && #[trigger] release.ensures((s,p),t) ==> valid(t),
            forall|i:int| 0 <= i < index ==> match #[trigger] slots@[i] {
                Some(member) => exists|key:&P| *key == *member &&
                    #[trigger] release.ensures((trace[i],key),trace[i+1]),
                None => trace[i+1] == trace[i],
            },
        decreases 3-index,
    {
        let ghost slot = slots@[index as int];
        let step = match &slots[index] {
            Some(member) => {
                let key = &**member;
                let after = release(current,key);
                assert(slot == Some(*member));
                assert(exists|p:&P| *p == **member && #[trigger] release.ensures((current,p),after));
                after
            },
            None => current,
        };
        proof {
            let next = trace.push(step);
            assert forall|i:int| 0 <= i <= index implies match #[trigger] slots@[i] {
                Some(member) => exists|key:&P| *key == *member &&
                    #[trigger] release.ensures((next[i],key),next[i+1]),
                None => next[i+1] == next[i],
            } by {
                if i == index {
                    assert(next[i] == current && next[i+1] == step);
                } else {
                    assert(next[i] == trace[i] && next[i+1] == trace[i+1]);
                }
            }
            trace = next;
        };
        current = step;
        index = index.saturating_add(1);
    }
    current
}

/// Apply one release step for every distinct key in the shared membership set.
pub(super) fn release_shared_members<P:Ord,S,F>(members:&BTreeSet<Arc<P>>,state:S,release:F,Ghost(valid):Ghost<spec_fn(S)->bool>)
    -> (out:S)
    where F:Fn(S,&P)->S,
    requires btree_set_inv(members),obeys_cmp::<Arc<P>>(),
        valid(state),
        forall|s:S,p:&P| valid(s) ==> #[trigger] release.requires((s,p)),
        forall|s:S,p:&P,t:S| valid(s) && #[trigger] release.ensures((s,p),t) ==> valid(t),
    ensures valid(out), exists|keys:Seq<&Arc<P>>,trace:Seq<S>| #![trigger keys.len(),trace.len()]
        keys.unref().to_set() == members@ && keys.no_duplicates()
        && trace.len() == keys.len()+1 && trace[0] == state && trace.last() == out
        && (forall|i:int| 0 <= i < keys.len() ==>
            #[trigger] release.ensures((trace[i],&**keys[i]),trace[i+1])),
{
    let mut entries = members.iter();
    let ghost keys = entries.remaining();
    let mut current = state;
    let ghost mut trace = seq![state];
    loop
        invariant keys.len() == members.len(),keys.unref().to_set() == members@,keys.no_duplicates(),
            1 <= trace.len() <= keys.len()+1,trace[0] == state,trace.last() == current,
            entries.remaining() == keys.skip(trace.len() as int-1),
            valid(current),
            forall|s:S,p:&P| valid(s) ==> #[trigger] release.requires((s,p)),
            forall|s:S,p:&P,t:S| valid(s) && #[trigger] release.ensures((s,p),t) ==> valid(t),
            forall|i:int| 0 <= i < trace.len()-1 ==>
                #[trigger] release.ensures((trace[i],&**keys[i]),trace[i+1]),
        decreases members.len() as int+1-trace.len(),
    {
        let Some(member) = entries.next() else {
            assert(trace.len() == keys.len()+1);
            return current;
        };
        let ghost n = trace.len() as int-1;
        assert(member == keys[n]);
        let step = release(current,&**member);
        proof {
            let next = trace.push(step);
            assert forall|i:int| 0 <= i < next.len()-1 implies
                #[trigger] release.ensures((next[i],&**keys[i]),next[i+1]) by {};
            trace = next;
        };
        current = step;
    }
}

/// Check the post-eviction charge without accepting arithmetic overflow.
pub(super) fn fits_charge(charged:u64, added:u64, limit:Option<u64>) -> (out:bool)
    ensures out == match limit {None => true, Some(limit) => charged as int + added as int <= limit},
{
    match limit {
        None => true,
        Some(limit) => match charged.checked_add(added) {
            Some(total) => total <= limit,
            None => false,
        },
    }
}

pub(super) struct CachedObject<M> {
    pub(super) record:Arc<ObjectRecord>,
    pub(super) weight:u64,
    pub(super) last_access:u64,
    pub(super) principals:M,
}

pub(super) struct PrincipalEntry<V> {
    pub(super) last_access:u64,
    pub(super) projections:V,
}

pub(super) struct Partition<V> {
    pub(super) entries:BTreeMap<ObjectId,PrincipalEntry<V>>,
    pub(super) lru:BTreeSet<(u64,ObjectId)>,
    pub(super) charged_bytes:u64,
}

pub(super) open spec fn saturating_bytes(bytes:int) -> u64 {
    if bytes < 0 { 0u64 } else if bytes > u64::MAX { u64::MAX } else { bytes as u64 }
}

/// Sum each attached projection exactly once before applying saturation.
pub(super) open spec fn projection_sum(weights:Seq<u64>) -> nat
    decreases weights.len(),
{
    if weights.len() == 0 { 0nat } else {
        projection_sum(weights.drop_last())+weights.last() as nat
    }
}

pub(super) fn projection_bytes<K:Ord,V,F>(table:&BTreeMap<K,V>,weight:F) -> (out:u64)
    where F:Fn(&V)->u64,
    requires btree_map_inv(table),obeys_cmp::<K>(),
        forall|v:&V| #[trigger] weight.requires((v,)),
    ensures exists|keys:Seq<K>,weights:Seq<u64>| #![trigger weights.len(),keys.len()] weights.len() == keys.len()
        && keys.no_duplicates() && keys.to_set() == table@.dom()
        && (forall|i:int| 0 <= i < keys.len() ==>
            #[trigger] weight.ensures((&table@[keys[i]],),weights[i]))
        && out == saturating_bytes(projection_sum(weights) as int),
{
    let mut values = table.values();
    let ghost all = values.remaining();
    let ghost keys = choose|keys:Seq<K>| keys.no_duplicates() && keys.to_set() == table@.dom()
        && all == keys.map(|i:int,k| &table@[k]);
    let ghost mut weights = Seq::<u64>::empty();
    let mut total = 0u64;
    loop
        invariant all.len() == table.len(),keys.len() == all.len(),
            keys.no_duplicates(),keys.to_set() == table@.dom(),
            all == keys.map(|i:int,k| &table@[k]),
            weights.len() <= keys.len(),values.remaining() == all.skip(weights.len() as int),
            total == saturating_bytes(projection_sum(weights) as int),
            forall|i:int| 0 <= i < weights.len() ==>
                #[trigger] weight.ensures((&table@[keys[i]],),weights[i]),
            forall|v:&V| #[trigger] weight.requires((v,)),
        decreases table.len()-weights.len(),
    {
        let Some(value) = values.next() else {
            assert(weights.len() == keys.len());
            assert(exists|ks:Seq<K>,ws:Seq<u64>| #![trigger ws.len(),ks.len()] ws.len() == ks.len()
                && ks.no_duplicates() && ks.to_set() == table@.dom()
                && (forall|i:int| 0 <= i < ks.len() ==>
                    #[trigger] weight.ensures((&table@[ks[i]],),ws[i]))
                && total == saturating_bytes(projection_sum(ws) as int));
            return total;
        };
        let observed = weight(value);
        let ghost prior = weights;
        let ghost n = prior.len() as int;
        assert(value == all[n] && value == &table@[keys[n]]);
        total = total.saturating_add(observed);
        proof {
            weights = prior.push(observed);
            assert(weights.drop_last() =~= prior);
            assert(weights.last() == observed);
            assert(projection_sum(weights) == projection_sum(prior)+observed);
            assert forall|i:int| 0 <= i < weights.len() implies
                #[trigger] weight.ensures((&table@[keys[i]],),weights[i]) by {
                if i == n {
                    assert(weights[i] == observed);
                } else {
                    assert(weights[i] == prior[i]);
                }
            }
        };
    }
}

/// Compute the physical capacity used by records, memberships and projections.
pub(super) fn resident_bytes(records:u64,memberships:u64,projections:u64) -> (out:u64)
    ensures out == saturating_bytes(records as int+memberships as int+projections as int),
{
    records.saturating_add(memberships).saturating_add(projections)
}

/// Subtract the surviving owner's charge for the removed record and projections.
pub(super) fn release_principal_bytes(charged:u64,record:u64,projection:u64) -> (out:u64)
    ensures out == saturating_bytes(charged as int-record as int-projection as int),
{
    charged.saturating_sub(record).saturating_sub(projection)
}

/// Release the physical budget for one removed principal association.
pub(super) fn release_association(
    association_bytes:u64,associations:u64,projection_bytes:u64,projection_entries:u64,
    association_weight:u64,projection_weight:u64,projections:u64,
) -> (out:(u64,u64,u64,u64))
    ensures out.0 == saturating_bytes(association_bytes as int-association_weight as int),
        out.1 == saturating_bytes(associations as int-1),
        out.2 == saturating_bytes(projection_bytes as int-projection_weight as int),
        out.3 == saturating_bytes(projection_entries as int-projections as int),
{
    (association_bytes.saturating_sub(association_weight),associations.saturating_sub(1),
     projection_bytes.saturating_sub(projection_weight),projection_entries.saturating_sub(projections))
}

/// Charge one newly published association to the global account.
pub(super) fn charge_association(bytes:u64, count:u64, weight:u64) -> (out:(u64,u64))
    ensures out.0 == if bytes as int + weight as int > u64::MAX {u64::MAX}
        else {(bytes as int + weight as int) as u64},
        out.1 == if count == u64::MAX {u64::MAX} else {(count + 1) as u64},
{
    (bytes.saturating_add(weight),count.saturating_add(1))
}

/// Publish the charged membership into the already selected principal partition.
pub(super) fn charge_attachment<V>(
    partition:&mut Partition<V>, id:ObjectId, weight:u64, tick:u64, projections:V,
)
    requires btree_map_inv(&old(partition).entries),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(&final(partition).entries),
        final(partition).entries@ == old(partition).entries@.insert(id,PrincipalEntry {last_access:tick,projections}),
        final(partition).lru == old(partition).lru,
        final(partition).charged_bytes ==
            if old(partition).charged_bytes as int + weight as int > u64::MAX {u64::MAX}
            else {(old(partition).charged_bytes as int + weight as int) as u64},
{
    partition.charged_bytes = partition.charged_bytes.saturating_add(weight);
    partition.entries.insert(id,PrincipalEntry {last_access:tick,projections});
}

/// Use one principal key to select the forward partition and publish its reverse membership.
pub(super) fn attach<P,V,S,R,F,I>(
    principal:Arc<P>, id:ObjectId, weight:u64, tick:u64, projections:V,
    select:F, insert:I,
) -> (out:(S,R))
    where F:FnOnce(Arc<P>,ObjectId,u64,u64,V)->S, I:FnOnce(Arc<P>)->R,
    requires select.requires((principal,id,weight,tick,projections)), insert.requires((principal,)),
    ensures select.ensures((principal,id,weight,tick,projections),out.0),
        insert.ensures((principal,),out.1),
{
    let membership = Arc::clone(&principal);
    let result = select(principal,id,weight,tick,projections);
    (result,insert(membership))
}

/// A newly opened cache has no principal associations or projection values.
pub(super) fn empty_partitions<P:Ord,V>() -> (out:BTreeMap<Arc<P>,Partition<V>>)
    ensures btree_map_inv(&out), out@.dom().is_empty(),
{
    BTreeMap::new()
}

/// Follow the principal and object indices to the attached projection table.
pub(super) fn projections<'a,P:Ord,V>(map:&'a BTreeMap<Arc<P>,Partition<V>>,owner:&P,id:ObjectId)
    -> (out:Option<&'a V>)
    requires btree_map_inv(map), obeys_cmp::<Arc<P>>(), obeys_cmp::<&P>(),
        obeys_cmp_concrete_eq::<&P>(), obeys_cmp_concrete_eq::<P>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<P>,P>(),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        forall|key:Arc<P>| #[trigger] map@.contains_key(key) && *key == *owner ==>
            btree_map_inv(&map@[key].entries),
    ensures match out {
        Some(value) => exists|key:Arc<P>| #[trigger] map@.contains_key(key) && *key == *owner
            && map@[key].entries@.contains_key(id) && *value == map@[key].entries@[id].projections,
        None => !member(map@,*owner,id),
    },
{
    let part = map.get(owner)?;
    let entry = part.entries.get(&id)?;
    Some(&entry.projections)
}

/// Select the projection value under the requested key.
pub(super) fn projection_at<'a,K:Ord,V>(table:&'a BTreeMap<K,V>,key:&K) -> (out:Option<&'a V>)
    requires btree_map_inv(table), obeys_cmp::<K>(), obeys_cmp_concrete_eq::<K>(),
    ensures out matches Some(value) ==> table@.contains_key(*key) && *value == table@[*key],
        out.is_none() ==> !table@.contains_key(*key),
{
    table.get(key)
}

/// Replace exactly one projection value and return the displaced entry.
pub(super) fn replace_projection<K:Ord,V>(table:&mut BTreeMap<K,V>,key:K,value:V)
    -> (out:Option<V>)
    requires btree_map_inv(old(table)), obeys_cmp::<K>(), obeys_cmp_concrete_eq::<K>(),
    ensures btree_map_inv(final(table)), final(table)@ == old(table)@.insert(key,value),
        out == if old(table)@.contains_key(key) { Some(old(table)@[key]) } else { None },
{
    table.insert(key,value)
}

/// Update one attached object's projection without changing its recency or charge.
pub(super) fn replace_attached_projection<K:Ord,V>(
    partition:&mut Partition<BTreeMap<K,V>>, id:ObjectId,key:K,value:V,
) -> (out:Result<Option<V>,()>)
    requires btree_map_inv(&old(partition).entries),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<K>(), obeys_cmp_concrete_eq::<K>(),
        old(partition).entries@.contains_key(id) ==>
            btree_map_inv(&old(partition).entries@[id].projections),
    ensures btree_map_inv(&final(partition).entries),
        final(partition).lru == old(partition).lru,
        final(partition).charged_bytes == old(partition).charged_bytes,
        match out {
            Err(()) => !old(partition).entries@.contains_key(id)
                && final(partition).entries@ == old(partition).entries@,
            Ok(replaced) => old(partition).entries@.contains_key(id) && ({
                let before = old(partition).entries@[id];
                let after = final(partition).entries@[id];
                &&& final(partition).entries@ == old(partition).entries@.insert(id,after)
                &&& after.last_access == before.last_access
                &&& btree_map_inv(&after.projections)
                &&& after.projections@ == before.projections@.insert(key,value)
                &&& replaced == if before.projections@.contains_key(key) {
                    Some(before.projections@[key])
                } else { None }
            }),
        },
{
    let entry = partition.entries.get_mut(&id).ok_or(())?;
    Ok(replace_projection(&mut entry.projections,key,value))
}

/// Discard one projection key without modifying other entries.
pub(super) fn remove_projection_key<K:Ord,V>(table:&mut BTreeMap<K,V>,key:&K)
    -> (out:Option<V>)
    requires btree_map_inv(old(table)), obeys_cmp::<K>(), obeys_cmp_concrete_eq::<K>(),
    ensures btree_map_inv(final(table)), final(table)@ == old(table)@.remove(*key),
        out == if old(table)@.contains_key(*key) { Some(old(table)@[*key]) } else { None },
{
    table.remove(key)
}

/// Retire one association and its recency row, debiting the matching partition.
pub(super) fn release_attachment<V,F>(
    partition:&mut Partition<V>,id:ObjectId,weight:u64,measure:F,
) -> (out:Option<(u64,u64)>)
    where F:FnOnce(&V)->(u64,u64),
    requires btree_map_inv(&old(partition).entries),btree_set_inv(&old(partition).lru),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        forall|value:&V| old(partition).entries@.contains_key(id)
            && *value == old(partition).entries@[id].projections ==> #[trigger] measure.requires((value,)),
    ensures btree_map_inv(&final(partition).entries),btree_set_inv(&final(partition).lru),
        final(partition).entries@ == old(partition).entries@.remove(id),
        match out {
            Some((bytes,count)) => old(partition).entries@.contains_key(id) && ({
                let removed = old(partition).entries@[id];
                &&& exists|value:&V| *value == removed.projections && #[trigger] measure.ensures((value,),(bytes,count))
                &&& final(partition).lru@ == old(partition).lru@.remove((removed.last_access,id))
                &&& final(partition).charged_bytes ==
                    saturating_bytes(old(partition).charged_bytes as int-weight as int-bytes as int)
            }),
            None => !old(partition).entries@.contains_key(id)
                && final(partition).lru == old(partition).lru
                && final(partition).charged_bytes == old(partition).charged_bytes,
        },
{
    let Some(entry) = partition.entries.remove(&id) else {
        assert(partition.entries@ == old(partition).entries@);
        return None;
    };
    let (projection,count) = measure(&entry.projections);
    assert(measure.ensures((&entry.projections,),(projection,count)));
    partition.lru.remove(&(entry.last_access,id));
    partition.charged_bytes = release_principal_bytes(partition.charged_bytes,weight,projection);
    Some((projection,count))
}

pub(super) fn partition<'a,P:Ord,V>(map:&'a mut BTreeMap<Arc<P>,V>,p:&P) -> (out:Option<&'a mut V>)
    requires btree_map_inv(old(map)),obeys_cmp::<Arc<P>>(),obeys_cmp::<&P>(),obeys_cmp_concrete_eq::<&P>(),obeys_cmp_concrete_eq::<P>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<P>,P>(),
    ensures btree_map_inv(final(map)),match out {
        None => final(map)@ == old(map)@ && forall|key:Arc<P>| #[trigger] old(map)@.contains_key(key) ==> *key != *p,
        Some(v) => exists|key:Arc<P>| #[trigger] old(map)@.contains_key(key) && *key == *p &&
            *v == old(map)@[key] && final(map)@ == old(map)@.insert(key,*final(v)),
    },
{
    map.get_mut(p)
}

pub(super) fn install<M>(objects:&mut BTreeMap<ObjectId,CachedObject<M>>,id:ObjectId,
    record:Arc<ObjectRecord>,weight:u64,tick:u64,members:M)
    requires btree_map_inv(old(objects)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(objects)),final(objects)@ == old(objects)@.insert(id,
        CachedObject {record,weight,last_access:tick,principals:members}),
{
    objects.insert(id,CachedObject {record,weight,last_access:tick,principals:members});
}

/// Borrow only the membership field of the selected physical record.
pub(super) fn membership_mut<M>(objects:&mut BTreeMap<ObjectId,CachedObject<M>>,id:ObjectId)
    -> (out:Option<(u64,&mut M)>)
    requires btree_map_inv(old(objects)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(objects)),
        final(objects)@.dom() == old(objects)@.dom(),
        forall|key:ObjectId| #[trigger] final(objects)@.contains_key(key) ==>
            final(objects)@[key].record == old(objects)@[key].record,
        match out {
            None => !old(objects)@.contains_key(id) && final(objects)@ == old(objects)@,
            Some((tick,members)) => old(objects)@.contains_key(id)
                && tick == old(objects)@[id].last_access
                && *members == old(objects)@[id].principals
                && final(objects)@ == old(objects)@.insert(id,CachedObject {
                    principals:*final(members),..old(objects)@[id]
                }),
        },
{
    let entry = objects.get_mut(&id)?;
    Some((entry.last_access,&mut entry.principals))
}

/// Cached rows that overlap a retained catalog preserve its immutable contents.
pub(super) open spec fn agrees_with<M>(
    objects:Map<ObjectId,CachedObject<M>>, retained:Map<ObjectId,ObjectRecord>,
) -> bool {
    forall|id:ObjectId| #[trigger] objects.contains_key(id) && retained.contains_key(id) ==>
        objects[id].record.same_contents(&retained[id])
}

/// Eviction and recency or membership updates can only retain or drop records.
pub(super) proof fn preserve_surviving_contents<M>(
    before:Map<ObjectId,CachedObject<M>>, after:Map<ObjectId,CachedObject<M>>,
    retained:Map<ObjectId,ObjectRecord>,
)
    requires agrees_with(before,retained),
        forall|key:ObjectId| #[trigger] after.contains_key(key) ==>
            before.contains_key(key) && after[key].record == before[key].record,
    ensures agrees_with(after,retained),
{
    assert forall|key:ObjectId| #[trigger] after.contains_key(key)
        && retained.contains_key(key) implies after[key].record.same_contents(&retained[key]) by {
        assert(before.contains_key(key));
    }
}

/// A failed resident lookup returns the same immutable fetched allocation.
pub(super) fn reuse_or_fetched(
    resident:Option<Arc<ObjectRecord>>,fetched:&Arc<ObjectRecord>,
) -> (out:Arc<ObjectRecord>)
    ensures out == match resident { Some(record) => record, None => *fetched },
{
    if let Some(record) = resident {
        record
    } else {
        Arc::clone(fetched)
    }
}

pub(super) proof fn install_preserves_contents<M>(
    before:Map<ObjectId,CachedObject<M>>, id:ObjectId, entry:CachedObject<M>,
    retained:Map<ObjectId,ObjectRecord>,
)
    requires agrees_with(before,retained),
        retained.contains_key(id) ==> entry.record.same_contents(&retained[id]),
    ensures agrees_with(before.insert(id,entry),retained),
{
    assert forall|key:ObjectId| #[trigger] before.insert(id,entry).contains_key(key)
        && retained.contains_key(key) implies
        before.insert(id,entry)[key].record.same_contents(&retained[key]) by {
        if key != id {
            assert(before.contains_key(key));
        }
    }
}

pub(super) fn remove<M>(objects:&mut BTreeMap<ObjectId,CachedObject<M>>,id:ObjectId)
    -> (out:Option<CachedObject<M>>)
    requires btree_map_inv(old(objects)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(objects)),final(objects)@ == old(objects)@.remove(id),
        out == old(objects)@.get(id),
{
    objects.remove(&id)
}

pub(super) fn clear<M>(objects:&mut BTreeMap<ObjectId,CachedObject<M>>)
    requires btree_map_inv(old(objects)),
    ensures btree_map_inv(final(objects)),final(objects)@.dom().is_empty(),
{
    objects.clear();
}

/// Remove the physical row and its recency entry together.
pub(super) fn remove_with_recency<M>(
    objects:&mut BTreeMap<ObjectId,CachedObject<M>>,recency:&mut Recency,id:ObjectId,
) -> (out:Option<CachedObject<M>>)
    requires btree_map_inv(old(objects)),btree_set_inv(old(recency)),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures btree_map_inv(final(objects)),btree_set_inv(final(recency)),
        final(objects)@ == old(objects)@.remove(id),out == old(objects)@.get(id),
        final(recency)@ == match out {
            Some(entry) => old(recency)@.remove((entry.last_access,id)),
            None => old(recency)@,
        },
{
    let entry = remove(objects,id)?;
    recency.remove(&(entry.last_access,id));
    Some(entry)
}

type Recency = BTreeSet<(u64,ObjectId)>;

/// Select an eviction candidate other than the object whose attachment is in progress.
pub(super) fn unprotected_victim(recency:&Recency,protected:Option<ObjectId>)
    -> (out:Option<ObjectId>)
    requires btree_set_inv(recency),obeys_cmp::<(u64,ObjectId)>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures match out {
        Some(id) => protected != Some(id) &&
            exists|tick:u64| #[trigger] recency@.contains((tick,id)),
        None => forall|row:(u64,ObjectId)| #[trigger] recency@.contains(row) ==> protected == Some(row.1),
    },
{
    let mut entries = recency.iter();
    let ghost rows = entries.remaining();
    let ghost mut seen = 0int;
    loop
        invariant 0 <= seen <= rows.len(),rows.len() == recency@.len(),
            entries.remaining() == rows.skip(seen),
            rows.unref().to_set() == recency@,
            forall|i:int| 0 <= i < seen ==> protected == Some((#[trigger] rows[i]).1),
            obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        decreases recency@.len()-seen,
    {
        let Some(row) = entries.next() else {
            assert(seen == rows.len());
            assert forall|key:(u64,ObjectId)| #[trigger] recency@.contains(key)
                implies protected == Some(key.1) by {
                rows.unref().to_set_ensures();
                let j = choose|j:int| 0 <= j < rows.len() && *#[trigger] rows[j] == key;
            }
            return None;
        };
        assert(row == rows[seen]);
        let reserved = match protected {
            Some(id) => id.same(&row.1),
            None => false,
        };
        if !reserved {
            proof {
                rows.unref().to_set_ensures();
                assert(rows.unref()[seen] == *row);
                assert(recency@.contains(*row));
                assert(recency@.contains((row.0,row.1)));
                assert(exists|tick:u64| #[trigger] recency@.contains((tick,row.1)));
                assert(protected != Some(row.1));
            }
            return Some(row.1);
        }
        proof { seen = seen + 1; };
    }
}

pub(super) open spec fn next(tick:u64) -> u64 { if tick == u64::MAX {tick} else {(tick+1) as u64} }

fn touch<M,V,F>(id:ObjectId,objects:&mut BTreeMap<ObjectId,CachedObject<M>>,
    owner:&mut BTreeMap<ObjectId,PrincipalEntry<V>>,clock:&mut u64,global_lru:&mut Recency,
    owner_lru:&mut Recency,check:F) -> (out:Option<Arc<ObjectRecord>>)
    where F:FnOnce(&M),
    requires btree_map_inv(old(objects)),btree_map_inv(old(owner)),btree_set_inv(old(global_lru)),btree_set_inv(old(owner_lru)),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        old(objects)@.contains_key(id) && old(owner)@.contains_key(id) ==> check.requires((&old(objects)@[id].principals,)),
    ensures btree_map_inv(final(objects)),btree_map_inv(final(owner)),btree_set_inv(final(global_lru)),btree_set_inv(final(owner_lru)),
        ({
            if old(objects)@.contains_key(id) && old(owner)@.contains_key(id) {
                let entry = old(objects)@[id]; let account = old(owner)@[id]; let tick = next(*old(clock));
                &&& out == Some(entry.record) && *final(clock) == tick
                &&& final(objects)@ == old(objects)@.insert(id,CachedObject {last_access:tick,..entry})
                &&& final(owner)@ == old(owner)@.insert(id,PrincipalEntry {last_access:tick,..account})
                &&& final(global_lru)@ == old(global_lru)@.remove((entry.last_access,id)).insert((tick,id))
                &&& final(owner_lru)@ == old(owner_lru)@.remove((account.last_access,id)).insert((tick,id))
            } else {
                &&& out.is_none() && *final(clock) == *old(clock)
                &&& final(objects)@ == old(objects)@ && final(owner)@ == old(owner)@
                &&& final(global_lru)@ == old(global_lru)@ && final(owner_lru)@ == old(owner_lru)@
            }
        }),
{
    let account = owner.get_mut(&id)?;
    let entry = objects.get_mut(&id)?;
    check(&entry.principals);
    let tick = clock.saturating_add(1);
    *clock = tick;
    let old_tick = entry.last_access;
    entry.last_access = tick;
    global_lru.remove(&(old_tick,id));
    global_lru.insert((tick,id));
    let old_tick = account.last_access;
    account.last_access = tick;
    owner_lru.remove(&(old_tick,id));
    owner_lru.insert((tick,id));
    Some(Arc::clone(&entry.record))
}

pub(super) open spec fn member<P,V>(partitions:Map<Arc<P>,Partition<V>>,owner:P,id:ObjectId) -> bool {
    exists|key:Arc<P>| #[trigger] partitions.contains_key(key) && *key == owner &&
        partitions[key].entries@.contains_key(id)
}

pub(super) open spec fn account_after<V>(before:Partition<V>,after:Partition<V>,id:ObjectId,tick:Option<u64>) -> bool {
    &&& after.charged_bytes == before.charged_bytes
    &&& match tick {
        None => after.entries@ == before.entries@ && after.lru@ == before.lru@,
        Some(t) => before.entries@.contains_key(id) && ({
            let old = before.entries@[id];
            &&& after.entries@ == before.entries@.insert(id,PrincipalEntry {last_access:t,..old})
            &&& after.lru@ == before.lru@.remove((old.last_access,id)).insert((t,id))
        }),
    }
}

pub(super) fn visit<P:Ord,M,V,F>(owner:&P,id:ObjectId,partitions:&mut BTreeMap<Arc<P>,Partition<V>>,
    objects:&mut BTreeMap<ObjectId,CachedObject<M>>,clock:&mut u64,global_lru:&mut Recency,check:F)
    -> (out:Option<Arc<ObjectRecord>>)
    where F:FnOnce(&M),
    requires btree_map_inv(old(partitions)),btree_map_inv(old(objects)),btree_set_inv(old(global_lru)),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),obeys_cmp::<(u64,ObjectId)>(),
        obeys_cmp_concrete_eq::<(u64,ObjectId)>(),obeys_cmp::<Arc<P>>(),obeys_cmp::<&P>(),obeys_cmp_concrete_eq::<&P>(),
        obeys_cmp_concrete_eq::<P>(),vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<P>,P>(),
        forall|key:Arc<P>| #[trigger] old(partitions)@.contains_key(key) && *key == *owner ==>
            btree_map_inv(&old(partitions)@[key].entries) && btree_set_inv(&old(partitions)@[key].lru),
        old(objects)@.contains_key(id) && member(old(partitions)@,*owner,id) ==> check.requires((&old(objects)@[id].principals,)),
    ensures btree_map_inv(final(partitions)),btree_map_inv(final(objects)),btree_set_inv(final(global_lru)),
        out == if old(objects)@.contains_key(id) && member(old(partitions)@,*owner,id) {
            Some(old(objects)@[id].record)
        } else { None },
        final(objects)@.dom() == old(objects)@.dom(),
        forall|k:ObjectId| #[trigger] final(objects)@.contains_key(k) ==> final(objects)@[k].record == old(objects)@[k].record,
        forall|k:ObjectId| #[trigger] final(objects)@.contains_key(k) ==>
            final(objects)@[k].principals == old(objects)@[k].principals,
        out.is_none() ==> final(objects)@ == old(objects)@ &&
            *final(clock) == *old(clock) && final(global_lru)@ == old(global_lru)@,
        out.is_some() ==> *final(clock) == next(*old(clock)),
        out.is_some() ==> final(objects)@[id].last_access == *final(clock),
        out.is_some() ==> final(objects)@ == old(objects)@.insert(id,CachedObject {last_access:*final(clock),..old(objects)@[id]}),
        out.is_some() ==> final(global_lru)@ == old(global_lru)@.remove((old(objects)@[id].last_access,id)).insert((*final(clock),id)),
        final(partitions)@.dom() == old(partitions)@.dom(),
        forall|peer:Arc<P>| #[trigger] old(partitions)@.contains_key(peer) ==> (
            if *peer != *owner { final(partitions)@[peer] == old(partitions)@[peer] }
            else {account_after(old(partitions)@[peer],final(partitions)@[peer],id,
                if out.is_some() {Some(*final(clock))} else {None})}
        ),
{
    let Some(part) = partition(partitions,owner) else {
        assert(!member(old(partitions)@,*owner,id));
        return None;
    };
    let ghost key = choose|k:Arc<P>| #[trigger] old(partitions)@.contains_key(k) && *k == *owner && *part == old(partitions)@[k];
    proof { if part.entries@.contains_key(id) {assert(member(old(partitions)@,*owner,id));} }
    let ghost before = *part;
    let result = touch(id,objects,&mut part.entries,clock,global_lru,&mut part.lru,check);
    assert(account_after(before,*part,id,if result.is_some() {Some(*clock)} else {None}));
    assert(partitions@.dom() =~= old(partitions)@.dom());
    result
}

}

impl<V> Default for Partition<V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            lru: BTreeSet::new(),
            charged_bytes: 0,
        }
    }
}
