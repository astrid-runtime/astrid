//! Forward and inverse cache membership for a selected resident row.
use super::*;
use std::collections::BTreeMap;
use vstd::{
    laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},
    std_specs::btree::{btree_map_inv,btree_set_inv},
};

verus! {

/// The record's inverse members are exactly the owners with its forward row.
spec fn synchronized<V>(
    partitions:Map<Arc<u64>,crate::resident::Partition<V>>,
    id:ObjectId,inverse:spec_fn(Arc<u64>)->bool,
) -> bool {
    forall|owner:Arc<u64>| #[trigger] inverse(owner) ==
        (partitions.contains_key(owner) && partitions[owner].entries@.contains_key(id))
}

proof fn linked_row<V>(
    partitions:Map<Arc<u64>,crate::resident::Partition<V>>,
    id:ObjectId,inverse:spec_fn(Arc<u64>)->bool,owner:Arc<u64>,
)
    requires synchronized(partitions,id,inverse),
    ensures inverse(owner) == (partitions.contains_key(owner) && partitions[owner].entries@.contains_key(id)),
{
    assert(inverse(owner) == (partitions.contains_key(owner) && partitions[owner].entries@.contains_key(id)));
}

/// Adding the selected forward row preserves symmetry for all owners.
fn attach_symmetric<V>(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<V>>,
    inline:[Option<Arc<u64>>;3],owner:Arc<u64>,id:ObjectId,weight:u64,tick:u64,projections:V,
) -> (out:crate::resident::InlineMembership<u64>)
    requires btree_map_inv(old(partitions)),obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        old(partitions)@.contains_key(owner),
        btree_map_inv(&old(partitions)@[owner].entries),
        !old(partitions)@[owner].entries@.contains_key(id),
        synchronized(old(partitions)@,id,(|p:Arc<u64>| crate::resident::inline_contains(inline@,p))),
    ensures btree_map_inv(final(partitions)),
        synchronized(final(partitions)@,id,(|p:Arc<u64>| out.contains(p))),
        out.contains(owner),
        final(partitions)@[owner].charged_bytes ==
            crate::resident::saturating_bytes(old(partitions)@[owner].charged_bytes as int+weight as int),
        forall|peer:Arc<u64>| #[trigger] old(partitions)@.contains_key(peer) && peer != owner ==>
            final(partitions)@.contains_key(peer) && final(partitions)@[peer] == old(partitions)@[peer],
{
    let ghost before = partitions@;
    let part = partitions.remove(&owner).unwrap();
    let (part,out) = super::cache_reads::attach_compact_member(
        inline,Arc::clone(&owner),id,weight,tick,projections,part,
    );
    partitions.insert(owner,part);
    assert forall|peer:Arc<u64>| #[trigger] out.contains(peer) ==
        (partitions@.contains_key(peer) && partitions@[peer].entries@.contains_key(id)) by {
        if peer != owner {
            linked_row(before,id,|p:Arc<u64>| crate::resident::inline_contains(inline@,p),peer);
            assert(crate::resident::inline_contains(inline@,peer) ==
                (before.contains_key(peer) && before[peer].entries@.contains_key(id)));
        }
    }
    out
}

/// Shared retirement preserves symmetry through either survivor representation.
fn detach_shared_symmetric(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<(u64,u64)>>,
    shared:&mut std::collections::BTreeSet<Arc<u64>>,owner:&Arc<u64>,id:ObjectId,record:u64,association:u64,
    counters:(u64,u64,u64,u64),
) -> (out:(Option<[Option<Arc<u64>>;3]>,(u64,u64,u64,u64)))
    requires btree_map_inv(old(partitions)),btree_set_inv(old(shared)),
        obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<&u64>(),obeys_cmp_concrete_eq::<&u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        old(partitions)@.contains_key(*owner),
        btree_map_inv(&old(partitions)@[*owner].entries),btree_set_inv(&old(partitions)@[*owner].lru),
        synchronized(old(partitions)@,id,|p:Arc<u64>| old(shared)@.contains(p)),
    ensures btree_map_inv(final(partitions)),btree_set_inv(final(shared)),
        synchronized(final(partitions)@,id,|p:Arc<u64>| final(shared)@.contains(p)),
        !final(shared)@.contains(*owner),
        out.0 matches Some(slots) ==> synchronized(final(partitions)@,id,
            |p:Arc<u64>| crate::resident::inline_contains(slots@,p)),
        forall|peer:Arc<u64>| #[trigger] old(partitions)@.contains_key(peer) && peer != *owner ==>
            final(partitions)@.contains_key(peer) && final(partitions)@[peer] == old(partitions)@[peer],
{
    let ghost before = partitions@;
    let ghost prior = shared@;
    let mut part = partitions.remove(owner).unwrap();
    let after = super::cache_reads::evicted_projection_table(&mut part,id,record,counters,association);
    if !part.entries.is_empty() {
        partitions.insert(Arc::clone(owner),part);
    }
    let slots = crate::resident::retire_shared(shared,&**owner);
    assert forall|peer:Arc<u64>| #[trigger] shared@.contains(peer) ==
        (partitions@.contains_key(peer) && partitions@[peer].entries@.contains_key(id)) by {
        if peer != *owner {
            linked_row(before,id,|p:Arc<u64>| prior.contains(p),peer);
            assert(shared@.contains(peer) == prior.contains(peer));
        }
    }
    proof {
        if let Some(inline) = &slots {
            assert forall|peer:Arc<u64>| #[trigger] crate::resident::inline_contains(inline@,peer) ==
                (partitions@.contains_key(peer) && partitions@[peer].entries@.contains_key(id)) by {
                assert(crate::resident::inline_contains(inline@,peer) == shared@.contains(peer));
            }
        }
    }
    (slots,after)
}

/// Retiring the matching partition row and inline slot keeps all peer rows in sync.
fn detach_symmetric(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<(u64,u64)>>,
    inline:[Option<Arc<u64>>;3],owner:&Arc<u64>,id:ObjectId,record:u64,association:u64,
    counters:(u64,u64,u64,u64),
) -> (out:([Option<Arc<u64>>;3],(u64,u64,u64,u64)))
    requires btree_map_inv(old(partitions)),obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        old(partitions)@.contains_key(*owner),
        btree_map_inv(&old(partitions)@[*owner].entries),btree_set_inv(&old(partitions)@[*owner].lru),
        forall|i:int,j:int| 0 <= i < j < 3 && (#[trigger] inline@[i]).is_some()
            && (#[trigger] inline@[j]).is_some() ==> inline@[i] != inline@[j],
        synchronized(old(partitions)@,id,(|p:Arc<u64>| crate::resident::inline_contains(inline@,p))),
    ensures btree_map_inv(final(partitions)),
        synchronized(final(partitions)@,id,(|p:Arc<u64>| crate::resident::inline_contains(out.0@,p))),
        !crate::resident::inline_contains(out.0@,*owner),
        forall|peer:Arc<u64>| #[trigger] old(partitions)@.contains_key(peer) && peer != *owner ==>
            final(partitions)@.contains_key(peer) && final(partitions)@[peer] == old(partitions)@[peer],
{
    let ghost before = partitions@;
    let mut part = partitions.remove(owner).unwrap();
    let after = super::cache_reads::evicted_projection_table(&mut part,id,record,counters,association);
    if !part.entries.is_empty() {
        partitions.insert(Arc::clone(owner),part);
    }
    let out = super::cache_reads::inline_retirement_preserves_unrelated_slots(inline,&**owner);
    assert forall|peer:Arc<u64>| #[trigger] crate::resident::inline_contains(out@,peer) ==
        (partitions@.contains_key(peer) && partitions@[peer].entries@.contains_key(id)) by {
        if peer != *owner {
            linked_row(before,id,|p:Arc<u64>| crate::resident::inline_contains(inline@,p),peer);
            assert(crate::resident::inline_contains(inline@,peer) ==
                (before.contains_key(peer) && before[peer].entries@.contains_key(id)));
        }
    }
    (out,after)
}

/// Removing the resident and all its shared memberships leaves no forward row.
fn evict_shared_symmetric(
    physical:&mut BTreeMap<ObjectId,crate::resident::CachedObject<std::collections::BTreeSet<Arc<u64>>>>,
    recency:&mut std::collections::BTreeSet<(u64,ObjectId)>,
    state:super::cache_reads::ReleaseState,
    id:ObjectId,record:u64,association:u64,
) -> (out:super::cache_reads::ReleaseState)
    requires btree_map_inv(old(physical)),btree_set_inv(old(recency)),
        obeys_cmp::<Arc<u64>>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        old(physical)@.contains_key(id),old(physical)@[id].weight == record,
        btree_set_inv(&old(physical)@[id].principals),
        super::cache_reads::valid_release_state(&state),
        forall|p:u64| #[trigger] state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id)
            ==> exists|key:Arc<u64>| #[trigger] old(physical)@[id].principals@.contains(key) && *key == p,
    ensures final(physical)@ == old(physical)@.remove(id),
        !final(recency)@.contains((old(physical)@[id].last_access,id)),
        forall|p:u64| #[trigger] out.0@.contains_key(p) ==> !out.0@[p].entries@.contains_key(id),
        super::cache_reads::valid_release_state(&out),
{
    let removed = crate::resident::remove_with_recency(physical,recency,id).unwrap();
    let members = &removed.principals;
    let out = super::cache_reads::release_shared_partitions(members,state,id,removed.weight,association);
    assert forall|p:u64| #[trigger] out.0@.contains_key(p) implies !out.0@[p].entries@.contains_key(id) by {
        if out.0@[p].entries@.contains_key(id) {
            assert(state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id));
            let key = choose|key:Arc<u64>| #[trigger] members@.contains(key) && *key == p;
        }
    }
    out
}

}
