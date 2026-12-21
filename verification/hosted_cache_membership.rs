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

/// Vacant admission publishes physical custody and the same owner's forward row.
fn admit_vacant_symmetric<V>(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<V>>,
    physical:&mut BTreeMap<ObjectId,crate::resident::CachedObject<[Option<Arc<u64>>;3]>>,
    recency:&mut std::collections::BTreeSet<(u64,ObjectId)>,
    owner:Arc<u64>,id:ObjectId,record:Arc<ObjectRecord>,weight:u64,tick:u64,projections:V,
    catalog:Ghost<Map<ObjectId,ObjectRecord>>,association_bytes:u64,associations:u64,record_bytes:u64,association_weight:u64,
) -> (out:(u64,u64,u64))
    requires btree_map_inv(old(partitions)),btree_map_inv(old(physical)),btree_set_inv(old(recency)),
        obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        !old(physical)@.contains_key(id),
        crate::cache_trim::indexed(old(physical)@,old(recency)@),
        old(partitions)@.contains_key(owner) ==>
            btree_map_inv(&old(partitions)@[owner].entries) && btree_set_inv(&old(partitions)@[owner].lru),
        synchronized(old(partitions)@,id,|_:Arc<u64>| false),
        crate::resident::agrees_with(old(physical)@,catalog@),
        catalog@.contains_key(id) ==> record.same_contents(&catalog@[id]),
    ensures btree_map_inv(final(partitions)),btree_map_inv(final(physical)),btree_set_inv(final(recency)),
        final(physical)@ == old(physical)@.insert(id,crate::resident::CachedObject {
            record,weight,last_access:tick,principals:[Some(owner),None,None],
        }),
        final(recency)@ == old(recency)@.insert((tick,id)),
        crate::cache_trim::indexed(final(physical)@,final(recency)@),
        out.2 == crate::resident::saturating_bytes(record_bytes as int+weight as int),
        synchronized(final(partitions)@,id,
            |p:Arc<u64>| crate::resident::inline_contains(final(physical)@[id].principals@,p)),
        final(partitions)@[owner].lru@.contains((tick,id)),
        final(partitions)@[owner].charged_bytes == crate::resident::saturating_bytes(
            (if old(partitions)@.contains_key(owner) {old(partitions)@[owner].charged_bytes as int} else {0int})
            +weight as int),
        forall|peer:Arc<u64>| #[trigger] old(partitions)@.contains_key(peer) && peer != owner ==>
            final(partitions)@.contains_key(peer) && final(partitions)@[peer] == old(partitions)@[peer],
        crate::resident::agrees_with(final(physical)@,catalog@),
        out.0 == crate::resident::saturating_bytes(association_bytes as int+association_weight as int),
        out.1 == crate::resident::saturating_bytes(associations as int+1),
{
    let ghost prior = partitions@;
    let ghost resident_before = physical@;
    let membership = [Some(Arc::clone(&owner)),None,None];
    let record_after = crate::cache_trim::install_vacant(physical,recency,id,
        crate::resident::CachedObject {record,weight,last_access:tick,principals:membership},record_bytes);
    let mut partition = match partitions.remove(&owner) {
        Some(partition) => partition,
        None => crate::resident::Partition {
            entries:BTreeMap::new(),lru:std::collections::BTreeSet::new(),charged_bytes:0,
        },
    };
    crate::resident::charge_attachment(&mut partition,id,weight,tick,projections);
    partition.lru.insert((tick,id));
    partitions.insert(owner,partition);
    proof {
        crate::resident::install_preserves_contents(resident_before,id,physical@[id],catalog@);
        assert forall|peer:Arc<u64>| #[trigger] crate::resident::inline_contains(physical@[id].principals@,peer) ==
            (partitions@.contains_key(peer) && partitions@[peer].entries@.contains_key(id)) by {
            if peer != owner {
                linked_row(prior,id,|_:Arc<u64>| false,peer);
            }
        }
    }
    let (bytes,count) = crate::resident::charge_association(association_bytes,associations,association_weight);
    (bytes,count,record_after)
}

/// A native reservation uses the original owner and the requested charges.
fn sampled_reservations(
    owner:&u64,global_bytes:u64,principal_bytes:u64,global:crate::cache_policy::ObjectCacheCapacity,
    principal:crate::cache_policy::ObjectCacheCapacity,
) -> (out:(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity))
    ensures out.0 == global, out.1 == if global == crate::cache_policy::ObjectCacheCapacity::Disabled {
        global
    } else { principal },
{
    crate::cache_policy::reserve_capacity(owner,global_bytes,principal_bytes,
        |required:u64| -> (result:crate::cache_policy::ObjectCacheCapacity)
            requires required == global_bytes, ensures result == global, {global},
        |selected:&u64,required:u64| -> (result:crate::cache_policy::ObjectCacheCapacity)
            requires global != crate::cache_policy::ObjectCacheCapacity::Disabled
                && selected == owner && required == principal_bytes,
            ensures result == principal, {principal},
    )
}

/// Projection replacement leases debit the selected row's credit in both accounts.
fn reserve_projection_sample(
    entries:&BTreeMap<(u64,ObjectId,u64),u64>,owner:&u64,id:ObjectId,key:u64,
    resident:u64,principal:u64,weight:u64,global:crate::cache_policy::ObjectCacheCapacity,
    user:crate::cache_policy::ObjectCacheCapacity,
) -> (out:((u64,u64),(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity)))
    requires btree_map_inv(entries),obeys_cmp::<(u64,ObjectId,u64)>(),obeys_cmp_concrete_eq::<(u64,ObjectId,u64)>(),
    ensures ({
        let credit = entries@.get((*owner,id,key)).unwrap_or(0);
        &&& out.0 == (crate::cache_policy::charged_after_credit(resident,credit,weight),
            crate::cache_policy::charged_after_credit(principal,credit,weight))
        &&& out.1.0 == global
        &&& out.1.1 == if global == crate::cache_policy::ObjectCacheCapacity::Disabled {global} else {user}
    }),
{
    let charges = crate::cache_policy::sample_required(entries,owner,(id,key),
        |held:&BTreeMap<(u64,ObjectId,u64),u64>,who:&u64,projection:(ObjectId,u64)| -> (out:(u64,u64))
            requires held == entries,who == owner,projection == (id,key),
            ensures ({
                let credit = entries@.get((*owner,id,key)).unwrap_or(0);
                out == (crate::cache_policy::charged_after_credit(resident,credit,weight),
                    crate::cache_policy::charged_after_credit(principal,credit,weight))
            }),
        {
            let credit = held.get(&(*who,projection.0,projection.1)).copied().unwrap_or(0);
            crate::cache_policy::required_charge(resident,principal,credit,weight,weight)
        },
    );
    (charges,sampled_reservations(owner,charges.0,charges.1,global,user))
}

/// The two trimmers receive the measured restrictions in order and the
/// prepared state retains the same acquired guard marker.
fn prepare_sampled_capacity(
    guard:u64,owner:&u64,
    reserved:(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity),
    live:(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity),
) -> (out:((u64,crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity),
    crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity))
    ensures out.0 == (guard,out.1,out.2),
        forall|bytes:u64| #[trigger] out.1.retains(bytes) == (reserved.0.retains(bytes) && live.0.retains(bytes)),
        forall|bytes:u64| #[trigger] out.2.retains(bytes) == (reserved.1.retains(bytes) && live.1.retains(bytes)),
{
    use crate::cache_policy::ObjectCacheCapacity;
    let initial = (guard,ObjectCacheCapacity::Disabled,ObjectCacheCapacity::Disabled);
    let global = || -> (out:ObjectCacheCapacity) ensures out == live.0, { live.0 };
    let user = |who:&u64| -> (out:ObjectCacheCapacity)
        requires who == owner, ensures out == live.1, { live.1 };
    let trim_global = |state:(u64,ObjectCacheCapacity,ObjectCacheCapacity),cap:ObjectCacheCapacity|
        -> (out:(u64,ObjectCacheCapacity,ObjectCacheCapacity))
        ensures out == (state.0,cap,state.2),
    { (state.0,cap,state.2) };
    let trim_user = |state:(u64,ObjectCacheCapacity,ObjectCacheCapacity),who:&u64,cap:ObjectCacheCapacity|
        -> (out:(u64,ObjectCacheCapacity,ObjectCacheCapacity))
        requires who == owner,
        ensures out == (state.0,state.1,cap),
    { (state.0,state.1,cap) };
    crate::cache_policy::prepare_capacity(initial,owner,reserved,global,user,trim_global,trim_user)
}

/// Positive record weights and zero charges without a resident yield a
/// bounded exit. The concrete eviction callback must maintain that invariant.
fn trim_modeled_residency(
    records:u64,capacity:crate::cache_policy::ObjectCacheCapacity,
) -> (out:u64)
    ensures out <= records,
        match capacity.ceiling() {
            None => out == records,
            Some(limit) => out <= limit,
        },
{
    let measure = |state:&u64| -> (out:u64) ensures out == *state, { *state };
    let evict = |state:u64| -> (out:(u64,bool))
        ensures if out.1 {out.0 < state} else {out.0 == state && out.0 == 0},
    {
        if state == 0 {
            (state,false)
        } else {
            (state-1,true)
        }
    };
    crate::cache_policy::trim_resident(records,capacity,measure,evict,
        Ghost(|state:u64| state),Ghost(|state:u64| state as nat),Ghost(|_:u64| true))
}

/// A vacant offer fits both budgets sampled after eviction, or returns the
/// fetched allocation without publishing a membership or changing either charge.
fn offer_vacant<V>(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<V>>,
    physical:&mut BTreeMap<ObjectId,crate::resident::CachedObject<[Option<Arc<u64>>;3]>>,
    recency:&mut std::collections::BTreeSet<(u64,ObjectId)>,
    owner:Arc<u64>,id:ObjectId,record:&Arc<ObjectRecord>,weight:u64,tick:u64,projections:V,
    catalog:Ghost<Map<ObjectId,ObjectRecord>>,charged:(u64,u64,u64),associations:u64,
    association_weight:u64,reserved:(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity),
    live:(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity),
) -> (out:(Arc<ObjectRecord>,bool,(u64,u64,u64)))
    requires btree_map_inv(old(partitions)),btree_map_inv(old(physical)),btree_set_inv(old(recency)),
        obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        !old(physical)@.contains_key(id),
        crate::cache_trim::indexed(old(physical)@,old(recency)@),
        old(partitions)@.contains_key(owner) ==>
            btree_map_inv(&old(partitions)@[owner].entries) && btree_set_inv(&old(partitions)@[owner].lru),
        synchronized(old(partitions)@,id,|_:Arc<u64>| false),
        crate::resident::agrees_with(old(physical)@,catalog@),
        catalog@.contains_key(id) ==> record.same_contents(&catalog@[id]),
    ensures out.0 == *record,crate::cache_trim::indexed(final(physical)@,final(recency)@),
        crate::resident::agrees_with(final(physical)@,catalog@),
        ({
            let principal_used = if old(partitions)@.contains_key(owner) {old(partitions)@[owner].charged_bytes} else {0u64};
            let total = crate::resident::saturating_bytes(charged.0 as int+charged.1 as int+charged.2 as int);
            let requested = crate::resident::saturating_bytes(weight as int+association_weight as int);
            out.1 == (reserved.0.retains(requested) && live.0.retains(requested)
                && reserved.1.retains(weight) && live.1.retains(weight)
                && (reserved.0.ceiling().is_none() || total as int+requested as int <= reserved.0.ceiling().unwrap())
                && (live.0.ceiling().is_none() || total as int+requested as int <= live.0.ceiling().unwrap())
                && (reserved.1.ceiling().is_none() || principal_used as int+weight as int <= reserved.1.ceiling().unwrap())
                && (live.1.ceiling().is_none() || principal_used as int+weight as int <= live.1.ceiling().unwrap()))
        }),
        if out.1 {
            &&& final(physical)@.contains_key(id) && final(physical)@[id].record == *record
            &&& synchronized(final(partitions)@,id,
                |p:Arc<u64>| crate::resident::inline_contains(final(physical)@[id].principals@,p))
            &&& out.2.0 == crate::resident::saturating_bytes(charged.1 as int+association_weight as int)
            &&& out.2.1 == crate::resident::saturating_bytes(associations as int+1)
            &&& out.2.2 == crate::resident::saturating_bytes(charged.0 as int+weight as int)
        } else {
            &&& final(physical)@ == old(physical)@
            &&& final(partitions)@ == old(partitions)@
            &&& final(recency)@ == old(recency)@
            &&& out.2 == (charged.1,associations,charged.0)
        },
{
    let principal_used = match partitions.get(&owner) {
        Some(partition) => partition.charged_bytes,
        None => 0u64,
    };
    let total = crate::resident::resident_bytes(charged.0,charged.1,charged.2);
    let requested = weight.saturating_add(association_weight);
    let global = reserved.0.min(live.0);
    let principal = reserved.1.min(live.1);
    if !global.accepts(requested) || !principal.accepts(weight)
        || !crate::resident::fits_charge(principal_used,weight,principal.limit())
        || !crate::resident::fits_charge(total,requested,global.limit()) {
        return (Arc::clone(record),false,(charged.1,associations,charged.0));
    }
    let after = admit_vacant_symmetric(
        partitions,physical,recency,owner,id,Arc::clone(record),weight,tick,projections,
        catalog,charged.1,associations,charged.0,association_weight,
    );
    (Arc::clone(record),true,after)
}

/// Adding the selected forward row preserves symmetry for all owners.
fn attach_symmetric<V>(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<V>>,
    inline:[Option<Arc<u64>>;3],owner:Arc<u64>,id:ObjectId,weight:u64,tick:u64,projections:V,
) -> (out:crate::resident::InlineMembership<u64>)
    requires btree_map_inv(old(partitions)),obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        old(partitions)@.contains_key(owner),
        btree_map_inv(&old(partitions)@[owner].entries),btree_set_inv(&old(partitions)@[owner].lru),
        !old(partitions)@[owner].entries@.contains_key(id),
        synchronized(old(partitions)@,id,(|p:Arc<u64>| crate::resident::inline_contains(inline@,p))),
    ensures btree_map_inv(final(partitions)),
        final(partitions)@.contains_key(owner) && btree_map_inv(&final(partitions)@[owner].entries)
            && btree_set_inv(&final(partitions)@[owner].lru),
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

/// Attach an owner to a resident that already uses the shared representation.
fn attach_shared_symmetric<V>(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<V>>,
    shared:&mut std::collections::BTreeSet<Arc<u64>>,owner:Arc<u64>,
    id:ObjectId,weight:u64,tick:u64,projections:V,
)
    requires btree_map_inv(old(partitions)),btree_set_inv(old(shared)),
        obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        old(partitions)@.contains_key(owner),btree_map_inv(&old(partitions)@[owner].entries),btree_set_inv(&old(partitions)@[owner].lru),
        !old(partitions)@[owner].entries@.contains_key(id),
        synchronized(old(partitions)@,id,|p:Arc<u64>| old(shared)@.contains(p)),
    ensures btree_map_inv(final(partitions)),
        final(partitions)@.contains_key(owner) && btree_map_inv(&final(partitions)@[owner].entries)
            && btree_set_inv(&final(partitions)@[owner].lru),btree_set_inv(final(shared)),
        final(shared)@ == old(shared)@.insert(owner),
        synchronized(final(partitions)@,id,|p:Arc<u64>| final(shared)@.contains(p)),
        final(partitions)@.contains_key(owner) && final(partitions)@[owner].entries@.contains_key(id),
        final(partitions)@[owner].charged_bytes ==
            crate::resident::saturating_bytes(old(partitions)@[owner].charged_bytes as int+weight as int),
        forall|peer:Arc<u64>| #[trigger] old(partitions)@.contains_key(peer) && peer != owner ==>
            final(partitions)@.contains_key(peer) && final(partitions)@[peer] == old(partitions)@[peer],
{
    let ghost before = partitions@;
    let ghost members = shared@;
    let mut part = partitions.remove(&owner).unwrap();
    crate::resident::charge_attachment(&mut part,id,weight,tick,projections);
    partitions.insert(Arc::clone(&owner),part);
    crate::resident::insert_shared_member(shared,owner);
    assert forall|p:Arc<u64>| #[trigger] shared@.contains(p) ==
        (partitions@.contains_key(p) && partitions@[p].entries@.contains_key(id)) by {
        if p != owner {
            linked_row(before,id,|key:Arc<u64>| members.contains(key),p);
        }
    }
}

/// An occupied offer reuses the resident allocation only after the selected
/// owner already has, or is allowed to add, its matching forward membership.
fn offer_occupied<V>(
    partitions:&mut BTreeMap<Arc<u64>,crate::resident::Partition<V>>,
    physical:&mut BTreeMap<ObjectId,crate::resident::CachedObject<crate::resident::InlineMembership<u64>>>,
    clock:&mut u64,recency:&mut std::collections::BTreeSet<(u64,ObjectId)>,
    owner:Arc<u64>,id:ObjectId,fetched:&Arc<ObjectRecord>,weight:u64,projections:V,
    catalog:Ghost<Map<ObjectId,ObjectRecord>>,charged:(u64,u64,u64),associations:u64,
    association_weight:u64,reserved:(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity),
    live:(crate::cache_policy::ObjectCacheCapacity,crate::cache_policy::ObjectCacheCapacity),
) -> (out:(Arc<ObjectRecord>,bool,(u64,u64)))
    requires btree_map_inv(old(partitions)),btree_map_inv(old(physical)),btree_set_inv(old(recency)),
        obeys_cmp::<Arc<u64>>(),obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        obeys_cmp::<&u64>(),obeys_cmp_concrete_eq::<&u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
        old(partitions)@.contains_key(owner),btree_map_inv(&old(partitions)@[owner].entries),
        btree_set_inv(&old(partitions)@[owner].lru),
        old(physical)@.contains_key(id),
        old(physical)@[id].principals matches crate::resident::InlineMembership::Shared(shared) ==>
            btree_set_inv(&shared),
        synchronized(old(partitions)@,id,|p:Arc<u64>| old(physical)@[id].principals.contains(p)),
        crate::resident::agrees_with(old(physical)@,catalog@),
        catalog@.contains_key(id) ==> fetched.same_contents(&catalog@[id]),
    ensures btree_map_inv(final(partitions)),btree_map_inv(final(physical)),btree_set_inv(final(recency)),
        final(physical)@.contains_key(id),
        synchronized(final(partitions)@,id,|p:Arc<u64>| final(physical)@[id].principals.contains(p)),
        crate::resident::agrees_with(final(physical)@,catalog@),
        catalog@.contains_key(id) ==> out.0.same_contents(&catalog@[id]),
        out.1 ==> final(partitions)@.contains_key(owner) && final(partitions)@[owner].entries@.contains_key(id)
            && out.0 == old(physical)@[id].record && *final(clock) == crate::resident::next(*old(clock))
            && final(physical)@[id].last_access == *final(clock)
            && final(recency)@.contains((*final(clock),id))
            && final(partitions)@[owner].entries@[id].last_access == *final(clock)
            && final(partitions)@[owner].lru@.contains((*final(clock),id)),
        !out.1 ==> out.0 == *fetched && final(partitions)@ == old(partitions)@
            && final(physical)@ == old(physical)@ && final(recency)@ == old(recency)@
            && *final(clock) == *old(clock) && out.2 == (charged.1,associations),
        final(physical)@.dom() == old(physical)@.dom(),
        forall|key:ObjectId| #[trigger] final(physical)@.contains_key(key) ==>
            final(physical)@[key].record == old(physical)@[key].record,
{
    let global = reserved.0.min(live.0);
    let principal = reserved.1.min(live.1);
    if !global.accepts(weight.saturating_add(association_weight)) || !principal.accepts(weight) {
        return (Arc::clone(fetched),false,(charged.1,associations));
    }
    let attached = partitions.get(&owner).unwrap().entries.contains_key(&id);
    assert(attached == partitions@[owner].entries@.contains_key(id));
    let association_charge = if attached {
        (charged.1,associations)
    } else {
        let used = partitions.get(&owner).unwrap().charged_bytes;
        let total = crate::resident::resident_bytes(charged.0,charged.1,charged.2);
        if !crate::resident::fits_charge(total,association_weight,global.limit())
            || !crate::resident::fits_charge(used,weight,principal.limit()) {
            return (Arc::clone(fetched),false,(charged.1,associations));
        }
        let ghost prior = physical@;
        let (tick,members) = crate::resident::membership_mut(physical,id).unwrap();
        let Ghost(inverse) = match members {
            crate::resident::InlineMembership::Inline(slots) => {
                let clone_slot = |slot:&Option<Arc<u64>>| -> (out:Option<Arc<u64>>)
                    ensures out == *slot,
                {
                    if let Some(owner) = slot { Some(Arc::clone(owner)) } else { None }
                };
                let inline = [clone_slot(&slots[0]),clone_slot(&slots[1]),clone_slot(&slots[2])];
                assert(inline@ =~= slots@);
                assert(prior[id].principals == crate::resident::InlineMembership::Inline(*slots));
                assert forall|p:Arc<u64>| #[trigger] crate::resident::inline_contains(inline@,p) ==
                    (partitions@.contains_key(p) && partitions@[p].entries@.contains_key(id)) by {
                    linked_row(partitions@,id,|owner:Arc<u64>| prior[id].principals.contains(owner),p);
                }
                let updated = attach_symmetric(partitions,inline,Arc::clone(&owner),id,weight,tick,projections);
                let ghost saved = updated;
                *members = updated;
                Ghost(saved)
            },
            crate::resident::InlineMembership::Shared(shared) => {
                assert(prior[id].principals == crate::resident::InlineMembership::Shared(*shared));
                assert forall|p:Arc<u64>| #[trigger] shared@.contains(p) ==
                    (partitions@.contains_key(p) && partitions@[p].entries@.contains_key(id)) by {
                    linked_row(partitions@,id,|owner:Arc<u64>| prior[id].principals.contains(owner),p);
                }
                attach_shared_symmetric(partitions,shared,Arc::clone(&owner),id,weight,tick,projections);
                let ghost saved = crate::resident::InlineMembership::Shared(*shared);
                assert forall|p:Arc<u64>| #[trigger] saved.contains(p) ==
                    (partitions@.contains_key(p) && partitions@[p].entries@.contains_key(id)) by {
                    linked_row(partitions@,id,|key:Arc<u64>| shared@.contains(key),p);
                }
                Ghost(saved)
            },
        };
        assert(physical@[id].principals == inverse);
        assert(synchronized(partitions@,id,|p:Arc<u64>| inverse.contains(p)));
        proof { linked_row(partitions@,id,|p:Arc<u64>| inverse.contains(p),owner); }
        assert(partitions@.contains_key(owner) && partitions@[owner].entries@.contains_key(id));
        proof { crate::resident::preserve_surviving_contents(prior,physical@,catalog@); }
        crate::resident::charge_association(charged.1,associations,association_weight)
    };
    let ghost before_touch = physical@;
    let ghost prior_partitions = partitions@;
    assert(partitions@.contains_key(owner) && partitions@[owner].entries@.contains_key(id));
    assert(exists|k:Arc<u64>| #[trigger] partitions@.contains_key(k) && *k == *owner && partitions@[k].entries@.contains_key(id));
    assert(crate::resident::member(partitions@,*owner,id));
    assert forall|key:Arc<u64>| #[trigger] partitions@.contains_key(key) && *key == *owner implies
        btree_map_inv(&partitions@[key].entries) && btree_set_inv(&partitions@[key].lru) by {
        assert(key == owner);
    }
    let hit = crate::resident::visit(&*owner,id,partitions,physical,clock,recency,|_:&crate::resident::InlineMembership<u64>| {});
    proof {
        crate::resident::preserve_surviving_contents(before_touch,physical@,catalog@);
        assert(physical@[id].principals == before_touch[id].principals);
        assert(partitions@.contains_key(owner));
        assert(crate::resident::account_after(prior_partitions[owner],partitions@[owner],id,Some(*clock)));
        assert forall|peer:Arc<u64>| #[trigger] physical@[id].principals.contains(peer) ==
            (partitions@.contains_key(peer) && partitions@[peer].entries@.contains_key(id)) by {
            assert(physical@[id].principals.contains(peer) == before_touch[id].principals.contains(peer));
            linked_row(prior_partitions,id,|p:Arc<u64>| before_touch[id].principals.contains(p),peer);
            if *peer != *owner {
                assert(partitions@.contains_key(peer) == prior_partitions.contains_key(peer));
                if prior_partitions.contains_key(peer) { assert(partitions@[peer] == prior_partitions[peer]); }
            } else {
                assert(peer == owner);
            }
        }
    }
    (crate::resident::reuse_or_fetched(hit,fetched),true,association_charge)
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
    id:ObjectId,record:u64,association:u64,record_bytes:u64,
) -> (out:(super::cache_reads::ReleaseState,u64))
    requires btree_map_inv(old(physical)),btree_set_inv(old(recency)),
        crate::cache_trim::indexed(old(physical)@,old(recency)@),
        obeys_cmp::<Arc<u64>>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        old(physical)@.contains_key(id),old(physical)@[id].weight == record,
        btree_set_inv(&old(physical)@[id].principals),
        super::cache_reads::valid_release_state(&state),
        forall|p:u64| #[trigger] state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id)
            ==> exists|key:Arc<u64>| #[trigger] old(physical)@[id].principals@.contains(key) && *key == p,
    ensures final(physical)@ == old(physical)@.remove(id),
        !final(recency)@.contains((old(physical)@[id].last_access,id)),
        forall|p:u64| #[trigger] out.0.0@.contains_key(p) ==> !out.0.0@[p].entries@.contains_key(id),
        crate::cache_trim::indexed(final(physical)@,final(recency)@),
        super::cache_reads::valid_release_state(&out.0),
        out.1 == crate::resident::saturating_bytes(record_bytes as int-old(physical)@[id].weight as int),
        crate::resident::saturating_bytes(out.1 as int+out.0.1.0 as int+out.0.1.2 as int)
            <= crate::resident::saturating_bytes(record_bytes as int+state.1.0 as int+state.1.2 as int),
{
    let removed = crate::cache_trim::remove_indexed(physical,recency,id).unwrap();
    let members = &removed.principals;
    let out = super::cache_reads::release_shared_partitions(members,state,id,removed.weight,association);
    assert forall|p:u64| #[trigger] out.0@.contains_key(p) implies !out.0@[p].entries@.contains_key(id) by {
        if out.0@[p].entries@.contains_key(id) {
            assert(state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id));
            let key = choose|key:Arc<u64>| #[trigger] members@.contains(key) && *key == p;
        }
    }
    let record_after = crate::cache_trim::debit_record(record_bytes,removed.weight);
    proof {
        crate::cache_trim::charge_does_not_grow((record_bytes,state.1.0,state.1.2),(record_after,out.1.0,out.1.2));
    }
    (out,record_after)
}

proof fn inline_release_trace<F>(
    state:super::cache_reads::ReleaseState,slots:Seq<Option<Arc<u64>>>,trace:Seq<super::cache_reads::ReleaseState>,release:F,
    id:ObjectId,n:nat,
)
    where F:Fn(super::cache_reads::ReleaseState,&u64)->super::cache_reads::ReleaseState,
    requires super::cache_reads::valid_release_state(&state),trace.len() == slots.len()+1,trace[0] == state,
        n <= slots.len(),
        forall|i:int| 0 <= i < slots.len() ==> match #[trigger] slots[i] {
            Some(member) => exists|key:&u64| *key == *member &&
                #[trigger] release.ensures((trace[i],key),trace[i+1]),
            None => trace[i+1] == trace[i],
        },
        forall|s:super::cache_reads::ReleaseState,p:&u64,t:super::cache_reads::ReleaseState| super::cache_reads::valid_release_state(&s)
            && #[trigger] release.ensures((s,p),t) ==> super::cache_reads::valid_release_state(&t)
                && super::cache_reads::releases_owner(s.0@,t.0@,*p,id)
                && t.1.0 <= s.1.0 && t.1.1 <= s.1.1 && t.1.2 <= s.1.2 && t.1.3 <= s.1.3,
    ensures super::cache_reads::valid_release_state(&trace[n as int]),
        forall|p:u64| #[trigger] trace[n as int].0@.contains_key(p) && trace[n as int].0@[p].entries@.contains_key(id) ==>
            state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id),
        trace[n as int].1.0 <= state.1.0 && trace[n as int].1.1 <= state.1.1
            && trace[n as int].1.2 <= state.1.2 && trace[n as int].1.3 <= state.1.3,
        forall|j:int| 0 <= j < n ==> match #[trigger] slots[j] {
            Some(member) => !trace[n as int].0@.contains_key(*member)
                || !trace[n as int].0@[*member].entries@.contains_key(id),
            None => true,
        },
    decreases n,
{
    if n > 0 {
        let prior = n as int-1;
        inline_release_trace(state,slots,trace,release,id,prior as nat);
        assert(0 <= prior < slots.len());
        assert(prior+1 == n as int);
        match slots[prior] {
            None => assert(trace[n as int] == trace[prior]),
            Some(member) => {
                let key = choose|key:&u64| *key == *member &&
                    #[trigger] release.ensures((trace[prior],key),trace[n as int]);
                assert(super::cache_reads::releases_owner(trace[prior].0@,trace[n as int].0@,*key,id));
                assert forall|p:u64| #[trigger] trace[n as int].0@.contains_key(p)
                    && trace[n as int].0@[p].entries@.contains_key(id) implies
                    state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id) by {
                    assert(p != *key);
                    assert(trace[prior].0@.contains_key(p));
                    assert(trace[prior].0@[p] == trace[n as int].0@[p]);
                }
                assert forall|j:int| 0 <= j < n implies match #[trigger] slots[j] {
                    Some(peer) => !trace[n as int].0@.contains_key(*peer)
                        || !trace[n as int].0@[*peer].entries@.contains_key(id),
                    None => true,
                } by {
                    if let Some(peer) = slots[j] {
                        if *peer != *key && trace[n as int].0@.contains_key(*peer) {
                            assert(j < prior);
                            assert(trace[prior].0@.contains_key(*peer));
                            assert(trace[n as int].0@[*peer] == trace[prior].0@[*peer]);
                        }
                    }
                }
            },
        }
    }
}

/// The inline representation clears all occupied forward rows, including after holes.
pub(super) fn release_inline_partitions(
    members:&[Option<Arc<u64>>;3],state:super::cache_reads::ReleaseState,id:ObjectId,record:u64,association:u64,
) -> (out:super::cache_reads::ReleaseState)
    requires super::cache_reads::valid_release_state(&state),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures super::cache_reads::valid_release_state(&out),
        forall|p:u64| #[trigger] out.0@.contains_key(p) && out.0@[p].entries@.contains_key(id) ==>
            state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id),
        forall|i:int| 0 <= i < 3 ==> match #[trigger] members@[i] {
            Some(owner) => !out.0@.contains_key(*owner) || !out.0@[*owner].entries@.contains_key(id),
            None => true,
        },
        out.1.0 <= state.1.0 && out.1.1 <= state.1.1 && out.1.2 <= state.1.2 && out.1.3 <= state.1.3,
{
    let release = |s:super::cache_reads::ReleaseState,owner:&u64| -> (out:super::cache_reads::ReleaseState)
        requires super::cache_reads::valid_release_state(&s),
        ensures super::cache_reads::valid_release_state(&out)
            && super::cache_reads::releases_owner(s.0@,out.0@,*owner,id)
            && out.1.0 <= s.1.0 && out.1.1 <= s.1.1 && out.1.2 <= s.1.2 && out.1.3 <= s.1.3,
    {
        super::cache_reads::release_one_owner(s,owner,id,record,association)
    };
    let out = crate::resident::release_inline_members(members,state,release,Ghost(|s:super::cache_reads::ReleaseState| super::cache_reads::valid_release_state(&s)));
    proof {
        let trace = choose|trace:Seq<super::cache_reads::ReleaseState>| #[trigger] trace.len() == 4
            && trace[0] == state && trace[3] == out
            && (forall|i:int| 0 <= i < 3 ==> match #[trigger] members@[i] {
                Some(member) => exists|key:&u64| *key == *member &&
                    #[trigger] release.ensures((trace[i],key),trace[i+1]),
                None => trace[i+1] == trace[i],
            });
        inline_release_trace(state,members@,trace,release,id,3);
    }
    out
}

/// Physical inline eviction closes all forward rows covered by its occupied slots.
fn evict_inline_symmetric(
    physical:&mut BTreeMap<ObjectId,crate::resident::CachedObject<[Option<Arc<u64>>;3]>>,
    recency:&mut std::collections::BTreeSet<(u64,ObjectId)>,
    state:super::cache_reads::ReleaseState,id:ObjectId,association:u64,record_bytes:u64,
) -> (out:(super::cache_reads::ReleaseState,u64))
    requires btree_map_inv(old(physical)),btree_set_inv(old(recency)),
        crate::cache_trim::indexed(old(physical)@,old(recency)@),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        old(physical)@.contains_key(id),super::cache_reads::valid_release_state(&state),
        forall|p:u64| #[trigger] state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id)
            ==> exists|slot:int| 0 <= slot < 3 && (#[trigger] old(physical)@[id].principals@[slot] matches Some(key) && *key == p),
    ensures final(physical)@ == old(physical)@.remove(id),
        !final(recency)@.contains((old(physical)@[id].last_access,id)),
        forall|p:u64| #[trigger] out.0.0@.contains_key(p) ==> !out.0.0@[p].entries@.contains_key(id),
        crate::cache_trim::indexed(final(physical)@,final(recency)@),
        super::cache_reads::valid_release_state(&out.0),
        out.1 == crate::resident::saturating_bytes(record_bytes as int-old(physical)@[id].weight as int),
        crate::resident::saturating_bytes(out.1 as int+out.0.1.0 as int+out.0.1.2 as int)
            <= crate::resident::saturating_bytes(record_bytes as int+state.1.0 as int+state.1.2 as int),
{
    let removed = crate::cache_trim::remove_indexed(physical,recency,id).unwrap();
    let members = &removed.principals;
    let out = release_inline_partitions(members,state,id,removed.weight,association);
    assert forall|p:u64| #[trigger] out.0@.contains_key(p) implies !out.0@[p].entries@.contains_key(id) by {
        if out.0@[p].entries@.contains_key(id) {
            assert(state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id));
            let slot = choose|slot:int| 0 <= slot < 3 && (#[trigger] members@[slot] matches Some(key) && *key == p);
        }
    }
    let record_after = crate::cache_trim::debit_record(record_bytes,removed.weight);
    proof {
        crate::cache_trim::charge_does_not_grow((record_bytes,state.1.0,state.1.2),(record_after,out.1.0,out.1.2));
    }
    (out,record_after)
}

}
