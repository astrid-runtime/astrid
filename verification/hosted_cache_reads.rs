//! Principal cache admission, membership, and point reads.
use super::*;

verus! {
/// Follow an actual confirmed frame through both warm-cache gates. A reference-free
/// record requires no fallible reference allocation, so admission is an equivalence.
fn published<P:Ord+Copy>(owner:P,commit:&crate::read_admission::PublishedCommitPayload,current:u64,
    roots:&std::collections::BTreeMap<P,crate::RootState>,index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    checksum:[u8;32],scheme:crate::root_wire::Scheme,derived:[u8;32])
    -> (out:Option<(P,ObjectId,ObjectRecord)>)
    requires vstd::std_specs::btree::btree_map_inv(roots),vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        crate::verified_record::leaf_body((*commit.payload)@,40),
    ensures ({
        let b = (*commit.payload)@;
        let id = commit.root.commit;
        &&& out.is_some() == (b.len() == commit.location.payload_len && checksum == commit.location.checksum &&
            crate::verified_record::tag(b,0,scheme) && id.digest() == b.subrange(8,40) && derived@ == id.digest() &&
            commit.arena_generation == current && roots@.contains_key(owner) && roots@[owner] == commit.root &&
            index@.contains_key(id) && index@[id] == commit.location)
        &&& out matches Some((p,key,r)) ==> p == owner && key == id && crate::verified_record::record_at(b,40,scheme,r)
    }),
{
    let hash = |_:u64,_:&[u8]| -> (sum:[u8;32]) ensures sum == checksum {checksum};
    let confirm = |b:&[u8],key:ObjectId| -> (out:Option<ObjectRecord>)
        requires crate::verified_record::leaf_body(b@,40),
        ensures out.is_some() == (crate::verified_record::tag(b@,0,scheme) && key.digest() == b@.subrange(8,40) &&
            derived@ == key.digest()), out matches Some(r) ==> crate::verified_record::record_at(b@,40,scheme,r),
    {
        let name = |_:&ObjectRecord| -> (v:[u8;32]) ensures v == derived {derived};
        crate::verified_record::confirmed(b,scheme,key,name).ok()
    };
    let candidate = commit.prepare(hash,confirm)?;
    let offer = |p:&P,key:ObjectId,r:ObjectRecord| -> (row:(P,ObjectId,ObjectRecord))
        ensures row == (*p,key,r) {(*p,key,r)};
    candidate.warm(&owner,current,roots,index,offer)
}

/// Read the newly installed physical record through a real principal partition.
fn resident_lookup(owner:u64,requester:u64,stored:ObjectId,request:ObjectId,record:Arc<ObjectRecord>,
    tick:u64,projection:u64) -> (out:Option<Arc<ObjectRecord>>)
    requires vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
    ensures out == if requester == owner && request == stored {Some(record)} else {None},
{
    use std::collections::{BTreeMap,BTreeSet};
    use crate::resident::{self,Partition,PrincipalEntry};
    let mut objects = BTreeMap::new();
    let mut partitions = BTreeMap::new();
    let mut entries = BTreeMap::new();
    let mut global = BTreeSet::new();
    let mut local = BTreeSet::new();
    let mut clock = tick;
    resident::install(&mut objects,stored,record,17,tick,owner);
    entries.insert(stored,PrincipalEntry {last_access:tick,projections:projection});
    global.insert((tick,stored)); local.insert((tick,stored));
    let key = Arc::new(owner);
    partitions.insert(Arc::clone(&key),Partition {entries,lru:local,charged_bytes:17});
    let peer = Arc::new(if owner == 0 {1u64} else {0u64});
    let other = Partition {entries:BTreeMap::new(),lru:BTreeSet::new(),charged_bytes:0};
    let ghost peer_before = other;
    partitions.insert(Arc::clone(&peer),other);
    assert(*peer != owner);
    assert(partitions@.contains_key(peer) && partitions@[peer] == peer_before);
    let ghost original_global = global@;
    let ghost original_local = partitions@[key].lru@;
    let check = |p:&u64| requires *p == requester, { };
    assert(partitions@.contains_key(key) && *key == owner && partitions@[key].entries@.contains_key(stored));
    if requester == owner && stored.same(&request) {assert(resident::member(partitions@,requester,request));}
    let out = resident::visit(&requester,request,&mut partitions,&mut objects,&mut clock,&mut global,check);
    assert(objects@[stored].record == record);
    if requester != *peer {
        assert(partitions@[peer] == peer_before);
    } else {
        assert(partitions@[peer].entries@ == peer_before.entries@);
    }
    let partition = partitions.get(&key).unwrap();
    assert(partition.charged_bytes == 17 && partition.entries@[stored].projections == projection);
    if requester == owner && stored.same(&request) {
        assert(global@ == original_global.remove((tick,stored)).insert((clock,stored)));
        assert(partition.lru@ == original_local.remove((tick,stored)).insert((clock,stored)));
        assert(objects@[stored].last_access == clock);
    } else {
        assert(global@ == original_global && partition.lru@ == original_local);
    }
    assert(clock == if requester == owner && request == stored {resident::next(tick)} else {tick});
    out
}

/// Demotion retains a sole member and leaves larger sets shared.
fn cache_demotion_keeps_the_remaining_member(
    shared:&std::collections::BTreeSet<Arc<u64>>, survivor:Arc<u64>,
) -> (out:Option<[Option<Arc<u64>>;3]>)
    requires vstd::std_specs::btree::btree_set_inv(shared),
        vstd::laws_cmp::obeys_cmp::<Arc<u64>>(), shared@.contains(survivor),
    ensures if shared@.len() == 1 {
        out matches Some(slots) && slots@[0] == Some(survivor)
    } else { out.is_none() },
{
    crate::resident::inline_after_removal(shared)
}

/// Retiring one cache member leaves the other principals attached.
fn shared_membership_retirement_preserves_peers(
    shared:&mut std::collections::BTreeSet<Arc<u64>>, retired:&u64, peer:Arc<u64>,
)
    requires vstd::std_specs::btree::btree_set_inv(old(shared)),
        vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp::<&u64>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<&u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
        old(shared)@.contains(peer), *peer != *retired,
    ensures final(shared)@.contains(peer),
        forall|member:Arc<u64>| #[trigger] final(shared)@.contains(member) ==> *member != *retired,
{
    crate::resident::remove_shared_member(shared,retired);
}

/// Promotion keeps every old principal and excludes a distinct outsider.
fn promoted_members_preserve_existing_principals(
    first:Arc<u64>,second:Arc<u64>,third:Arc<u64>,new:Arc<u64>,outsider:Arc<u64>,
) -> (out:std::collections::BTreeSet<Arc<u64>>)
    requires vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),
        outsider != first && outsider != second && outsider != third && outsider != new,
    ensures out@.contains(first),out@.contains(second),out@.contains(third),out@.contains(new),
        !out@.contains(outsider),
{
    let slots = [Some(Arc::clone(&first)),Some(Arc::clone(&second)),Some(Arc::clone(&third))];
    crate::resident::promote_members(slots,new)
}

/// Inline retirement removes the requested key and retains all peers.
pub(super) fn inline_retirement_preserves_unrelated_slots(slots:[Option<Arc<u64>>;3],retired:&u64)
    -> (out:[Option<Arc<u64>>;3])
    requires forall|i:int,j:int| 0 <= i < j < 3 && (#[trigger] slots@[i]).is_some()
        && (#[trigger] slots@[j]).is_some() ==> slots@[i] != slots@[j],
    ensures forall|peer:Arc<u64>| #[trigger] crate::resident::inline_contains(out@,peer) ==
        (crate::resident::inline_contains(slots@,peer) && *peer != *retired),
{
    let compare = |stored:&u64,requested:&u64| -> (same:bool)
        ensures same == (*stored == *requested),
    { *stored == *requested };
    let out = crate::resident::remove_inline_member(slots,retired,compare);
    proof {
        if !(out@ =~= slots@) {
            let (i,key) = choose|i:int,s:&u64| #![trigger slots@[i], compare.ensures((s,retired),true)]
                0 <= i < 3 && (slots@[i] matches Some(member) && *member == *s &&
                compare.ensures((s,retired),true) && out@ == slots@.update(i,None));
            assert(*key == *retired);
            assert forall|peer:Arc<u64>| #[trigger] crate::resident::inline_contains(out@,peer) ==
                (crate::resident::inline_contains(slots@,peer) && *peer != *retired) by {
                if *peer == *retired && crate::resident::inline_contains(slots@,peer) {
                    assert(slots@[i] == Some(peer));
                    assert forall|j:int| 0 <= j < 3 && j != i implies #[trigger] slots@[j] != Some(peer) by {}
                }
            }
        } else {
            assert forall|peer:Arc<u64>| #[trigger] crate::resident::inline_contains(out@,peer) ==
                (crate::resident::inline_contains(slots@,peer) && *peer != *retired) by {
                if crate::resident::inline_contains(slots@,peer) {
                    let j = choose|j:int| 0 <= j < 3 && #[trigger] slots@[j] == Some(peer);
                    assert(slots@[j].is_some());
                    assert(exists|s:&u64| slots@[j] matches Some(member) && *member == *s
                        && #[trigger] compare.ensures((s,retired),false));
                    let key = choose|s:&u64| slots@[j] matches Some(member) && *member == *s
                        && #[trigger] compare.ensures((s,retired),false);
                    assert(*key == *peer && *key != *retired);
                }
            }
        }
    }
    out
}

/// A peer and a vacant slot before a member are skipped during removal.
fn inline_retirement_selects_only_the_requested_slot(
    retired:Arc<u64>,peer:Arc<u64>,
) -> (out:Option<usize>)
    requires *retired != *peer,
    ensures out matches Some(index) ==> index == 2usize,
{
    let slots = [Some(Arc::clone(&peer)),None,Some(Arc::clone(&retired))];
    let compare = |stored:&u64,requested:&u64| -> (same:bool)
        ensures same == (*stored == *requested),
    { *stored == *requested };
    let out = crate::resident::inline_member(&slots,&*retired,compare);
    assert(slots@[0] == Some(peer));
    assert(slots@[1].is_none());
    assert(slots@[2] == Some(retired));
    proof {
        if let Some(index) = out {
            let selected = choose|s:&u64| slots@[index as int] matches Some(member) &&
                *member == *s && #[trigger] compare.ensures((s,&*retired),true);
            assert(*selected == *retired);
            assert(index != 0 && index != 1);
        }
    }
    out
}

/// A hole created by removal cannot hide a later duplicate.
fn inline_membership_does_not_duplicate_after_removal(
    principal:Arc<u64>, other:Arc<u64>,
) -> (result:crate::resident::InlineInsert)
    ensures result is AlreadyPresent,
{
    let slots = [None, Some(Arc::clone(&other)), Some(Arc::clone(&principal))];
    let compare = |old:&Arc<u64>,requested:&Arc<u64>| -> (same:bool)
        ensures same == (**old == **requested),
    { **old == **requested };
    let out = crate::resident::inline_insert(&slots,&principal,compare);
    assert(slots@[2] == Some(principal));
    proof {
        match out {
            crate::resident::InlineInsert::AlreadyPresent => {},
            crate::resident::InlineInsert::Vacant(_) => {
                let impossible = choose|s:&Arc<u64>| slots@[2] == Some(*s) &&
                    compare.ensures((s,&principal),false);
                assert(*impossible == principal);
            },
            crate::resident::InlineInsert::Promote => {
                assert(slots@[0].is_some());
            },
        }
    }
    out
}

/// A finite global budget charges the exact post-admission association cost.
fn accepted_attachment_updates_global_account(
    resident:u64, association_bytes:u64, associations:u64, weight:u64, limit:u64,
) -> (out:Option<(u64,u64)>)
    requires association_bytes <= resident,
    ensures if resident as int + weight as int <= limit {
        out matches Some((bytes,count)) &&
            bytes as int == association_bytes as int + weight as int &&
            count == if associations == u64::MAX {u64::MAX} else {(associations + 1) as u64}
    } else { out.is_none() },
{
    if crate::resident::fits_charge(resident,weight,Some(limit)) {
        Some(crate::resident::charge_association(association_bytes,associations,weight))
    } else { None }
}

/// Both membership directions receive the exact same principal key.
fn attachment_keeps_both_principal_keys(
    owner:Arc<u64>, id:ObjectId, weight:u64, tick:u64,
) -> (out:((Arc<u64>,ObjectId,u64,u64),Arc<u64>))
    ensures out == ((owner,id,weight,tick),owner),
{
    crate::resident::attach(owner,id,weight,tick,(),
        |owner:Arc<u64>,id:ObjectId,weight:u64,tick:u64,_:()|
            -> (receipt:(Arc<u64>,ObjectId,u64,u64))
            ensures receipt == (owner,id,weight,tick),
        { (owner,id,weight,tick) },
        |owner:Arc<u64>| -> (receipt:Arc<u64>) ensures receipt == owner, { owner },
    )
}

/// Publish one key into the principal partition and inverse membership together.
pub(super) fn attach_compact_member<V>(
    slots:[Option<Arc<u64>>;3],principal:Arc<u64>,id:ObjectId,weight:u64,tick:u64,projections:V,
    partition:crate::resident::Partition<V>,
) -> (out:(crate::resident::Partition<V>,crate::resident::InlineMembership<u64>))
    requires vstd::std_specs::btree::btree_map_inv(&partition.entries),
        vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out.0.entries),
        out.0.entries@ == partition.entries@.insert(id,
            crate::resident::PrincipalEntry { last_access:tick,projections }),
        out.0.charged_bytes == crate::resident::saturating_bytes(partition.charged_bytes as int+weight as int),
        out.0.lru == partition.lru,
        out.1.contains(principal),
        forall|peer:Arc<u64>| #[trigger] out.1.contains(peer)
            == (crate::resident::inline_contains(slots@,peer) || peer == principal),
{
    let forward = |_owner:Arc<u64>,key:ObjectId,bytes:u64,used:u64,projection:V|
        -> (out:crate::resident::Partition<V>)
        requires key == id,
        ensures vstd::std_specs::btree::btree_map_inv(&out.entries),
            out.entries@ == partition.entries@.insert(key,
                crate::resident::PrincipalEntry { last_access:used,projections:projection }),
            out.charged_bytes == crate::resident::saturating_bytes(partition.charged_bytes as int+bytes as int),
            out.lru == partition.lru,
    {
        let mut selected = partition;
        crate::resident::charge_attachment(&mut selected,key,bytes,used,projection);
        selected
    };
    let inverse = |member:Arc<u64>| -> (out:crate::resident::InlineMembership<u64>)
        ensures forall|peer:Arc<u64>| #[trigger] out.contains(peer)
            == (crate::resident::inline_contains(slots@,peer) || peer == member),
    {
        crate::resident::insert_inline_member(slots,member,
            |old:&Arc<u64>,new:&Arc<u64>| -> (out:bool) ensures out == (*old == *new),
            { **old == **new },
        )
    };
    crate::resident::attach(principal,id,weight,tick,projections,forward,inverse)
}

/// A new finite-budget attachment charges exactly its admitted record weight.
fn admitted_attachment_records_the_selected_object(
    partition:&mut crate::resident::Partition<u64>,
    id:ObjectId, weight:u64, tick:u64, limit:u64,
) -> (out:bool)
    requires vstd::std_specs::btree::btree_map_inv(&old(partition).entries),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures if out {
        final(partition).charged_bytes as int == old(partition).charged_bytes as int + weight as int &&
        final(partition).charged_bytes <= limit &&
        final(partition).entries@ == old(partition).entries@.insert(id,crate::resident::PrincipalEntry {last_access:tick,projections:0u64}) &&
        final(partition).lru == old(partition).lru
    } else {
        old(partition).charged_bytes as int + weight as int > limit && *final(partition) == *old(partition)
    },
{
    if !crate::resident::fits_charge(partition.charged_bytes,weight,Some(limit)) {
        return false;
    }
    crate::resident::charge_attachment(partition,id,weight,tick,0u64);
    true
}

/// Every global recency row must refer to the current record and tick.
spec fn indexed_recency<M>(
    recency:Set<(u64,ObjectId)>,objects:Map<ObjectId,crate::resident::CachedObject<M>>,
) -> bool {
    forall|row:(u64,ObjectId)| #[trigger] recency.contains(row) ==>
        objects.contains_key(row.1) && objects[row.1].last_access == row.0
}

/// Apply the global budget loop to measured post-removal charges.
fn evict_until_attachment_fits<M,Measure>(
    recency:&mut std::collections::BTreeSet<(u64,ObjectId)>,
    objects:&mut std::collections::BTreeMap<ObjectId,crate::resident::CachedObject<M>>,
    protected:ObjectId,catalog:Ghost<Map<ObjectId,ObjectRecord>>,weight:u64,limit:Option<u64>,
    measure:Measure,
) -> (out:bool)
    where Measure:Fn(&std::collections::BTreeMap<ObjectId,crate::resident::CachedObject<M>>)->u64,
    requires vstd::std_specs::btree::btree_set_inv(old(recency)),
        vstd::std_specs::btree::btree_map_inv(old(objects)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        indexed_recency(old(recency)@,old(objects)@),
        crate::resident::agrees_with(old(objects)@,catalog@),
        forall|map:&std::collections::BTreeMap<ObjectId,crate::resident::CachedObject<M>>| #[trigger] measure.requires((map,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(objects)),
        vstd::std_specs::btree::btree_set_inv(final(recency)),
        indexed_recency(final(recency)@,final(objects)@),
        final(objects)@.get(protected) == old(objects)@.get(protected),
        final(objects)@.submap_of(old(objects)@),
        crate::resident::agrees_with(final(objects)@,catalog@),
        exists|map:&std::collections::BTreeMap<ObjectId,crate::resident::CachedObject<M>>,charged:u64|
            *map == *final(objects) && #[trigger] measure.ensures((map,),charged)
            && (out == (limit.is_none() || charged as int+weight as int <= limit.unwrap())),
        !out ==> forall|row:(u64,ObjectId)| #[trigger] final(recency)@.contains(row) ==> row.1 == protected,
{
    let ghost original = objects@;
    loop
        invariant vstd::std_specs::btree::btree_map_inv(objects),
            vstd::std_specs::btree::btree_set_inv(recency),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
            original == old(objects)@,objects@.submap_of(original),
            indexed_recency(recency@,objects@),objects@.get(protected) == original.get(protected),
            crate::resident::agrees_with(objects@,catalog@),
            forall|map:&std::collections::BTreeMap<ObjectId,crate::resident::CachedObject<M>>| #[trigger] measure.requires((map,)),
        decreases objects.len(),
    {
        let charged = measure(objects);
        assert(measure.ensures((&*objects,),charged));
        if crate::resident::fits_charge(charged,weight,limit) { return true; }
        let Some(id) = crate::resident::unprotected_victim(recency,Some(protected)) else {return false;};
        let ghost before = objects@;
        let ghost prior = recency@;
        proof {
            let tick = choose|tick:u64| #[trigger] prior.contains((tick,id));
            assert(before.contains_key(id));
            assert(tick == before[id].last_access);
        }
        let _ = crate::resident::remove_with_recency(objects,recency,id);
        assert(indexed_recency(recency@,objects@)) by {
            assert forall|row:(u64,ObjectId)| #[trigger] recency@.contains(row)
                implies objects@.contains_key(row.1) && objects@[row.1].last_access == row.0 by {
                assert(prior.contains(row));
                if row.1 == id {
                    assert(row == (before[id].last_access,id));
                }
            }
        };
        proof {
            crate::resident::preserve_surviving_contents(before,objects@,catalog@);
            assert(objects@.submap_of(original));
        }
    }
}

/// One removed physical row and its released associations cannot increase capacity use.
fn capacity_after_eviction(
    records:u64,association_bytes:u64,associations:u64,projection_bytes:u64,projection_entries:u64,
    record_weight:u64,association_weight:u64,associated_projection_weight:u64,removed_projections:u64,
) -> (out:u64)
    ensures out <= crate::resident::saturating_bytes(records as int+association_bytes as int+projection_bytes as int),
        record_weight <= records && association_weight <= association_bytes
            && associated_projection_weight <= projection_bytes ==>
            out == crate::resident::saturating_bytes(records as int+association_bytes as int+projection_bytes as int
                -record_weight as int-association_weight as int-associated_projection_weight as int),
{
    let (association_after,_,projection_after,_) = crate::resident::release_association(
        association_bytes,associations,projection_bytes,projection_entries,
        association_weight,associated_projection_weight,removed_projections,
    );
    let records_after = records.saturating_sub(record_weight);
    crate::resident::resident_bytes(records_after,association_after,projection_after)
}

/// A new attachment must fit both live charges after the respective evictions.
fn attachment_fits_both_charges(
    resident_bytes:u64, association_bytes:u64, global_limit:u64,
    principal_bytes:u64, record_bytes:u64, principal_limit:u64,
) -> (out:bool)
    ensures out == (resident_bytes as int + association_bytes as int <= global_limit &&
        principal_bytes as int + record_bytes as int <= principal_limit),
{
    crate::resident::fits_charge(resident_bytes,association_bytes,Some(global_limit)) &&
        crate::resident::fits_charge(principal_bytes,record_bytes,Some(principal_limit))
}

/// Compose the already attached resident-cache route with the durable owned reply.
pub(crate) fn attached_cache_read_preserves_record(
    owner:u64,requester:u64,stored:ObjectId,request:ObjectId,record:Arc<ObjectRecord>,
    observed:u8,recovery:Result<(),u8>,tick:u64,projection:u64,
) -> (out:Result<Option<ObjectRecord>,u8>)
    requires vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
    ensures match observed {
        crate::read_admission::LIFECYCLE_CLOSED => out == Err(255u8),
        _ => if observed != crate::read_admission::LIFECYCLE_USABLE && recovery is Err {
            out == Err(recovery.unwrap_err())
        } else if requester == owner && request == stored {
            out matches Ok(Some(owned)) && owned.same_contents(&*record)
        } else { out == Ok(None) },
    },
{
    let probe = |p:&u64,id:ObjectId| -> (result:Option<Arc<ObjectRecord>>)
        ensures result == if *p == owner && id == stored {Some(record)} else {None},
    {
        resident_lookup(owner,*p,stored,id,record,tick,projection)
    };
    cached_owned_record(requester,request,observed,recovery,probe,
        Ghost(|p:u64,id:ObjectId| if p == owner && id == stored {Some(record)} else {None}),
    )
}

pub(crate) open spec fn cached_bytes(result:Option<Option<Vec<u8>>>) -> Option<Option<Seq<u8>>> {
    match result { Some(Some(v)) => Some(Some(v@)), Some(None) => Some(None), None => None }
}

/// A replacement in an arbitrary sampled table preserves every other byte key.
fn update_row(rows:&mut std::collections::BTreeMap<Vec<u8>,crate::hot_lookup::CachedValue>,
    key:Vec<u8>,value:crate::hot_lookup::CachedValue,request:&Vec<u8>) -> (out:Option<Option<Vec<u8>>>)
    requires vstd::std_specs::btree::btree_map_inv(old(rows)),vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures cached_bytes(out) == if request@ == key@ {Some(value.bytes_view())}
        else {old(rows).deep_view().get(request@)},
{
    crate::hot_lookup::store_row(rows,key,value);
    match crate::hot_lookup::row(rows,request) {
        Some(v) => Some(v.to_vec()),
        None => None,
    }
}

/// The runtime point-cache may return a cached absence. An unavailable sample,
/// missing owner, stale root or different composite key must remain a miss.
pub(crate) fn hot_point(owner:u64,requester:u64,recorded:Option<crate::RootState>,published:Option<crate::RootState>,
    before:bool,after:bool,namespace:&[u8],logical:&[u8],stored:&[u8],value:&crate::hot_lookup::CachedValue)
    -> (out:Option<Option<Vec<u8>>>)
    requires vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures cached_bytes(out) == if before && after && owner == requester && recorded == published &&
        stored@ == namespace@ + seq![0u8] + logical@ {Some(value.bytes_view())} else {None},
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut owners = std::collections::BTreeMap::new();
    owners.insert(owner,recorded);
    let mut rows = std::collections::BTreeMap::new();
    let mut stored_key = Vec::with_capacity(stored.len());
    stored_key.extend_from_slice(stored);
    assert(stored_key@ =~= stored@);
    proof {
        vstd::std_specs::btree::lemma_btree_map_deepview_dom(rows);
        assert(rows@.dom() =~= Set::<Vec<u8>>::empty());
        assert(rows.deep_view().dom() =~= Set::<Seq<u8>>::empty());
        assert(rows.deep_view() =~= Map::<Seq<u8>,Option<Seq<u8>>>::empty());
    }
    let copy = crate::hot_lookup::CachedValue::clone(value);
    assert(copy == *value);
    crate::hot_lookup::store_row(&mut rows,stored_key,copy);
    assert(rows.deep_view().get(stored@) == Some(value.bytes_view()));
    assert(rows.deep_view().dom() =~= set![stored@]);
    let select = |p:&u64| -> (r:Option<crate::ready_root::ReadyKvRoot>)
        ensures r matches Some(sample) && sample.sampled() == (if *p == owner {published} else {None}),
        {Some(crate::ready_root::ReadyKvRoot::new(if *p == owner {published} else {None}))};
    let sample = |p:&u64| -> (out:Option<Option<crate::RootState>>)
        ensures out == if before && after {Some(if *p == owner {published} else {None})} else {None},
    {
        Some(crate::ready_root::ReadyKvRoot::sample_ready(p,
            || -> (ready:bool) ensures ready == before {before},select,
            || -> (ready:bool) ensures ready == after {after})?.get())
    };
    let address = crate::encoding::composite(namespace,logical);
    let read = |p:&u64,root:Option<crate::RootState>,address:&Vec<u8>| -> (out:Option<Option<Vec<u8>>>)
        ensures cached_bytes(out) == if *p == owner && recorded == root && address@ == stored@ {
            Some(value.bytes_view()) } else {None},
    {
        crate::hot_lookup::lookup(&owners,p,root,address,
            |sample:&Option<crate::RootState>,wanted:Option<crate::RootState>,key:&Vec<u8>| -> (r:Option<Option<Vec<u8>>>)
                ensures cached_bytes(r) == if *sample == wanted && key@ == stored@ {Some(value.bytes_view())} else {None},
            {
                crate::hot_lookup::at_root(*sample,wanted,key,|k:&Vec<u8>| -> (v:Option<Option<Vec<u8>>>)
                    ensures cached_bytes(v) == if k@ == stored@ {Some(value.bytes_view())} else {None},
                    {match crate::hot_lookup::row(&rows,k) {Some(v) => Some(v.to_vec()),None => None}})
            })
    };
    match crate::hot_lookup::plan_point(requester,address,sample,read) {
        crate::hot_lookup::PointReadPlan::Cached(value) => Some(value),
        crate::hot_lookup::PointReadPlan::Blocking(subject,key) => {
            assert(subject == requester);
            assert(key@ == namespace@ + seq![0u8] + logical@);
            None
        },
    }
}

/// Combine both lifecycle observations with the lookup used by the live
/// ArcSwap reader. A successful nonempty sample observes the selected slot.
fn published_sample<P:Ord,S,F:Fn(&S)->crate::RootState>(snapshot:Option<&std::collections::BTreeMap<P,S>>,owner:&P,
    before:bool,after:bool,observe:F) -> (out:Option<crate::ready_root::ReadyKvRoot>)
    requires snapshot matches Some(slots) ==> vstd::std_specs::btree::btree_map_inv(slots),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|s:&S| #[trigger] observe.requires((s,)),
    ensures out.is_some() == (before && after && snapshot.is_some()),
        out matches Some(sample) ==> sample.sampled().is_some() == snapshot.unwrap()@.contains_key(*owner) &&
            (sample.sampled() matches Some(root) ==> observe.ensures((&snapshot.unwrap()@[*owner],),root)),
{
    let load = |p:&P| -> (r:Option<crate::ready_root::ReadyKvRoot>)
        ensures r.is_some() == snapshot.is_some(), r matches Some(sample) ==> sample.sampled().is_some() == snapshot.unwrap()@.contains_key(*p) &&
            (sample.sampled() matches Some(root) ==> observe.ensures((&snapshot.unwrap()@[*p],),root)),
    {
        let slots = snapshot?;
        Some(crate::ready_root::ReadyKvRoot::new(crate::root_transition::sample(slots,p,|slot:&S| -> (root:crate::RootState)
            ensures observe.ensures((slot,),root), {observe(slot)})))
    };
    crate::ready_root::ReadyKvRoot::sample_ready(owner,
        || -> (ok:bool) ensures ok == before, {before},load,
        || -> (ok:bool) ensures ok == after, {after})
}

/// A slot token denotes an allocation; the native comparison uses Arc::ptr_eq.
fn extended_slots<P:Ord>(slots:&std::collections::BTreeMap<P,u64>,candidate:std::collections::BTreeMap<P,u64>,
    owner:&P,key:P,fresh:u64) -> (out:Option<std::collections::BTreeMap<P,u64>>)
    requires vstd::std_specs::btree::btree_map_inv(slots),vstd::std_specs::btree::btree_map_inv(&candidate),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
    ensures out.is_some() == (key == *owner && !slots@.contains_key(*owner) && candidate@ == slots@),
        out matches Some(table) ==> table@ == slots@.insert(*owner,fresh),
{
    let same = |a:&u64,b:&u64| -> (ok:bool) ensures ok == (*a == *b), {*a == *b};
    let result = crate::journal_closure::extend(slots,candidate,owner,key,fresh,same);
    proof {
        if let Some(table) = &result {
            assert(candidate@ =~= slots@);
            assert(table@ =~= slots@.insert(*owner,fresh));
        }
    }
    result
}

/// Follow an unpublished candidate through the installation callback and
/// the first reader of that snapshot, before any in-place slot update.
pub(crate) fn installed_sample<P:Ord,S,F:Fn(&S)->crate::RootState+Copy>(roots:&std::collections::BTreeMap<P,crate::RootState>,
    slots:std::collections::BTreeMap<P,S>,owner:&P,read:F,value:Ghost<spec_fn(S)->crate::RootState>)
    -> (out:Result<Option<crate::RootState>,()>)
    requires vstd::std_specs::btree::btree_map_inv(roots),vstd::std_specs::btree::btree_map_inv(&slots),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|s:&S| #[trigger] read.requires((s,)),
        forall|s:&S,r:crate::RootState| #[trigger] read.ensures((s,),r) ==> r == (value@)(*s),
    ensures match out {
        Ok(sample) => slots@.dom() == roots@.dom() && sample == roots@.get(*owner) &&
            forall|p:P| #[trigger] roots@.contains_key(p) ==> (value@)(slots@[p]) == roots@[p],
        Err(()) => slots@.dom()!=roots@.dom() || exists|p:P| roots@.contains_key(p) && slots@.contains_key(p) &&
            #[trigger] (value@)(slots@[p])!=roots@[p],
    },
{
    let write = |candidate:std::collections::BTreeMap<P,S>| -> (selected:std::collections::BTreeMap<P,S>)
        ensures selected == candidate, {candidate};
    let Some(selected) = crate::journal_closure::install(roots,slots,read,write) else {return Err(());};
    let sample = published_sample(Some(&selected),owner,true,true,read).unwrap().get();
    Ok(sample)
}

/// Recover no row from another root, even when a limit discards multiple FIFO entries.
fn trim_point<F>(previous:Arc<crate::hot_snapshot::OwnerSnapshot>,wanted:Option<crate::RootState>,
    take:F,limit:usize,key:&Vec<u8>) -> (out:Option<Option<Vec<u8>>>)
    where F:FnOnce(Arc<crate::hot_snapshot::OwnerSnapshot>)->crate::hot_snapshot::OwnerSnapshot,
    requires vstd::std_specs::btree::btree_map_inv(&previous.entries),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        previous.root == wanted ==> take.requires((previous,)),
        forall|s:crate::hot_snapshot::OwnerSnapshot| #[trigger] take.ensures((previous,),s) ==> s.same_image(&previous),
    ensures out.is_some() ==> previous.root == wanted &&
        cached_bytes(out) == previous.entries.deep_view().get(key@),
        previous.root == wanted && previous.resident_bytes <= limit ==>
            cached_bytes(out) == previous.entries.deep_view().get(key@),
{
    let mut next = crate::hot_snapshot::OwnerSnapshot::for_root(previous,wanted,take);
    assert(next.root == wanted);
    let ghost before = next;
    next.trim(|s:&crate::hot_snapshot::OwnerSnapshot| -> (over:bool)
        ensures over == (s.resident_bytes > limit), {s.resident_bytes > limit});
    assert(next.root == wanted && next.resident_bytes <= before.resident_bytes);
    assert(next.insertion_order@.len() == 0 || next.resident_bytes <= limit);
    match crate::hot_lookup::row(&next.entries,key) {
        Some(v) => Some(v.to_vec()),
        None => None,
    }
}

/// Even an arbitrary FIFO head can discard only its named byte key after replacement.
fn replace_then_pop(snapshot:&mut crate::hot_snapshot::OwnerSnapshot,
    key:&Vec<u8>,value:crate::hot_lookup::CachedValue,request:&Vec<u8>)
    -> (out:Option<Option<Vec<u8>>>)
    requires vstd::std_specs::btree::btree_map_inv(&old(snapshot).entries),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures final(snapshot).root == old(snapshot).root,
        cached_bytes(out) == if old(snapshot).insertion_order@.len() > 0 && old(snapshot).insertion_order@[0]@ == request@ {None}
            else if request@ == key@ {Some(value.bytes_view())} else {old(snapshot).entries.deep_view().get(request@)},
{
    let charge = crate::hot_snapshot::OwnerSnapshot::entry_bytes(key,&value);
    assert(charge as int == crate::hot_snapshot::OwnerSnapshot::charge(key@,value.bytes_view()));
    let ghost prior = snapshot.entries.deep_view();
    let duplicate = snapshot.replace_row(key,value,charge);
    assert(duplicate == prior.contains_key(key@));
    let ghost next_charge = vstd::math::min(usize::MAX as int,charge as int +
        if duplicate {vstd::math::max(0,old(snapshot).resident_bytes as int -
            crate::hot_snapshot::OwnerSnapshot::charge(key@,prior[key@]))} else {old(snapshot).resident_bytes as int});
    assert(snapshot.resident_bytes as int == next_charge);
    let ghost table = snapshot.entries.deep_view();
    let removed = snapshot.remove_oldest();
    assert(removed == (old(snapshot).insertion_order@.len() > 0));
    if removed {
        let ghost head = old(snapshot).insertion_order@[0]@;
        assert(snapshot.insertion_order@ == old(snapshot).insertion_order@.skip(1));
        assert(snapshot.resident_bytes as int == if table.contains_key(head) {
            vstd::math::max(0,next_charge-crate::hot_snapshot::OwnerSnapshot::charge(head,table[head]))
        } else {next_charge});
    } else {assert(snapshot.resident_bytes as int == next_charge);}
    match crate::hot_lookup::row(&snapshot.entries,request) {
        Some(v) => Some(v.to_vec()),
        None => None,
    }
}

fn fill_point<C>(owner:u64,namespace:&[u8],logical:&[u8],
    sample:Result<Option<crate::RootState>,u64>,value:Result<Option<Vec<u8>>,u64>,cache:C)
    -> (out:Result<Option<Vec<u8>>,u64>)
    where C:FnOnce(&u64,Vec<u8>,Option<crate::RootState>,&Option<Vec<u8>>),
    requires forall|k:Vec<u8>| #[trigger] k@ == namespace@ + seq![0u8] + logical@ ==>
        (sample matches Ok(root) && value matches Ok(v) ==> cache.requires((&owner,k,root,&v))),
    ensures match (sample,value) {
        (Err(e),_) | (Ok(_),Err(e)) => out == Err(e),
        (Ok(root),Ok(value)) => out == Ok(value) && exists|k:Vec<u8>| k@ == namespace@ + seq![0u8] + logical@ &&
            #[trigger] cache.ensures((&owner,k,root,&value),()),
    },
{
    let address = crate::encoding::composite(namespace,logical);
    let read = crate::hot_lookup::PointRead::load(owner,address,
        |p:u64,k:&Vec<u8>| -> (r:Result<(Option<crate::RootState>,Option<Vec<u8>>),u64>)
            requires p == owner && k@ == namespace@ + seq![0u8] + logical@,
            ensures r == match (sample,value) {
                (Err(e),_) | (Ok(_),Err(e)) => Err(e),
                (Ok(root),Ok(value)) => Ok((root,value)),
            },
        {
            crate::hot_lookup::read_captured_point(
                p,k.as_slice(),
                |subject:u64| -> (out:Result<(u64,Option<crate::RootState>),u64>)
                    ensures out == match sample {
                        Ok(root) => Ok((subject,root)),
                        Err(error) => Err(error),
                    },
                { match sample { Ok(root) => Ok((subject,root)), Err(error) => Err(error) } },
                |captured:&(u64,Option<crate::RootState>)| -> (root:Option<crate::RootState>)
                    ensures root == captured.1, { captured.1 },
                |captured:&(u64,Option<crate::RootState>),key:&[u8]|
                    -> (out:Result<Option<Vec<u8>>,u64>)
                    requires captured.0 == owner && key@ == namespace@ + seq![0u8] + logical@,
                    ensures out == value,
                { value },
            )
        })?;
    let value = read.retain(cache);
    assert(cache.ensures((&owner,address,sample.unwrap(),&value),()));
    Ok(value)
}
/// The concrete projection-key update preserves peer keys, and the same key
/// subsequently retrieves the full inserted entry.
fn replace_and_read_projection<V:Copy>(
    table: &mut std::collections::BTreeMap<u64,V>, key:u64, value:V,
) -> (out:Option<V>)
    requires vstd::std_specs::btree::btree_map_inv(old(table)),
    ensures vstd::std_specs::btree::btree_map_inv(final(table)),
        final(table)@ == old(table)@.insert(key,value), out == Some(value),
{
    let _ = crate::resident::replace_projection(table,key,value);
    crate::resident::projection_at(table,&key).copied()
}

/// Retire the selected partition row and apply its measured global debit.
pub(super) fn evicted_projection_table(
    partition:&mut crate::resident::Partition<(u64,u64)>,id:ObjectId,record:u64,
    counters:(u64,u64,u64,u64),association:u64,
) -> (out:(u64,u64,u64,u64))
    requires vstd::std_specs::btree::btree_map_inv(&old(partition).entries),
        vstd::std_specs::btree::btree_set_inv(&old(partition).lru),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures vstd::std_specs::btree::btree_map_inv(&final(partition).entries),
        vstd::std_specs::btree::btree_set_inv(&final(partition).lru),
        !final(partition).entries@.contains_key(id),
        final(partition).entries@ == old(partition).entries@.remove(id),
        match old(partition).entries@.get(id) {
            None => out == counters && final(partition).lru == old(partition).lru
                && final(partition).charged_bytes == old(partition).charged_bytes,
            Some(entry) => {
                let (bytes,count) = entry.projections;
                &&& out.0 == crate::resident::saturating_bytes(counters.0 as int-association as int)
                &&& out.1 == crate::resident::saturating_bytes(counters.1 as int-1)
                &&& out.2 == crate::resident::saturating_bytes(counters.2 as int-bytes as int)
                &&& out.3 == crate::resident::saturating_bytes(counters.3 as int-count as int)
                &&& !final(partition).lru@.contains((entry.last_access,id))
                &&& final(partition).charged_bytes ==
                    crate::resident::saturating_bytes(old(partition).charged_bytes as int-record as int-bytes as int)
            },
        },
{
    let Some((bytes,count)) = crate::resident::release_attachment(partition,id,record,
        |charge:&(u64,u64)| -> (out:(u64,u64)) ensures out == *charge, { *charge },
    ) else {return counters;};
    crate::resident::release_association(counters.0,counters.1,counters.2,counters.3,association,bytes,count)
}

pub(super) type ReleasePartition = crate::resident::Partition<(u64,u64)>;
pub(super) type ReleaseCounters = (u64,u64,u64,u64);
pub(super) type ReleaseState = (std::collections::BTreeMap<u64,ReleasePartition>,ReleaseCounters);

pub(super) open spec fn valid_release_state(state:&ReleaseState) -> bool {
    &&& vstd::std_specs::btree::btree_map_inv(&state.0)
    &&& forall|owner:u64| #[trigger] state.0@.contains_key(owner) ==>
        vstd::std_specs::btree::btree_map_inv(&state.0@[owner].entries)
        && vstd::std_specs::btree::btree_set_inv(&state.0@[owner].lru)
}

spec fn releases_owner(before:Map<u64,ReleasePartition>,after:Map<u64,ReleasePartition>,
    owner:u64,id:ObjectId) -> bool {
    &&& after.dom().subset_of(before.dom())
    &&& !after.contains_key(owner) || !after[owner].entries@.contains_key(id)
    &&& forall|peer:u64| #[trigger] before.contains_key(peer) && peer != owner ==>
        after.contains_key(peer) && after[peer] == before[peer]
    &&& forall|p:u64| #[trigger] after.contains_key(p) ==>
        after[p].entries@.submap_of(before[p].entries@)
}

fn release_one_owner(
    state:ReleaseState,owner:&u64,id:ObjectId,record:u64,association:u64,
) -> (out:ReleaseState)
    requires valid_release_state(&state),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures valid_release_state(&out),
        releases_owner(state.0@,out.0@,*owner,id),
        out.1.0 <= state.1.0 && out.1.1 <= state.1.1 && out.1.2 <= state.1.2 && out.1.3 <= state.1.3,
{
    let (mut partitions,counters) = state;
    let ghost original = partitions@;
    let Some(mut removed) = partitions.remove(owner) else {
        return (partitions,counters);
    };
    let after = evicted_projection_table(&mut removed,id,record,counters,association);
    if !removed.entries.is_empty() {
        partitions.insert(*owner,removed);
    }
    assert forall|p:u64| #[trigger] partitions@.contains_key(p) implies
        partitions@[p].entries@.submap_of(original[p].entries@) by {
        if p == *owner {
            assert(partitions@[p].entries@ == original[p].entries@.remove(id));
        } else {
            assert(partitions@[p] == original[p]);
        }
    }
    (partitions,after)
}

proof fn shared_release_trace<'a,F>(
    state:ReleaseState,keys:Seq<&'a Arc<u64>>,trace:Seq<ReleaseState>,release:F,
    id:ObjectId,n:nat,
)
    where F:Fn(ReleaseState,&u64)->ReleaseState,
    requires valid_release_state(&state),trace.len() == keys.len()+1,trace[0] == state,
        n <= keys.len(),
        forall|i:int| 0 <= i < keys.len() ==> #[trigger] release.ensures((trace[i],&**keys[i]),trace[i+1]),
        forall|s:ReleaseState,p:&u64,t:ReleaseState| valid_release_state(&s)
            && #[trigger] release.ensures((s,p),t) ==> valid_release_state(&t)
                && releases_owner(s.0@,t.0@,*p,id)
                && t.1.0 <= s.1.0 && t.1.1 <= s.1.1 && t.1.2 <= s.1.2 && t.1.3 <= s.1.3,
    ensures valid_release_state(&trace[n as int]),
        forall|p:u64| #[trigger] trace[n as int].0@.contains_key(p) ==>
            trace[n as int].0@[p].entries@.contains_key(id) ==> state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id),
        trace[n as int].1.0 <= state.1.0 && trace[n as int].1.1 <= state.1.1
            && trace[n as int].1.2 <= state.1.2 && trace[n as int].1.3 <= state.1.3,
        forall|j:int| 0 <= j < n ==> {
            let owner = **#[trigger] keys[j];
            !trace[n as int].0@.contains_key(owner) || !trace[n as int].0@[owner].entries@.contains_key(id)
        },
    decreases n,
{
    if n > 0 {
        let prior = n as int-1;
        shared_release_trace(state,keys,trace,release,id,prior as nat);
        let owner = **keys[prior];
        assert(0 <= prior < keys.len());
        assert(prior+1 == n as int);
        assert(release.ensures((trace[prior],&**keys[prior]),trace[n as int]));
        assert forall|p:u64| #[trigger] trace[n as int].0@.contains_key(p)
            && trace[n as int].0@[p].entries@.contains_key(id) implies
            state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id) by {
            assert(p != owner);
            assert(trace[prior].0@.contains_key(p));
            assert(trace[prior].0@[p] == trace[n as int].0@[p]);
        }
        assert forall|j:int| 0 <= j < n implies {
            let p = **#[trigger] keys[j];
            !trace[n as int].0@.contains_key(p) || !trace[n as int].0@[p].entries@.contains_key(id)
        } by {
            if j < prior {
                let peer = **keys[j];
                if peer != owner && trace[n as int].0@.contains_key(peer) {
                    assert(trace[prior].0@.contains_key(peer));
                    assert(trace[n as int].0@[peer] == trace[prior].0@[peer]);
                }
            }
        }
    }
}

/// Checked shared-membership eviction clears the forward row of every inverse member.
pub(super) fn release_shared_partitions(
    members:&std::collections::BTreeSet<Arc<u64>>,state:ReleaseState,
    id:ObjectId,record:u64,association:u64,
) -> (out:ReleaseState)
    requires vstd::std_specs::btree::btree_set_inv(members),vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),
        valid_release_state(&state),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures valid_release_state(&out),
        forall|p:u64| #[trigger] out.0@.contains_key(p) ==>
            out.0@[p].entries@.contains_key(id) ==> state.0@.contains_key(p) && state.0@[p].entries@.contains_key(id),
        forall|member:Arc<u64>| #[trigger] members@.contains(member) ==>
            !out.0@.contains_key(*member) || !out.0@[*member].entries@.contains_key(id),
        out.1.0 <= state.1.0 && out.1.1 <= state.1.1 && out.1.2 <= state.1.2 && out.1.3 <= state.1.3,
{
    let release = |s:ReleaseState,owner:&u64| -> (out:ReleaseState)
        requires valid_release_state(&s),
        ensures valid_release_state(&out)
            && releases_owner(s.0@,out.0@,*owner,id)
            && out.1.0 <= s.1.0 && out.1.1 <= s.1.1 && out.1.2 <= s.1.2 && out.1.3 <= s.1.3,
    {
        release_one_owner(s,owner,id,record,association)
    };
    let out = crate::resident::release_shared_members(members,state,release,Ghost(|s:ReleaseState| valid_release_state(&s)));
    proof {
        let (keys,trace) = choose|keys:Seq<&Arc<u64>>,trace:Seq<ReleaseState>| #![trigger keys.len(),trace.len()]
            keys.unref().to_set() == members@ && keys.no_duplicates()
            && trace.len() == keys.len()+1 && trace[0] == state && trace.last() == out
            && (forall|i:int| 0 <= i < keys.len() ==>
                #[trigger] release.ensures((trace[i],&**keys[i]),trace[i+1]));
        shared_release_trace(state,keys,trace,release,id,keys.len());
        assert forall|member:Arc<u64>| #[trigger] members@.contains(member) implies
            !out.0@.contains_key(*member) || !out.0@[*member].entries@.contains_key(id) by {
            keys.unref().to_set_ensures();
            let j = choose|j:int| 0 <= j < keys.len() && *#[trigger] keys[j] == member;
        }
    }
    out
}

proof fn inline_release_trace<F>(
    state:ReleaseState,slots:Seq<Option<Arc<u64>>>,trace:Seq<ReleaseState>,release:F,
    id:ObjectId,n:nat,
)
    where F:Fn(ReleaseState,&u64)->ReleaseState,
    requires valid_release_state(&state),trace.len() == slots.len()+1,trace[0] == state,
        n <= slots.len(),
        forall|i:int| 0 <= i < slots.len() ==> match #[trigger] slots[i] {
            Some(member) => exists|key:&u64| *key == *member &&
                #[trigger] release.ensures((trace[i],key),trace[i+1]),
            None => trace[i+1] == trace[i],
        },
        forall|s:ReleaseState,p:&u64,t:ReleaseState| valid_release_state(&s)
            && #[trigger] release.ensures((s,p),t) ==> valid_release_state(&t)
                && releases_owner(s.0@,t.0@,*p,id)
                && t.1.0 <= s.1.0 && t.1.1 <= s.1.1 && t.1.2 <= s.1.2 && t.1.3 <= s.1.3,
    ensures valid_release_state(&trace[n as int]),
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
                assert(releases_owner(trace[prior].0@,trace[n as int].0@,*key,id));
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
fn release_inline_partitions(
    members:&[Option<Arc<u64>>;3],state:ReleaseState,id:ObjectId,record:u64,association:u64,
) -> (out:ReleaseState)
    requires valid_release_state(&state),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures valid_release_state(&out),
        forall|i:int| 0 <= i < 3 ==> match #[trigger] members@[i] {
            Some(owner) => !out.0@.contains_key(*owner) || !out.0@[*owner].entries@.contains_key(id),
            None => true,
        },
        out.1.0 <= state.1.0 && out.1.1 <= state.1.1 && out.1.2 <= state.1.2 && out.1.3 <= state.1.3,
{
    let release = |s:ReleaseState,owner:&u64| -> (out:ReleaseState)
        requires valid_release_state(&s),
        ensures valid_release_state(&out)
            && releases_owner(s.0@,out.0@,*owner,id)
            && out.1.0 <= s.1.0 && out.1.1 <= s.1.1 && out.1.2 <= s.1.2 && out.1.3 <= s.1.3,
    {
        release_one_owner(s,owner,id,record,association)
    };
    let out = crate::resident::release_inline_members(members,state,release,Ghost(|s:ReleaseState| valid_release_state(&s)));
    proof {
        let trace = choose|trace:Seq<ReleaseState>| #[trigger] trace.len() == 4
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

/// A reopened durable engine cannot select a pre-restart projection.
pub(crate) fn cold_projection_table(owner:&u64,id:ObjectId) -> (out:Option<u64>)
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures out.is_none(),
{
    let partitions = crate::resident::empty_partitions::<u64,u64>();
    crate::resident::projections(&partitions,owner,id).copied()
}

}
