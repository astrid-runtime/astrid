//! Preserve the selected catalog record through the captured live read routes.
use crate::{ArenaLocation, ObjectId, ObjectRecord, overlay_object, read_admission};
use read_admission::Attempt;
use std::{collections::{BTreeMap, BTreeSet}, sync::Arc};
use vstd::{prelude::*, laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq}, std_specs::btree::{btree_map_inv, btree_set_inv}};

verus! {

/// Use the scoped cache and pending-WAL attempt before the certified arena fallback.
fn enter_captured_catalog_branch<D,A>(
    stack:&mut Vec<super::CatalogVisit<super::BranchChildren>>, seen:&mut BTreeSet<ObjectId>,
    owner:&u64, version:crate::ObjectFormatVersion, lifecycle:u8, recovery:Result<(),u8>,
    warm:&Option<(u64,ObjectId,Arc<ObjectRecord>)>,
    pending:&BTreeMap<ObjectId,overlay_object::Object<Arc<ObjectRecord>,ArenaLocation,D>>,
    index:&BTreeMap<ObjectId,ArenaLocation>, current_pending:&BTreeMap<ObjectId,u64>,
    current_index:&BTreeMap<ObjectId,ArenaLocation>, generations:(u64,u64),
    arena:A, records:&BTreeMap<ObjectId,ObjectRecord>,
) -> (out:bool)
    where A:Fn(&u64,ObjectId)->Result<Option<ObjectRecord>,u8> + Copy,
    requires old(stack)@.len() > 0, old(stack)@.last() is Enter,
        btree_set_inv(old(seen)), btree_map_inv(records), btree_map_inv(pending), btree_map_inv(index),
        btree_map_inv(current_pending), btree_map_inv(current_index),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Arc<u64>>(), obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<(u64,ObjectId)>(), obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
        match warm {
            Some((p,id,row)) => p == owner ==> records@.contains_key(*id) && row.same_contents(&records@[*id]),
            None => true,
        },
        forall|id:ObjectId| #[trigger] pending@.contains_key(id) ==>
            records@.contains_key(id) && pending@[id].record.same_contents(&records@[id]),
        forall|id:ObjectId| #[trigger] arena.requires((owner,id)),
        forall|id:ObjectId,row:ObjectRecord| #[trigger] arena.ensures((owner,id),Ok(Some(row))) ==>
            records@.contains_key(id) && row.same_contents(&records@[id]),
    ensures btree_set_inv(final(seen)),
        out ==> super::retained_branch_visit(old(stack)@,final(stack)@,records@,version),
{
    let probe = |_:(),p:&u64,key:ObjectId| -> (out:Result<((),Option<ObjectRecord>),u8>)
        requires p == owner,
        ensures out matches Ok(((),Some(row))) ==> records@.contains_key(key) && row.same_contents(&records@[key]),
    {
        if let Some((cache_owner,cache_key,cached)) = warm {
            let selected = crate::hosted_batch_slots::attached_cache_read_preserves_record(
                *cache_owner,*p,*cache_key,key,Arc::clone(cached),lifecycle,recovery,0,0,
            )?;
            if let Some(row) = &selected {
                proof {
                    assert(*cache_owner == *owner && *cache_key == key);
                    super::preserve_record_contents(row,&*cached,&records@[key]);
                }
            }
            Ok(((),selected))
        } else if lifecycle == read_admission::LIFECYCLE_CLOSED {
            Err(255u8)
        } else {
            if lifecycle != read_admission::LIFECYCLE_USABLE { recovery?; }
            Ok(((),None))
        }
    };
    let read = |_:(),p:&u64,key:ObjectId| -> (out:Result<((),Attempt<ObjectRecord>),u8>)
        requires p == owner,
        ensures out matches Ok(((),Attempt::Found(row))) ==>
            records@.contains_key(key) && row.same_contents(&records@[key]),
    {
        if pending.contains_key(&key) {
            let attempt = crate::hosted_batch_slots::pending_attempt_preserves_owned_record(
                p,key,generations.0,generations.1,pending,index,current_pending,current_index,
            )?;
            match attempt {
                Attempt::Found((_,_,row)) => {
                    proof { super::preserve_record_contents(&row,&*pending@[key].record,&records@[key]); }
                    Ok(((),Attempt::Found(row)))
                },
                Attempt::Missing => Ok(((),Attempt::Missing)),
                // A captured state cannot supply a newer snapshot after this refusal.
                Attempt::Retry => Err(254u8),
            }
        } else {
            let row = arena(p,key)?;
            Ok(((),match row {Some(record) => Attempt::Found(record), None => Attempt::Missing}))
        }
    };
    let fetch = |principal:&u64,id:ObjectId| -> (out:Result<Option<ObjectRecord>,u8>)
        requires principal == owner,
        ensures out matches Ok(Some(row)) ==> records@.contains_key(id) && row.same_contents(&records@[id]),
    {
        if !records.contains_key(&id) { return Ok(None); }
        read_admission::read_until_current(principal,id,(),probe,read)
    };
    super::enter_recorded_catalog_branch(stack,seen,owner,fetch,version,253u8,Ghost(records@))
}

}
