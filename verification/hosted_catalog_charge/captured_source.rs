//! Preserve the selected catalog record through the captured live read routes.
use super::scoped_trace;
use crate::{ArenaLocation, ObjectFormatVersion, ObjectId, ObjectRecord,
    catalog_leaf_reference as catalog, catalog_summary::{CatalogRoot, CatalogValidation},
    overlay_object, read_admission};
use read_admission::Attempt;
use std::{collections::BTreeMap, sync::Arc};
use vstd::{prelude::*, laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq}, std_specs::btree::btree_map_inv};

verus! {

/// Use one scoped cache, pending WAL and certified arena provider for the full walk.
fn validate_captured_catalog<D,A,Decode,Profile,P>(
    root:CatalogRoot,owner:&u64,version:ObjectFormatVersion,file_version:ObjectFormatVersion,
    lifecycle:u8,recovery:Result<(),u8>,
    warm:&Option<(u64,ObjectId,Arc<ObjectRecord>)>,
    pending:&BTreeMap<ObjectId,overlay_object::Object<Arc<ObjectRecord>,ArenaLocation,D>>,
    index:&BTreeMap<ObjectId,ArenaLocation>, current_pending:&BTreeMap<ObjectId,u64>,
    current_index:&BTreeMap<ObjectId,ArenaLocation>, generations:(u64,u64),
    arena:A,records:&BTreeMap<ObjectId,ObjectRecord>,decode:Decode,profile:Profile,
) -> (out:Result<CatalogValidation,catalog::ValidationError<catalog::VisitError<u8>>>)
    where A:Fn(&u64,ObjectId)->Result<Option<ObjectRecord>,u8> + Copy,
        Decode:for<'a> Fn(&'a [u8])->Option<&'a str> + Copy,
        Profile:Fn(u32,u32,u32,u64)->Result<P,u8> + Copy,
    requires btree_map_inv(records), btree_map_inv(pending), btree_map_inv(index),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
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
    ensures out matches Ok(validation) ==> validation.root == Some(root.object)
        && validation.summary == root.summary
        && scoped_trace::retained_catalog_trace(root,records@,version,file_version),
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
    let required = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)
        ensures out matches Ok(row) ==> scoped_trace::retained_record(records@,id,row),
    {
        catalog::required_record(owner,id,fetch,|_| 253u8)
    };
    scoped_trace::validate_scoped_catalog(root,required,decode,profile,version,file_version,Ghost(records@))
}

}
