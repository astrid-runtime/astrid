//! Preserve the selected catalog record through the captured live read routes.
use super::scoped_trace;
use crate::{ArenaLocation, ObjectFormatVersion, ObjectId, ObjectRecord,
    catalog_leaf_reference as catalog, catalog_summary::{CatalogRoot, CatalogValidation},
    hosted_recovered_roots::{self, Loaded}, indexed_frame, overlay_object, positional_read,
    read_admission};
use read_admission::Attempt;
use std::{collections::BTreeMap, sync::Arc};
use vstd::{prelude::*, laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq}, std_specs::btree::btree_map_inv};

verus! {

/// Use one scoped cache, pending WAL and certified arena provider for the full walk.
/// The witness retries an initial stale generation against the supplied current view.
fn validate_captured_catalog<D,M,H,I,Decode,Profile,P>(
    root:CatalogRoot,owner:&u64,version:ObjectFormatVersion,file_version:ObjectFormatVersion,
    lifecycle:u8,recovery:Result<(),u8>,
    warm:&Option<(u64,ObjectId,Arc<ObjectRecord>)>,
    pending:&BTreeMap<ObjectId,overlay_object::Object<Arc<ObjectRecord>,ArenaLocation,D>>,
    fresh_pending:&BTreeMap<ObjectId,overlay_object::Object<Arc<ObjectRecord>,ArenaLocation,D>>,
    index:&BTreeMap<ObjectId,ArenaLocation>, current_pending:&BTreeMap<ObjectId,u64>,
    current_index:&BTreeMap<ObjectId,ArenaLocation>, generations:(u64,u64),
    recovered:&Loaded<u64>,reader:&read_admission::Reader<M>,format:indexed_frame::Format,
    hash:H,identify:I,decode:Decode,profile:Profile,
) -> (out:Result<CatalogValidation,catalog::ValidationError<catalog::VisitError<u8>>>)
    where M:positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32] + Copy,
        I:Fn(&ObjectRecord)->[u8;32] + Copy,
        Decode:for<'a> Fn(&'a [u8])->Option<&'a str> + Copy,
        Profile:Fn(u32,u32,u32,u64)->Result<P,u8> + Copy,
    requires hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(pending), btree_map_inv(fresh_pending), btree_map_inv(index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|row:&ObjectRecord| #[trigger] identify.requires((row,)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
        btree_map_inv(current_pending), btree_map_inv(current_index),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Arc<u64>>(), obeys_cmp_concrete_eq::<Arc<u64>>(),
        obeys_cmp::<(u64,ObjectId)>(), obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
        match warm {
            Some((p,id,row)) => p == owner ==> recovered.records@.contains_key(*id) && row.same_contents(&recovered.records@[*id]),
            None => true,
        },
        forall|id:ObjectId| #[trigger] pending@.contains_key(id) ==>
            recovered.records@.contains_key(id) && pending@[id].record.same_contents(&recovered.records@[id]),
        forall|id:ObjectId| #[trigger] fresh_pending@.contains_key(id) ==>
            recovered.records@.contains_key(id) && fresh_pending@[id].record.same_contents(&recovered.records@[id]),
    ensures out matches Ok(validation) ==> validation.root == Some(root.object)
        && validation.summary == root.summary
        && scoped_trace::retained_catalog_trace(root,recovered.records@,version,file_version),
{
    let records = &recovered.records;
    let probe = |fresh:bool,p:&u64,key:ObjectId| -> (out:Result<(bool,Option<ObjectRecord>),u8>)
        requires p == owner,
        ensures out matches Ok((next,selected)) ==> next == fresh
            && (selected matches Some(row) ==> records@.contains_key(key) && row.same_contents(&records@[key])),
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
            Ok((fresh,selected))
        } else if lifecycle == read_admission::LIFECYCLE_CLOSED {
            Err(255u8)
        } else {
            if lifecycle != read_admission::LIFECYCLE_USABLE { recovery?; }
            Ok((fresh,None))
        }
    };
    let initial = generations;
    let read = |fresh:bool,p:&u64,key:ObjectId| -> (out:Result<(bool,Attempt<ObjectRecord>),u8>)
        requires p == owner, records@.contains_key(key),
        ensures out matches Ok((next,Attempt::Retry)) ==> !fresh && next,
            out matches Ok((next,Attempt::Found(row))) ==>
            records@.contains_key(key) && row.same_contents(&records@[key])
            && next == fresh && (fresh || initial.0 == initial.1)
            && (current_index@.contains_key(key) || current_pending@.contains_key(key))
            && (!(if fresh {fresh_pending@.contains_key(key)} else {pending@.contains_key(key)})
                ==> (if fresh {initial.1} else {initial.0}) == reader.generation),
    {
        let generations = (if fresh {initial.1} else {initial.0},initial.1);
        let selected_pending = if fresh {fresh_pending} else {pending};
        if selected_pending.contains_key(&key) {
            let attempt = crate::hosted_batch_slots::pending_attempt_preserves_owned_record(
                p,key,generations.0,generations.1,selected_pending,index,current_pending,current_index,
            )?;
            match attempt {
                Attempt::Found((_,_,row)) => {
                    proof {
                        if fresh { assert(fresh_pending@.contains_key(key)); }
                        else { assert(pending@.contains_key(key)); }
                        super::preserve_record_contents(&row,&*selected_pending@[key].record,&records@[key]);
                    }
                    Ok((fresh,Attempt::Found(row)))
                },
                Attempt::Missing => Ok((fresh,Attempt::Missing)),
                Attempt::Retry if !fresh => Ok((true,Attempt::Retry)),
                Attempt::Retry => Err(254u8),
            }
        } else {
            proof {
                assert(recovered.known@.contains(key));
                assert(index@.contains_key(key));
            }
            let Ok(attempt) = hosted_recovered_roots::capture_retained_snapshot(
                recovered,reader,index,p,key,generations.0,generations.1,format,hash,identify,
            ) else { return Err(252u8); };
            match attempt {
                Attempt::Found(shared) => {
                    let kept = read_admission::retain_indexed(
                        p,key,generations,shared,current_index,current_pending,
                        |_:&u64,_:ObjectId,record:Arc<ObjectRecord>| -> (out:Arc<ObjectRecord>)
                            ensures out == record,
                        { record },
                    );
                    let Some(kept) = kept else {
                        return if fresh { Err(254u8) } else { Ok((true,Attempt::Retry)) };
                    };
                    let row = kept.owned_record();
                    proof { super::preserve_record_contents(&row,&*kept,&records@[key]); }
                    Ok((fresh,Attempt::Found(row)))
                },
                Attempt::Missing => Ok((fresh,Attempt::Missing)),
                Attempt::Retry if !fresh => Ok((true,Attempt::Retry)),
                Attempt::Retry => Err(254u8),
            }
        }
    };
    let fetch = |principal:&u64,id:ObjectId| -> (out:Result<Option<ObjectRecord>,u8>)
        requires principal == owner,
        ensures out matches Ok(Some(row)) ==> records@.contains_key(id) && row.same_contents(&records@[id]),
    {
        if !records.contains_key(&id) { return Ok(None); }
        read_admission::read_until_current(principal,id,false,probe,read)
    };
    let required = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)
        ensures out matches Ok(row) ==> scoped_trace::retained_record(records@,id,row),
    {
        catalog::required_record(owner,id,fetch,|_| 253u8)
    };
    scoped_trace::validate_scoped_catalog(root,required,decode,profile,version,file_version,Ghost(records@))
}

}
