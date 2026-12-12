//! Execute the neighbor walk over the same captured sources used for audit range reads.
use super::*;
use crate::hosted_neighbor_lookup::{captured_history, captured_neighbor, captured_successor};
use crate::neighbor_lookup::{OffsetPosition, OffsetStepError};
use std::sync::Arc;

verus! {
/// Establish the captured-source relation through actual checked object reads.
fn indexed_neighbor<P:Copy,D,M,H,I>(
    root:OffsetPosition<P>,target:u64,version:ObjectFormatVersion,bounds:(u32,u32),
    fanout:usize,owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>)
    -> (out:Result<chunk_range::LoadedChunk,crate::record_source::Error<chunk_range::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
    ensures out.is_ok() ==> ({
        let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
        exists|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
            #[trigger] captured_history(*owner,root,target,version,source,out->Ok_0,nodes,records)
    }),
{
    let source = Ghost(|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
        staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
            current_pending@.dom().union(current_index@.dom()),generation,current,
            index@,reader.file.image(),format.scheme,digest@));
    let read = |p:&u64,id:ObjectId| -> (out:Result<Option<Arc<ObjectRecord>>,crate::record_source::Error<chunk_range::Error>>)
        ensures out matches Ok(Some(record)) ==> (source@)(*p,id,*record),
    {
        if *p != *owner {
            return Err(crate::record_source::Error::Source(chunk_range::Error::Outside));
        }
        let result = captured_object(id,p,generation,current,staged,warm,lifecycle,recovery,
            pending,index,current_pending,current_index,reader,format,hash,identify,digest)?;
        match result {
            Some(record) => {
                let shared = crate::record_source::shared(&record);
                proof {
                    let ghost shared_record = *shared;
                    copy_captured_record(id,shared_record,record,staged@,warm,*p,pending_records(pending@),
                        current_pending@.dom().union(current_index@.dom()),(generation,current),
                        index@,reader.file.image(),format.scheme,digest@);
                }
                Ok(Some(shared))
            },
            None => Ok(None),
        }
    };
    captured_neighbor(owner,root,target,version,bounds,fanout,read,
        |id:ObjectId| crate::record_source::Error::Missing(id),
        |_:ObjectId,_:OffsetStepError| crate::record_source::Error::Source(chunk_range::Error::Outside),
        source)
}

/// Use the concrete captured walk to verify a fresh right edge.
fn indexed_successor<P:Copy,Edge,D,M,H,I>(
    root:OffsetPosition<P>,offset:u64,version:ObjectFormatVersion,profile:(u32,u32,u32,u64),
    edge:Edge,known:bool,left:&[u8],fanout:usize,owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>)

    -> (out:Result<Option<Edge>,crate::record_source::Error<chunk_range::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
        256 <= profile.1 <= 4_194_304, profile.0 <= usize::MAX, profile.2 <= usize::MAX,
    ensures known ==> out == Ok(None),
        out matches Ok(Some(verified)) ==> verified == edge && ({
            let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
            exists|right:chunk_range::LoadedChunk,nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
                #[trigger] captured_history(*owner,root,offset,version,source,right,nodes,records)
                && crate::chunk_boundary::checked_boundary(left@,
                    right.bytes@.take(if right.bytes@.len() < 2 { right.bytes@.len() as int } else { 2 }),
                    false,profile,true)
        }),
{
    let source = Ghost(|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@));
    let proof_root:Ghost<OffsetPosition<P>> = Ghost(root);
    let load = |target:u64| -> (out:Result<chunk_range::LoadedChunk,crate::record_source::Error<chunk_range::Error>>)
        ensures out.is_ok() ==> exists|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
            #[trigger] captured_history(*owner,root,target,version,source@,out->Ok_0,nodes,records),
    {
        indexed_neighbor(root,target,version,(profile.0,profile.2),fanout,owner,generation,current,
            staged,warm,lifecycle,recovery,pending,index,current_pending,current_index,reader,format,
            hash,identify,digest)
    };
    captured_successor(*owner,proof_root,version,offset,edge,known,left,profile,load,
        crate::record_source::Error::Source(chunk_range::Error::Outside),source)
}
}
