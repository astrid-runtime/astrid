//! Execute the neighbor walk over the same captured sources used for audit range reads.
use super::*;
use super::projection::{bind_captured_checkpoint_slot,bind_checkpoint_wire,captured_checkpoint_slot,checkpoint_wire_body};
use crate::hosted_neighbor_lookup::{captured_history, captured_neighbor, append_observed_range, range_state, overlap, ObservedRange, captured_boundary, checked_neighbor, interior_edge, observe_range, publish_observed_window};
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

pub(super) open spec fn selected_path_edge(path:Seq<chunk_range::TreeStep>,successor:bool,edge:(ObjectId,u16)) -> bool {
    exists|at:int| 0 <= at < path.len() && chunk_range::has_neighbor(#[trigger] path[at],successor)
        && edge.0 == path[at].tree
        && edge.1 == (if successor {path[at].child_index} else {(path[at].child_index-1) as u16})
        && (forall|i:int| at < i < path.len() ==> !chunk_range::has_neighbor(#[trigger] path[i],successor))
}

/// Use the concrete captured walk to verify a fresh boundary edge.
fn indexed_boundary<P:Copy,D,M,H,I,Known>(
    root:OffsetPosition<P>,offset:u64,version:ObjectFormatVersion,profile:(u32,u32,u32,u64),
    path:&[chunk_range::TreeStep],known:Known,successor:bool,retained:&[u8],fanout:usize,owner:&u64,generation:u64,current:u64,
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

    -> (out:Result<Option<(ObjectId,u16)>,crate::record_source::Error<chunk_range::Error>>)
    where M:crate::positional_read::Media, Known:FnOnce(ObjectId,u16)->bool,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires forall|tree:ObjectId,slot:u16| #[trigger] known.requires((tree,slot)),
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
    ensures out == Ok(None) ==> exists|tree:ObjectId,slot:u16|
        #[trigger] known.ensures((tree,slot),true) && selected_path_edge(path@,successor,(tree,slot)),
        out matches Ok(Some(verified)) ==> known.ensures((verified.0,verified.1),false) &&
            selected_path_edge(path@,successor,verified) && ({
            let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
            exists|right:chunk_range::LoadedChunk,nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
                #[trigger] captured_history(*owner,root,offset,version,source,right,nodes,records)
                && checked_neighbor(successor,retained@,right,profile)
        }),
{
    let Some(edge) = chunk_range::neighbor_edge(path,successor) else {
        return Err(crate::record_source::Error::Source(chunk_range::Error::Outside));
    };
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
    let cached = known(edge.0,edge.1);
    let out = captured_boundary(*owner,proof_root,version,offset,edge,cached,successor,retained,profile,load,
        crate::record_source::Error::Source(chunk_range::Error::Outside),source)?;
    if cached { return Ok(None); }
    let Some(verified) = out else {
        return Err(crate::record_source::Error::Source(chunk_range::Error::Outside));
    };
    assert(selected_path_edge(path@,successor,verified));
    Ok(Some(verified))
}

pub(super) open spec fn observed_edge<P>(
    owner:u64,root:OffsetPosition<P>,version:ObjectFormatVersion,offset:u64,
    path:Seq<chunk_range::TreeStep>,successor:bool,retained:Seq<u8>,
    profile:(u32,u32,u32,u64),source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    (exists|edge:(ObjectId,u16)| #[trigger] selected_path_edge(path,successor,edge))
    && (exists|neighbor:chunk_range::LoadedChunk,nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
        #[trigger] captured_history(owner,root,offset,version,source,neighbor,nodes,records)
        && checked_neighbor(successor,retained,neighbor,profile))
}

pub(super) open spec fn root_observed_edge<P>(
    owner:u64,object:ObjectId,shape:child_range::RangeShape<P>,version:ObjectFormatVersion,
    offset:u64,path:Seq<chunk_range::TreeStep>,successor:bool,retained:Seq<u8>,
    profile:(u32,u32,u32,u64),source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
    exists|root:OffsetPosition<P>| root.object == object && root.shape == shape && root.base == 0
        && root.path@.len() == 0
        && #[trigger] observed_edge(owner,root,version,offset,path,successor,retained,profile,source)
}


pub(super) open spec fn captured_window<P>(
    owner:u64,object:ObjectId,shape:child_range::RangeShape<P>,version:ObjectFormatVersion,
    profile:(u32,u32,u32,u64),chunks:Seq<chunk_range::LoadedChunk>,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
        let first = chunks[0];
        let last = chunks.last();
        let prefix = first.bytes@.take(if first.bytes@.len() < 2 { first.bytes@.len() as int } else { 2 });
        let end = last.start as int + last.bytes@.len();
        &&& chunks.len() > 0
        &&& (forall|i:int| 0 < i < chunks.len() ==> #[trigger] interior_edge(chunks[i-1],chunks[i],profile))
        &&& end <= u64::MAX
        &&& (first.start > 0 ==> root_observed_edge(owner,object,shape,version,(first.start - 1) as u64,
            first.path@,false,prefix,profile,source))
        &&& (if end < shape.logical_bytes {
            root_observed_edge(owner,object,shape,version,end as u64,last.path@,true,last.bytes@,profile,source)
        } else if shape.chunk_count > 1 {
            crate::chunk_boundary::checked_boundary(last.bytes@,Seq::empty(),true,profile,true)
        } else { true })
}

/// Publish a validated range whose exterior edges are checked against captured storage.
fn publish_indexed_window<P:Copy,D,M,H,I>(
    output:&chunk_range::RangeOutput<'_>,expected:usize,chunks:&[chunk_range::LoadedChunk],
    object:ObjectId,shape:child_range::RangeShape<P>,
    version:ObjectFormatVersion,profile:(u32,u32,u32,u64),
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
    -> (out:Result<(),crate::record_source::Error<chunk_range::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
    ensures out == Ok(()) ==> ({
        let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
        expected == output.snapshot().written() &&
            captured_window(*owner,object,shape,version,profile,chunks@,source)
    }),
{
    let source = Ghost(|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
        staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
            current_pending@.dom().union(current_index@.dom()),generation,current,
            index@,reader.file.image(),format.scheme,digest@));
    let verify = |offset:u64,retained:&Vec<u8>,path:&Vec<chunk_range::TreeStep>,successor:bool|
        -> (result:Result<(),crate::record_source::Error<chunk_range::Error>>)
        ensures result == Ok(()) ==> root_observed_edge(*owner,object,shape,version,offset,path@,successor,retained@,profile,source@),
    {
        let root = OffsetPosition { object,shape,base:0,path:Vec::new() };
        let ghost observed_root = root;
        let known = |_:ObjectId,_:u16| -> (cached:bool) ensures !cached, { false };
        let out = indexed_boundary(root,offset,version,profile,path,known,successor,retained,
            fanout,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,
            current_pending,current_index,reader,format,hash,identify,digest)?;
        proof {
            if out.is_none() {
                let (tree,slot) = choose|tree:ObjectId,slot:u16|
                    #[trigger] known.ensures((tree,slot),true) && selected_path_edge(path@,successor,(tree,slot));
                assert(known.ensures((tree,slot),true));
            }
        }
        assert(out.is_some());
        let ghost edge = out.unwrap();
        assert(selected_path_edge(path@,successor,edge));
        assert(observed_edge(*owner,observed_root,version,offset,path@,successor,retained@,profile,source@));
        assert(root_observed_edge(*owner,object,shape,version,offset,path@,successor,retained@,profile,source@));
        Ok(())
    };
    let left = |offset:u64,bytes:&Vec<u8>,path:&Vec<chunk_range::TreeStep>|
        -> (result:Result<(),crate::record_source::Error<chunk_range::Error>>)
        ensures result == Ok(()) ==> root_observed_edge(*owner,object,shape,version,offset,path@,false,bytes@,profile,source@),
    { verify(offset,bytes,path,false) };
    let right = |offset:u64,bytes:&Vec<u8>,path:&Vec<chunk_range::TreeStep>|
        -> (result:Result<(),crate::record_source::Error<chunk_range::Error>>)
        ensures result == Ok(()) ==> root_observed_edge(*owner,object,shape,version,offset,path@,true,bytes@,profile,source@),
    { verify(offset,bytes,path,true) };
    let (first,last) = match observe_range(chunks,profile) {
        Ok(observed) => observed,
        Err(error) => return Err(crate::record_source::Error::Source(error)),
    };
    let ghost observed_first = first;
    let ghost observed_last = last;
    let out = publish_observed_window(output,expected,first,last,shape.logical_bytes,shape.chunk_count,profile,
        left,right,|| crate::record_source::Error::Source(chunk_range::Error::Overflow),
        || crate::record_source::Error::Source(chunk_range::Error::Outside));
    proof {
        if out == Ok(()) {
            if observed_first.start > 0 {
                assert(left.ensures(((observed_first.start - 1) as u64,&observed_first.prefix,&observed_first.path),Ok(())));
            }
            let end = observed_last.start as int + observed_last.bytes@.len();
            if end < shape.logical_bytes {
                assert(right.ensures((end as u64,&observed_last.bytes,&observed_last.path),Ok(())));
            }
        }
    }
    out
}

/// Reconstruct bytes and observations through the captured source for the root and every child.
fn reconstruct_captured_range<P:Copy,D,M,H,I>(
    object:ObjectId,shape:child_range::RangeShape<P>,version:ObjectFormatVersion,
    bounds:(u32,u32),capacity:u64,range:(u64,u64),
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
    -> (out:Result<ObservedRange,crate::record_source::Error<chunk_range::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
        range.0 <= range.1,
    ensures out matches Ok(result) ==> result.bytes.len() == overlap(0,shape.logical_bytes,range)
        && ({
            let source = |id:ObjectId,r:ObjectRecord| staged_or_durable(id,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@);
            range_state(result,Seq::empty(),range,source)
        }),
{
    let source = Ghost(|id:ObjectId,r:ObjectRecord| staged_or_durable(id,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@));
    let read = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,crate::record_source::Error<chunk_range::Error>>)
        ensures out matches Ok(Some(record)) ==> (source@)(id,record),
    {
        captured_object(id,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,
            current_pending,current_index,reader,format,hash,identify,digest)
    };
    let batch = |ids:Vec<ObjectId>| -> (out:Result<Vec<Option<ObjectRecord>>,crate::record_source::Error<chunk_range::Error>>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len()
            && forall|i:int| 0 <= i < rows.len() && (#[trigger] rows@[i]).is_some() ==>
                (source@)(ids@[i],rows@[i].unwrap()),
    {
        let out = child_range::read_in_order(&ids,read);
        proof {
            if let Ok(rows) = &out {
                assert forall|i:int| 0 <= i < rows.len() && (#[trigger] rows@[i]).is_some() implies
                    (source@)(ids@[i],rows@[i].unwrap()) by {
                    assert(read.ensures((ids@[i],),Ok(rows@[i])));
                }
            }
        }
        out
    };
    let root = child_range::load_range_root(object,shape,Vec::new(),|id:ObjectId|
        -> (out:Result<ObjectRecord,crate::record_source::Error<chunk_range::Error>>)
        ensures out matches Ok(record) ==> (source@)(id,record),
    {
        crate::file_wire::load_member(id,read,|id:ObjectId| crate::record_source::Error::Missing(id))
    })?;
    let initial = ObservedRange {bytes:Vec::new(),leaves:Vec::new()};
    assert(range_state(initial,Seq::empty(),range,source@));
    match append_observed_range(root,initial,version,(fanout,capacity,bounds),range,batch,
        Ghost(Seq::empty()),source) {
        Ok(result) => Ok(result),
        Err(error) => Err(crate::record_source::Error::Source(error)),
    }
}

/// Publish only the buffer reconstructed alongside the validated chunk observations.
fn read_validated_capture<P:Copy,D,M,H,I>(
    object:ObjectId,shape:child_range::RangeShape<P>,version:ObjectFormatVersion,
    profile:(u32,u32,u32,u64),capacity:u64,range:(u64,u64),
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
    -> (out:Result<ObservedRange,crate::record_source::Error<chunk_range::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
        0 <= range.0 < range.1 <= shape.logical_bytes,
    ensures out matches Ok(result) ==> ({
        let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
        let record = |k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@);
        &&& result.bytes.len() == range.1 - range.0
        &&& range_state(result,Seq::empty(),range,record)
        &&& captured_window(*owner,object,shape,version,profile,result.leaves@,source)
    }),
{
    let mut result = reconstruct_captured_range(object,shape,version,(profile.0,profile.2),capacity,range,
        fanout,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,current_pending,
        current_index,reader,format,hash,identify,digest)?;
    let Ok(expected) = usize::try_from(range.1 - range.0) else {
        return Err(crate::record_source::Error::Source(chunk_range::Error::Overflow));
    };
    let output = chunk_range::RangeOutput::Buffer(&mut result.bytes);
    publish_indexed_window(&output,expected,&result.leaves,object,shape,version,profile,
        fanout,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,current_pending,
        current_index,reader,format,hash,identify,digest)?;
    Ok(result)
}

spec fn validated_spill_bytes(
    owner:u64,wrapper:&ObjectRecord,length:u64,maximum:u32,version:ObjectFormatVersion,bytes:Seq<u8>,
    record:spec_fn(ObjectId,ObjectRecord)->bool,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
        exists|file:ObjectId,descriptor:ObjectRecord,root:ObjectId,data:ObservedRange,h:crate::file_wire::Header,
            shape:child_range::RangeShape<()>|
            #![trigger record(file,descriptor),
                captured_window(owner,root,shape,version,(h.minimum,h.average,h.maximum,h.seed),data.leaves@,source)]
            crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
            && record(file,descriptor)
            && crate::file_wire::file_record(descriptor,version)
            && h.wire() == descriptor.contents().2 && h.logical == length
            && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
            && descriptor.contents().3.len() == 1
            && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,root,crate::ReferenceKind::Owns)
            && shape.logical_bytes == length && shape.chunk_count == h.chunks && shape.ends_file
            && data.bytes.len() == length && range_state(data,Seq::empty(),(0u64,length),record)
            && captured_window(owner,root,shape,version,(h.minimum,h.average,h.maximum,h.seed),data.leaves@,source)
            && data.bytes@ == bytes
}

/// Decode exactly the validated full read of the audit spill's owned content.
fn decode_validated_capture<D,M,H,I,Decode,Intent>(
    wrapper:&ObjectRecord,length:u64,maximum:u32,version:ObjectFormatVersion,decode:Decode,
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
    -> (out:Result<Intent,u8>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
        Decode:FnOnce(&Vec<u8>)->Result<Intent,u8>,
    requires
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
        length > 0,
        forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
    ensures out matches Ok(intent) ==> ({
        let record = |k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@);
        let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
        exists|raw:Vec<u8>| #[trigger] decode.ensures((&raw,),Ok(intent))
            && validated_spill_bytes(*owner,wrapper,length,maximum,version,raw@,record,source)
    }),
{
    let record = Ghost(|k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
        pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
        generation,current,index@,reader.file.image(),format.scheme,digest@));
    let load = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,u8>)
        ensures out matches Ok(Some(r)) ==> (record@)(id,r),
    {
        match captured_object(id,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,
            current_pending,current_index,reader,format,hash,identify,digest) {
            Ok(row) => Ok(row),
            Err(_) => Err(1u8),
        }
    };
    let accept_profile = |min:u32,avg:u32,max:u32,seed:u64|
        -> (out:Result<(u32,u32,u32,u64),u8>)
        ensures out.is_ok() == crate::file_wire::kv_profile_fields(min,avg,max,seed),
            out matches Ok(profile) ==> profile == (min,avg,max,seed) &&
                256 <= avg <= 4_194_304 && min <= usize::MAX && max <= usize::MAX,
    {
        if crate::file_wire::is_kv_profile(min,avg,max,seed) { Ok((min,avg,max,seed)) } else { Err(2u8) }
    };
    let (file,descriptor,root,_root_record,chunks,profile) =
        crate::hosted_audit_replay::spill_root::load_spill_root(
            wrapper,length,maximum,version,load,accept_profile,2u8)?;
    let (depth,capacity) = child_range::canonical_tiers(chunks);
    let shape = child_range::RangeShape {
        logical_bytes:length,chunk_count:chunks,tree_depth:depth,profile:(),ends_file:true,
    };
    let data = match read_validated_capture(root,shape,version,profile,capacity,(0,length),
        fanout,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,current_pending,
        current_index,reader,format,hash,identify,digest) {
        Ok(data) => data,
        Err(_) => return Err(3u8),
    };
    let out = decode(&data.bytes);
    proof {
        if let Ok(intent) = &out {
            assert(load.ensures((file,),Ok(Some(descriptor))));
            let h = choose|h:crate::file_wire::Header| #[trigger] h.wire() == descriptor.contents().2
                && h.logical == length && h.chunks == chunks
                && accept_profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(profile));
            assert(crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed));
            assert(profile == (h.minimum,h.average,h.maximum,h.seed));
            assert(decode.ensures((&data.bytes,),Ok(*intent)));
            let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
            assert(range_state(data,Seq::empty(),(0u64,length),record@));
            assert(captured_window(*owner,root,shape,version,profile,data.leaves@,source));
            assert(validated_spill_bytes(*owner,wrapper,length,maximum,version,data.bytes@,record@,source));
        }
    }
    out
}

spec fn captured_slot_bytes(
    owner:u64,slot:&crate::checkpoint_value::ValueSlot,plain:ObjectFormatVersion,chunked:ObjectFormatVersion,
    version:ObjectFormatVersion,maximum:u32,bytes:Seq<u8>,
    record:spec_fn(ObjectId,ObjectRecord)->bool,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
) -> bool {
        match *slot {
            crate::checkpoint_value::ValueSlot::Inline(data) => bytes == data@,
            crate::checkpoint_value::ValueSlot::Spilled{object,length} => exists|wrapper:ObjectRecord|
                #[trigger] record(object,wrapper) &&
                if wrapper.contents().1 == chunked.number() {
                    validated_spill_bytes(owner,&wrapper,length,maximum,version,bytes,record,source)
                } else {
                    crate::spill_record::valid_payload(&wrapper,plain,length) && bytes == wrapper.contents().2
                },
        }
}

/// Resolve inline, plain and chunked values at the exact selected checkpoint slot.
fn resolve_captured_slot<D,M,H,I>(
    slot:&crate::checkpoint_value::ValueSlot,plain:ObjectFormatVersion,chunked:ObjectFormatVersion,
    version:ObjectFormatVersion,maximum:u32,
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
    -> (out:Result<Vec<u8>,u8>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
    ensures out matches Ok(bytes) ==> ({
        let record = |k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@);
        let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
        captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record,source)
    }),
{
        let record = Ghost(|k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@));
        let source = Ghost(|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@));
    let load = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)
        ensures out matches Ok(wrapper) ==> (record@)(id,wrapper),
    {
        match captured_object(id,owner,generation,current,staged,warm,lifecycle,recovery,pending,index,
            current_pending,current_index,reader,format,hash,identify,digest) {
            Ok(Some(wrapper)) => Ok(wrapper),
            _ => Err(1u8),
        }
    };
    let chunk = |_:ObjectId,length:u64,wrapper:&ObjectRecord| -> (out:Result<Vec<u8>,u8>)
        ensures out matches Ok(bytes) ==> validated_spill_bytes(*owner,wrapper,length,maximum,version,bytes@,record@,source@),
    {
        if length == 0 { return Err(2u8); }
        let keep = |raw:&Vec<u8>| -> (out:Result<Vec<u8>,u8>)
            ensures out matches Ok(copy) && copy@ == raw@,
        { Ok(raw.clone()) };
        let bytes = decode_validated_capture(wrapper,length,maximum,version,keep,fanout,owner,
            generation,current,staged,warm,lifecycle,recovery,pending,index,current_pending,current_index,
            reader,format,hash,identify,digest)?;
        proof {
            let raw = choose|raw:Vec<u8>| #[trigger] keep.ensures((&raw,),Ok(bytes))
                && validated_spill_bytes(*owner,wrapper,length,maximum,version,raw@,record@,source@);
            assert(raw@ == bytes@);
        }
        Ok(bytes)
    };
    match crate::spill_record::resolve(slot,plain,chunked,load,chunk) {
        Ok(bytes) => {
            proof {
                if let crate::checkpoint_value::ValueSlot::Spilled{object,length} = *slot {
                    let wrapper = choose|wrapper:ObjectRecord| #[trigger] load.ensures((object,),Ok(wrapper)) &&
                        if wrapper.contents().1 == chunked.number() {
                            chunk.ensures((object,length,&wrapper),Ok(bytes))
                        } else {
                            crate::spill_record::valid_payload(&wrapper,plain,length) && bytes@ == wrapper.contents().2
                        };
                    assert((record@)(object,wrapper));
                }
            }
            Ok(bytes)
        },
        Err(crate::spill_record::ResolveError::Source(error)) => Err(error),
        Err(crate::spill_record::ResolveError::Invalid(_)) => Err(2u8),
    }
}

/// Decode the exact overlay or captured checkpoint value selected at the audit address.
fn decode_captured_audit_row<D,M,H,I,Validate,Decode,Intent>(
    namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
    overlay:&crate::overlay::OverlayMap,tree:Option<ObjectId>,validate:Validate,decode:Decode,
    plain:ObjectFormatVersion,chunked:ObjectFormatVersion,version:ObjectFormatVersion,maximum:u32,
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
    -> (out:Result<Option<Intent>,u8>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
        Validate:Fn(&[u8])->Result<(),u8>+Copy,
        Decode:FnOnce(&Vec<u8>)->Result<Intent,u8>,
    requires
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
    ensures ({
        let record = |k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@);
        let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
        let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
            + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
        &&& (recovered != Some(requested) ==> out == Err(4u8))
        &&& (recovered == Some(requested) && overlay.value_at(address) == Some(None) ==> out == Ok(None))
        &&& (out matches Ok(Some(intent)) ==> recovered == Some(requested)
            && crate::hosted_audit_replay::recovery_row::selected_overlay_decode(overlay,address,decode,intent)
            && (overlay.value_at(address).is_none() ==>
                exists|root:ObjectId,slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
                    #![trigger captured_checkpoint_slot(owner,root,address,Some(*slot),version,source),
                        decode.ensures((&bytes,),Ok(intent))]
                    tree == Some(root)
                    && captured_checkpoint_slot(owner,root,address,Some(*slot),version,source)
                    && captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record,source)
                    && decode.ensures((&bytes,),Ok(intent))))
    }),
{
        let record = Ghost(|k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@));
        let source = Ghost(|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@));
    let load_page = |_:(),id:ObjectId| -> (out:Result<((),crate::checkpoint_descent::Loaded),u8>)
        ensures out matches Ok(((),handle)) ==>
            exists|record:ObjectRecord| #[trigger] (source@)(*owner,id,record)
                && record.contents().1 == version.number() && record.contents().4 == 0
                && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,handle),
    {
        let record = match captured_object(id,owner,generation,current,staged,warm,lifecycle,recovery,
            pending,index,current_pending,current_index,reader,format,hash,identify,digest) {
            Ok(Some(record)) => record,
            _ => return Err(5u8),
        };
        assert((source@)(*owner,id,record));
        match crate::checkpoint_record::read(id,&record,version,validate) {
            Ok(handle) => {
                proof {
                    assert(record.contents().1 == version.number());
                    assert(record.contents().4 == 0);
                    assert(record.contents().5 == crate::ObjectClass::Metadata);
                    bind_checkpoint_wire(&record,&handle,validate);
                    assert(checkpoint_wire_body(record,handle));
                }
                Ok(((),handle))
            },
            Err(_) => Err(5u8),
        }
    };
    let resolve = |slot:&crate::checkpoint_value::ValueSlot| -> (out:Result<Vec<u8>,u8>)
        ensures out matches Ok(bytes) ==>
            captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record@,source@),
    {
        resolve_captured_slot(slot,plain,chunked,version,maximum,fanout,owner,generation,current,
            staged,warm,lifecycle,recovery,pending,index,current_pending,current_index,
            reader,format,hash,identify,digest)
    };
    let out = crate::hosted_audit_replay::recovery_row::decode_checkpoint_intent(
        namespace,key,requested,recovered,overlay,(),tree,load_page,resolve,decode,4u8,5u8);
    proof {
        let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
            + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
        if let Ok(Some(intent)) = &out {
            if recovered == Some(requested) && overlay.value_at(address).is_none() {
                let root = tree.unwrap();
                let (slot,bytes) = choose|slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
                    #[trigger] crate::checkpoint_descent::finished((),root,address,load_page,Ok(Some(*slot)))
                    && #[trigger] resolve.ensures((slot,),Ok(bytes))
                    && decode.ensures((&bytes,),Ok(*intent));
                bind_captured_checkpoint_slot(owner,root,address,Some(*slot),version,source@,load_page);
                assert(captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record@,source@));
            }
        }
    }
    out
}

spec fn captured_audit_graph(
    owner:&u64,root:crate::RootState,version:ObjectFormatVersion,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,g:crate::header_graph::Graph,head:Option<ObjectId>,
) -> bool {
    &&& source(*owner,root.commit,*g.commit)
    &&& source(*owner,g.state_id,*g.state)
    &&& crate::header_graph::structural(*g.commit,crate::ObjectKind::Commit,version)
    &&& crate::header_graph::structural(*g.state,crate::ObjectKind::PrincipalState,version)
    &&& (crate::header_graph::state_edge(*g.commit) matches Some(edge)
        && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns))
    &&& match head {
        None => crate::header_graph::kv_edge(*g.state).is_none(),
        Some(id) => crate::header_graph::kv_edge(*g.state) matches Some(edge)
            && edge.fields() == (b"kv"@,id,crate::ReferenceKind::Owns),
    }
}

spec fn replayed_component<Check>(
    owner:&u64,head:ObjectId,version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
    projection:crate::memo_projection::Projection<()>,check:Check,
) -> bool where Check:Fn(&[u8])->Option<u8> {
    exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
        #[trigger] crate::hosted_audit_replay::recovery_row::admitted_chain(owner,head,version,check,chain,end,projection,source)
}

spec fn captured_replayed_graph<Check,Empty>(
    owner:&u64,root:crate::RootState,version:ObjectFormatVersion,replay_version:ObjectFormatVersion,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,empty:Empty,
    g:crate::header_graph::Graph,projection:crate::memo_projection::Projection<()>,check:Check,
) -> bool where Check:Fn(&[u8])->Option<u8>, Empty:FnOnce()->crate::memo_projection::Projection<()> {
    (captured_audit_graph(owner,root,version,source,g,None) && empty.ensures((),projection))
    || (exists|head:ObjectId| #[trigger] captured_audit_graph(owner,root,version,source,g,Some(head))
        && replayed_component(owner,head,replay_version,source,projection,check))
}

/// Resolve the projection at the admitted owner/root before choosing the audit row.
fn decode_projection_audit_row<D,M,H,I,Validate,Check,Decode,Intent,Measure,Lookup,Value,Translate,Empty>(
    namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
    graph_version:ObjectFormatVersion,replay:(Measure,Lookup,Value,Translate),empty:Empty,validate:Validate,check:Check,decode:Decode,
    plain:ObjectFormatVersion,chunked:ObjectFormatVersion,version:ObjectFormatVersion,maximum:u32,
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
    -> (out:Result<Option<Intent>,u8>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
        Validate:Fn(&[u8])->Result<(),u8>+Copy,
        Check:Fn(&[u8])->Option<u8>+Copy,
        Decode:FnOnce(&Vec<u8>)->Result<Intent,u8>,
        Measure:FnOnce(&u64,Option<ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
        Lookup:Fn((),Option<ObjectId>,&Vec<u8>)->Result<((),Option<Vec<u8>>),u8>+Copy,
        Value:Fn((),&crate::checkpoint_value::ValueSlot)->Result<((),Vec<u8>),u8>+Copy,
        Translate:Fn(ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
        Empty:FnOnce()->crate::memo_projection::Projection<()>,
    requires empty.requires(()),
        forall|tree:Option<ObjectId>| #[trigger] replay.0.requires((owner,tree)),
        forall|tree:Option<ObjectId>,key:&Vec<u8>| #[trigger] replay.1.requires(((),tree,key)),
        forall|slot:&crate::checkpoint_value::ValueSlot| #[trigger] replay.2.requires(((),slot)),
        forall|id:ObjectId,error:crate::delta_totals::ApplyError<u8>| #[trigger] replay.3.requires((id,error)),
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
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
        forall|key:&[u8]| #[trigger] check.requires((key,)),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
    ensures ({
        let record = |k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
            pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
            generation,current,index@,reader.file.image(),format.scheme,digest@);
        let source = |p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
            staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@);
        let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
            + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
        &&& (recovered != Some(requested) ==> out == Err(4u8))
        &&& (out matches Ok(Some(intent)) ==> exists|g:crate::header_graph::Graph,
            projection:crate::memo_projection::Projection<()>|
            #[trigger] captured_replayed_graph(owner,requested,graph_version,version,source,empty,g,projection,check)
            && crate::hosted_audit_replay::recovery_row::selected_overlay_decode(&projection.overlay,address,decode,intent)
            && (projection.overlay.value_at(address).is_none() ==>
                exists|root:ObjectId,slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
                    #![trigger captured_checkpoint_slot(owner,root,address,Some(*slot),version,source),
                        decode.ensures((&bytes,),Ok(intent))]
                    projection.tree == Some(root)
                    && captured_checkpoint_slot(owner,root,address,Some(*slot),version,source)
                    && captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record,source)
                    && decode.ensures((&bytes,),Ok(intent))))
    }),
{
    if !crate::hot_lookup::same_root(recovered,Some(requested)) { return Err(4u8); }
    let source = Ghost(|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
        staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
            current_pending@.dom().union(current_index@.dom()),generation,current,
            index@,reader.file.image(),format.scheme,digest@));
    let load = |p:&u64,id:ObjectId| -> (out:Result<Arc<ObjectRecord>,u8>)
        ensures out matches Ok(record) ==> (source@)(*p,id,*record),
    {
        if *p != *owner { return Err(6u8); }
        let value = match captured_object(id,p,generation,current,staged,warm,lifecycle,recovery,pending,index,
            current_pending,current_index,reader,format,hash,identify,digest) {
            Ok(Some(record)) => record,
            _ => return Err(6u8),
        };
        let record = crate::record_source::shared(&value);
        proof {
            let ghost shared = *record;
            copy_captured_record(id,shared,value,staged@,warm,*p,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),(generation,current),
                index@,reader.file.image(),format.scheme,digest@);
        }
        Ok(record)
    };
    let graph = |p:&u64,root:crate::RootState|
        -> (out:Result<(crate::header_graph::Graph,Option<ObjectId>),u8>)
        requires p == owner,
        ensures out matches Ok((g,head)) ==> captured_audit_graph(p,root,graph_version,source@,g,head),
    {
        match crate::header_graph::read_kv(p,root,graph_version,load) {
            Ok((g,head)) => {
                assert(load.ensures((p,root.commit),Ok(g.commit)));
                assert(load.ensures((p,g.state_id),Ok(g.state)));
                Ok((g,head))
            },
            Err(_) => Err(6u8),
        }
    };
    let start = |_:&u64| ();
    let project = |p:&u64,head:ObjectId| -> (out:Result<crate::memo_projection::Projection<()>,u8>)
        requires p == owner,
        ensures out matches Ok(projection) ==> replayed_component(owner,head,version,source@,projection,check),
    {
        let result = super::projection::replay_captured_projection(head,p,version,check,load,source,
            replay.0,start,(replay.1,replay.2),replay.3);
        proof {
            if let Ok(projection) = &result {
                let (chain,end) = choose|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
                    #[trigger] crate::hosted_audit_replay::recovery_row::admitted_chain(
                        p,head,version,check,chain,end,*projection,source@);
                assert(replayed_component(owner,head,version,source@,*projection,check));
            }
        }
        result
    };
    let (g,projection) = match crate::memo_projection::read_root(owner,requested,graph,empty,project) {
        Ok(selected) => selected,
        Err(error) => return Err(error),
    };
    assert(crate::memo_projection::at_component(owner,requested,graph,empty,project,g,projection));
    proof {
        if graph.ensures((owner,requested),Ok((g,None))) && empty.ensures((),projection) {
            assert(captured_audit_graph(owner,requested,graph_version,source@,g,None));
        } else {
            let head = choose|head:ObjectId| #[trigger] graph.ensures((owner,requested),Ok((g,Some(head))))
                && #[trigger] project.ensures((owner,head),Ok(projection));
            assert(captured_audit_graph(owner,requested,graph_version,source@,g,Some(head)));
        }
        assert(captured_replayed_graph(owner,requested,graph_version,version,source@,empty,g,projection,check));
    }
    decode_captured_audit_row(namespace,key,requested,recovered,&projection.overlay,projection.tree,validate,decode,
        plain,chunked,version,maximum,fanout,owner,generation,current,staged,warm,lifecycle,recovery,
        pending,index,current_pending,current_index,reader,format,hash,identify,digest)
}
}
