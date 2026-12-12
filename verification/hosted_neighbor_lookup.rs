//! Bind the production neighbor walk to one owner and captured record source.
use crate::{ObjectFormatVersion, ObjectId, ObjectRecord, chunk_range::LoadedChunk, file_wire};
use crate::neighbor_lookup::{OffsetPosition, OffsetStep, OffsetStepError, admitted_step, native_history, read_neighbor};
use std::sync::Arc;
use vstd::prelude::*;

verus! {
pub(super) open spec fn captured_history<P>(
    owner:u64,root:OffsetPosition<P>,target:u64,version:ObjectFormatVersion,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,chunk:LoadedChunk,
    nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>,
) -> bool {
    nodes.len() > 0 && nodes[0] == root && nodes.len() == records.len()
    && (forall|i:int| 0 <= i < nodes.len() ==> #[trigger] source(owner,nodes[i].object,*records[i]))
    && (forall|i:int| 0 <= i < nodes.len()-1 ==> #[trigger]
        admitted_step(nodes[i],target,*records[i],version,Ok(OffsetStep::Next(nodes[i+1]))))
    && admitted_step(nodes.last(),target,*records.last(),version,Ok(OffsetStep::Leaf(chunk)))
}

/// Use the native member loader and dispatcher with the same addressed source at each step.
pub(super) fn captured_neighbor<P:Copy,E,Read,Missing,Reject>(
    owner:&u64,root:OffsetPosition<P>,target:u64,version:ObjectFormatVersion,
    bounds:(u32,u32),fanout:usize,read:Read,missing:Missing,reject:Reject,
    source:Ghost<spec_fn(u64,ObjectId,ObjectRecord)->bool>,
) -> (out:Result<LoadedChunk,E>)
    where Read:Fn(&u64,ObjectId)->Result<Option<Arc<ObjectRecord>>,E>+Copy,
        Missing:Fn(ObjectId)->E+Copy, Reject:Fn(ObjectId,OffsetStepError)->E,
    requires forall|id:ObjectId| #[trigger] read.requires((owner,id)),
        forall|id:ObjectId| #[trigger] missing.requires((id,)),
        forall|id:ObjectId,e:OffsetStepError| #[trigger] reject.requires((id,e)),
        forall|id:ObjectId,r:Arc<ObjectRecord>| #[trigger] read.ensures((owner,id),Ok(Some(r))) ==>
            (source@)(*owner,id,*r),
    ensures out.is_ok() ==> exists|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>| #[trigger]
        captured_history(*owner,root,target,version,source@,out->Ok_0,nodes,records),
{
    let load = |object:ObjectId| -> (out:Result<Arc<ObjectRecord>,E>)
        ensures out matches Ok(record) ==> (source@)(*owner,object,*record),
    {
        file_wire::load_member(object,
            |id:ObjectId| -> (result:Result<Option<Arc<ObjectRecord>>,E>)
                requires read.requires((owner,id)),
                ensures read.ensures((owner,id),result),
            { read(owner,id) },
            |id:ObjectId| -> (error:E)
                requires missing.requires((id,)),
                ensures missing.ensures((id,),error),
            { missing(id) },
        )
    };
    let out = read_neighbor(root,target,version,bounds,fanout,load,reject);
    proof {
        if let Ok(chunk) = &out {
            let (nodes,records) = choose|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
                #[trigger] native_history(root,target,version,load,*chunk,nodes,records);
            assert forall|i:int| 0 <= i < nodes.len() implies
                #[trigger] (source@)(*owner,nodes[i].object,*records[i]) by {
                assert(load.ensures((nodes[i].object,),Ok(records[i])));
            }
            assert(captured_history(*owner,root,target,version,source@,*chunk,nodes,records));
        }
    }
    out
}

pub(super) open spec fn checked_neighbor(
    successor:bool,retained:Seq<u8>,neighbor:LoadedChunk,profile:(u32,u32,u32,u64),
) -> bool {
    if successor {
        let bytes = neighbor.bytes@;
        crate::chunk_boundary::checked_boundary(retained,
            bytes.take(if bytes.len() < 2 { bytes.len() as int } else { 2 }),false,profile,true)
    } else {
        crate::chunk_boundary::checked_boundary(neighbor.bytes@,retained,false,profile,true)
    }
}

/// A newly verified edge witnesses the captured walk that supplied its neighbor.
pub(super) fn captured_boundary<P:Copy,Edge,E,Load>(
    owner:u64,Ghost(root):Ghost<OffsetPosition<P>>,version:ObjectFormatVersion,offset:u64,
    edge:Edge,known:bool,successor:bool,retained:&[u8],profile:(u32,u32,u32,u64),load:Load,invalid:E,
    source:Ghost<spec_fn(u64,ObjectId,ObjectRecord)->bool>,
) -> (out:Result<Option<Edge>,E>)
    where Load:FnOnce(u64)->Result<LoadedChunk,E>,
    requires 256 <= profile.1 <= 4_194_304, profile.0 <= usize::MAX, profile.2 <= usize::MAX,
        !known ==> load.requires((offset,)),
        forall|right:LoadedChunk| #[trigger] load.ensures((offset,),Ok(right)) ==>
            (exists|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
                #[trigger] captured_history(owner,root,offset,version,source@,right,nodes,records)),
    ensures known ==> out == Ok(None),
        out matches Ok(Some(verified)) ==> verified == edge && (exists|right:LoadedChunk,
            nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
            #[trigger] captured_history(owner,root,offset,version,source@,right,nodes,records)
            && checked_neighbor(successor,retained@,right,profile)),
{
    let out = if successor {
        crate::chunk_boundary::check_successor(edge,known,offset,retained,profile,load,invalid)
    } else {
        crate::chunk_boundary::check_predecessor(edge,known,offset,retained,profile,load,
            |_:ObjectId| invalid)
    };
    proof {
        if let Ok(Some(verified)) = &out {
            assert(!known && *verified == edge);
            let right = choose|right:LoadedChunk| #[trigger] load.ensures((offset,),Ok(right))
                && checked_neighbor(successor,retained@,right,profile);
            let (nodes,records) = choose|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
                #[trigger] captured_history(owner,root,offset,version,source@,right,nodes,records);
            assert(exists|right:LoadedChunk,nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>|
                #[trigger] captured_history(owner,root,offset,version,source@,right,nodes,records)
                && checked_neighbor(successor,retained@,right,profile));
        }
    }
    out
}

/// A published range delta retains both validation steps on its exact observations.
fn publish_checked_window<S,D,E,First,Last,Reject,Publish>(
    output:&crate::chunk_range::RangeOutput<'_>,expected:usize,state:S,
    first:crate::chunk_range::FirstChunk,last:LoadedChunk,
    check_first:First,check_last:Last,mismatch:Reject,publish:Publish,empty:D,
) -> (out:Result<D,E>)
    where First:FnOnce(S,crate::chunk_range::FirstChunk)->Result<S,E>+Copy,
        Last:FnOnce(S,LoadedChunk)->Result<S,E>+Copy,
        Reject:FnOnce()->E+Copy,Publish:FnOnce(S)->D,
    requires check_first.requires((state,first)),
        forall|next:S| #[trigger] check_first.ensures((state,first),Ok(next)) ==>
            check_last.requires((next,last)),
        mismatch.requires(()),
        forall|after:S| #[trigger] publish.requires((after,)),
    ensures out matches Ok(delta) ==> expected == output.snapshot().written() &&
        (exists|next:S,after:S| #![trigger check_first.ensures((state,first),Ok(next)),
            check_last.ensures((next,last),Ok(after)),publish.ensures((after,),delta)]
            check_first.ensures((state,first),Ok(next))
            && check_last.ensures((next,last),Ok(after)) && publish.ensures((after,),delta)),
{
    let ghost initial = state;
    let ghost observed_first = first;
    let ghost observed_last = last;
    let validate = |window:S| -> (result:Result<S,E>)
        requires window == initial,
        ensures result.is_ok() ==> exists|next:S| #![trigger
            check_first.ensures((initial,observed_first),Ok(next)),
            check_last.ensures((next,observed_last),result)]
            check_first.ensures((initial,observed_first),Ok(next))
            && check_last.ensures((next,observed_last),result),
    {
        crate::chunk_range::finish_window(window,Some(first),Some(last),check_first,check_last,mismatch,mismatch)
    };
    let out = crate::chunk_range::RangeOutput::publish_range(
        output,expected,Some(state),validate,mismatch,publish,empty);
    proof {
        if let Ok(delta) = &out {
            let after = choose|after:S| #![trigger validate.ensures((initial,),Ok(after)),
                    publish.ensures((after,),*delta)]
                validate.ensures((initial,),Ok(after)) && publish.ensures((after,),*delta);
            let next = choose|next:S| #![trigger check_first.ensures((initial,observed_first),Ok(next)),
                    check_last.ensures((next,observed_last),Ok(after))]
                check_first.ensures((initial,observed_first),Ok(next))
                && check_last.ensures((next,observed_last),Ok(after));
            assert(publish.ensures((after,),*delta));
        }
    }
    out
}
}
