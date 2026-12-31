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

/// Successful certified and validating publication release the same filled buffer.
fn publish_same_range_in_both_modes(
    bytes: &mut Vec<u8>, expected: usize, validate_ok: bool,
) -> (out: (Result<(),u8>,Result<(),u8>))
    ensures final(bytes)@ == old(bytes)@,
        out.0 == if old(bytes)@.len() == expected { Ok(()) } else { Err(1u8) },
        out.1 == if !validate_ok { Err(2u8) }
            else if old(bytes)@.len() == expected { Ok(()) } else { Err(1u8) },
{
    use crate::chunk_range::RangeOutput;
    let output = RangeOutput::Buffer(bytes);
    let validate = |(): ()| -> (out: Result<(),u8>)
        ensures out == if validate_ok { Ok(()) } else { Err(2u8) },
    { if validate_ok { Ok(()) } else { Err(2u8) } };
    let mismatch = || -> (error: u8) ensures error == 1u8, { 1u8 };
    let certified = RangeOutput::validate_and_complete(&output,expected,None,validate,mismatch).map(|_| ());
    let ordinary = RangeOutput::validate_and_complete(&output,expected,Some(()),validate,mismatch).map(|_| ());
    (certified,ordinary)
}

/// Start-of-file needs no predecessor; otherwise use the retained prefix at its exact offset.
fn check_first_observation<E,Check>(
    first:&crate::chunk_range::FirstChunk,check:Check,
) -> (out:Result<(),E>)
    where Check:FnOnce(u64,&Vec<u8>,&Vec<crate::chunk_range::TreeStep>)->Result<(),E>,
    requires first.start > 0 ==> check.requires(((first.start - 1) as u64,
        &first.prefix,&first.path)),
    ensures if first.start == 0 { out == Ok(()) } else {
        check.ensures(((first.start - 1) as u64,&first.prefix,&first.path),out)
    },
{
    match crate::chunk_range::left_boundary(first.start) {
        Some(offset) => check(offset,&first.prefix,&first.path),
        None => Ok(()),
    }
}

/// Use the retained last payload for either the successor check or the terminal cut.
fn check_last_observation<E,Check>(
    last:&LoadedChunk,logical_bytes:u64,chunks:u64,profile:(u32,u32,u32,u64),
    check:Check,overflow:E,invalid:E,
) -> (out:Result<(),E>)
    where Check:FnOnce(u64,&Vec<u8>,&Vec<crate::chunk_range::TreeStep>)->Result<(),E>,
    requires 256 <= profile.1 <= 4_194_304, profile.0 <= usize::MAX, profile.2 <= usize::MAX,
        last.start as int + last.bytes@.len() < logical_bytes ==>
            check.requires(((last.start as int + last.bytes@.len()) as u64,
                &last.bytes,&last.path)),
    ensures ({
        let end = last.start as int + last.bytes@.len();
        if end > u64::MAX { out == Err(overflow) }
        else if end < logical_bytes {
            check.ensures((end as u64,&last.bytes,&last.path),out)
        } else if chunks <= 1 { out == Ok(()) }
        else {
            crate::chunk_boundary::checked_boundary(last.bytes@,Seq::empty(),true,profile,out.is_ok())
                && (out.is_err() ==> out == Err(invalid))
        }
    }),
{
    let end = last.end().ok_or(overflow)?;
    match crate::chunk_boundary::check_right_boundary(end,logical_bytes,chunks,&last.bytes,profile,invalid)? {
        Some(offset) => check(offset,&last.bytes,&last.path),
        None => Ok(()),
    }
}

/// Tie range publication to the exact offsets, paths, and bytes given to both checks.
pub(super) fn publish_observed_window<E,Left,Right,Overflow:Fn()->E+Copy,Invalid:Fn()->E+Copy>(
    output:&crate::chunk_range::RangeOutput<'_>,expected:usize,
    first:crate::chunk_range::FirstChunk,last:LoadedChunk,
    logical_bytes:u64,chunks:u64,profile:(u32,u32,u32,u64),
    left:Left,right:Right,overflow:Overflow,invalid:Invalid,
) -> (out:Result<(),E>)
    where Left:FnOnce(u64,&Vec<u8>,&Vec<crate::chunk_range::TreeStep>)->Result<(),E>+Copy,
        Right:FnOnce(u64,&Vec<u8>,&Vec<crate::chunk_range::TreeStep>)->Result<(),E>+Copy,
    requires 256 <= profile.1 <= 4_194_304, profile.0 <= usize::MAX, profile.2 <= usize::MAX,
        overflow.requires(()),invalid.requires(()),
        forall|offset:u64,bytes:&Vec<u8>,path:&Vec<crate::chunk_range::TreeStep>|
            #[trigger] left.requires((offset,bytes,path)),
        forall|offset:u64,bytes:&Vec<u8>,path:&Vec<crate::chunk_range::TreeStep>|
            #[trigger] right.requires((offset,bytes,path)),
    ensures out == Ok(()) ==> expected == output.snapshot().written()
        && (first.start > 0 ==> left.ensures(((first.start - 1) as u64,&first.prefix,&first.path),Ok(())))
        && ({
            let end = last.start as int + last.bytes@.len();
            end <= u64::MAX
            && (if end < logical_bytes {
                right.ensures((end as u64,&last.bytes,&last.path),Ok(()))
            } else if chunks > 1 {
                crate::chunk_boundary::checked_boundary(last.bytes@,Seq::empty(),true,profile,true)
            } else { true })
        }),
{
    let check_first = |_:(),observed:crate::chunk_range::FirstChunk| -> (result:Result<(),E>)
        ensures result == Ok(()) && observed.start > 0 ==>
            left.ensures(((observed.start - 1) as u64,&observed.prefix,&observed.path),Ok(())),
    {
        let result = check_first_observation(&observed,left);
        assert(observed.start > 0 ==> left.ensures(((observed.start - 1) as u64,&observed.prefix,&observed.path),result));
        result
    };
    let check_last = |_:(),observed:LoadedChunk| -> (result:Result<(),E>)
        ensures result == Ok(()) ==> ({
            let end = observed.start as int + observed.bytes@.len();
            end <= u64::MAX
            && (if end < logical_bytes {
                right.ensures((end as u64,&observed.bytes,&observed.path),Ok(()))
            } else if chunks > 1 {
                crate::chunk_boundary::checked_boundary(observed.bytes@,Seq::empty(),true,profile,true)
            } else { true })
        }),
    {
        let overflow_error = overflow();
        let result = check_last_observation(&observed,logical_bytes,chunks,profile,right,overflow_error,invalid());
        let ghost end = observed.start as int + observed.bytes@.len();
        assert(end > u64::MAX ==> result == Err(overflow_error));
        assert(end < logical_bytes ==> right.ensures((end as u64,&observed.bytes,&observed.path),result));
        result
    };
    let out = publish_checked_window(output,expected,(),first,last,check_first,check_last,invalid,|_:()| (),());
    proof {
        if out == Ok(()) {
            assert(check_first.ensures(((),first),Ok(())));
            assert(check_last.ensures(((),last),Ok(())));
        }
    }
    out
}

pub(super) open spec fn interior_edge(
    prior:LoadedChunk,current:LoadedChunk,profile:(u32,u32,u32,u64),
) -> bool {
    prior.start + prior.bytes@.len() == current.start
    && (exists|at:int,tree:ObjectId,slot:u16|
        #[trigger] crate::chunk_range::edge_at(prior.path@,current.path@,at,tree,slot))
    && checked_neighbor(true,prior.bytes@,current,profile)
}

/// Accumulate the first and last observations using the production window transition.
pub(super) fn observe_range(
    chunks:&[LoadedChunk],profile:(u32,u32,u32,u64),
) -> (out:Result<(crate::chunk_range::FirstChunk,LoadedChunk),crate::chunk_range::Error>)
    requires 256 <= profile.1 <= 4_194_304, profile.0 <= usize::MAX, profile.2 <= usize::MAX,
    ensures out matches Ok((first,last)) ==> chunks.len() > 0 &&
        first.start == chunks@[0].start && first.path@ == chunks@[0].path@ &&
        first.prefix@ == chunks@[0].bytes@.take(if chunks@[0].bytes@.len() < 2 {
            chunks@[0].bytes@.len() as int } else { 2 }) &&
        last.object == chunks@.last().object && last.start == chunks@.last().start &&
        last.bytes@ == chunks@.last().bytes@ && last.path@ == chunks@.last().path@ &&
        (forall|i:int| 0 < i < chunks.len() ==> #[trigger] interior_edge(chunks@[i-1],chunks@[i],profile)),
{
    use crate::chunk_range::{Error,FirstChunk,TreeStep,advance_window,observe_adjacent};
    let mut first:Option<FirstChunk> = None;
    let mut previous:Option<LoadedChunk> = None;
    let mut index:usize = 0;
    while index < chunks.len()
        invariant 256 <= profile.1 <= 4_194_304, profile.0 <= usize::MAX, profile.2 <= usize::MAX,
            index <= chunks.len(), previous.is_some() == (index > 0), first.is_some() == (index > 0),
            index > 0 ==> first.unwrap().start == chunks@[0].start &&
                first.unwrap().path@ == chunks@[0].path@ &&
                first.unwrap().prefix@ == chunks@[0].bytes@.take(if chunks@[0].bytes@.len() < 2 {
                    chunks@[0].bytes@.len() as int } else { 2 }),
            index > 0 ==> previous.unwrap().object == chunks@[index-1].object &&
                previous.unwrap().start == chunks@[index-1].start &&
                previous.unwrap().bytes@ == chunks@[index-1].bytes@ &&
                previous.unwrap().path@ == chunks@[index-1].path@,
            forall|i:int| 0 < i < index ==> #[trigger] interior_edge(chunks@[i-1],chunks@[i],profile),
        decreases chunks.len() - index,
    {
        let current = &chunks[index];
        let mut path = Vec::with_capacity(current.path.len());
        path.extend_from_slice(current.path.as_slice());
        let check = |prior:&LoadedChunk,start:u64,bytes:&[u8],path:&Vec<TreeStep>| -> (result:Result<(),Error>)
            ensures result.is_ok() ==> prior.start + prior.bytes@.len() == start
                && (exists|at:int,tree:ObjectId,slot:u16|
                    #[trigger] crate::chunk_range::edge_at(prior.path@,path@,at,tree,slot))
                && crate::chunk_boundary::checked_boundary(prior.bytes@,
                    bytes@.take(if bytes@.len() < 2 { bytes@.len() as int } else { 2 }),false,profile,true),
        {
            let accept = |_:ObjectId,_:u16,prefix:&[u8]| -> (result:Result<(),Error>)
                ensures result.is_ok() ==> crate::chunk_boundary::checked_boundary(
                    prior.bytes@,prefix@,false,profile,true),
            {
                if crate::chunk_boundary::check_cut(&prior.bytes,prefix,false,profile.0,profile.1,profile.2,profile.3) {
                    Ok(())
                } else { Err(Error::Outside) }
            };
            observe_adjacent((prior.start,&prior.bytes,&prior.path),(start,bytes,path),accept,|_| Error::Outside)
        };
        let before = previous.as_ref();
        let bytes = current.bytes.as_slice();
        let ghost old_path = path;
        let (new_first,last) = advance_window(first,before,current.object,current.start,bytes,path,check)?;
        proof {
            if let Some(prior) = before {
                assert(check.ensures((prior,current.start,bytes,&old_path),Ok(())));
                assert(bytes@ == current.bytes@);
                assert(old_path@ == current.path@);
                assert(current == &chunks@[index as int]);
                assert(prior.start == chunks@[index-1].start);
                assert(prior.bytes@ == chunks@[index-1].bytes@);
                assert(prior.path@ == chunks@[index-1].path@);
                assert(interior_edge(chunks@[index-1],*current,profile));
            }
        }
        first = new_first;
        previous = Some(last);
        index += 1;
    }
    Ok((first.ok_or(Error::Outside)?,previous.ok_or(Error::Outside)?))
}

/// Emit the admitted leaf slice and retain its full observation from the same payload.
pub(super) fn emit_leaf_observation<P>(
    record:&ObjectRecord,version:ObjectFormatVersion,shape:crate::child_range::RangeShape<P>,
    bounds:(u32,u32),location:(ObjectId,u64),range:(u64,u64),path:Vec<crate::chunk_range::TreeStep>,
    output:&mut crate::chunk_range::RangeOutput<'_>,
) -> (out:Result<LoadedChunk,crate::chunk_range::Error>)
    ensures out matches Ok(chunk) ==> ({
        let data = record.contents().2;
        let lo = crate::chunk_range::begin(location.1,range.0);
        let hi = crate::chunk_range::limit(location.1,range.1,data.len());
        &&& crate::chunk_range::valid(*record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth)
        &&& 0 <= lo <= hi <= data.len()
        &&& chunk.object == location.0 && chunk.start == location.1 && chunk.path@ == path@
        &&& chunk.bytes@ == data
        &&& crate::chunk_range::appended(old(output).snapshot(),final(output).snapshot(),data.subrange(lo,hi))
    }),
    out.is_err() ==> final(output).snapshot() == old(output).snapshot(),
{
    use crate::chunk_range::{Chunk,Error,emit_admitted};
    let Ok(admitted) = Chunk::admit_range(record,version,&shape,bounds) else {
        return Err(Error::Outside);
    };
    proof { admitted.observed_payload(); }
    let payload = admitted.bytes();
    let remember = |bytes:&[u8]| -> (result:Result<(),Error>)
        requires bytes@ == payload@,
        ensures result == Ok(()),
    { Ok(()) };
    let written = emit_admitted(Ok(admitted),location.1,range.0,range.1,output,remember)?;
    written?;
    Ok(LoadedChunk::retain(location.0,location.1,payload,path))
}

/// Pass the exact decoded child and extended tree path into the range recursion.
fn descend_observed_child<P:Copy,S,Step>(
    pair:(crate::child_range::Visit,ObjectRecord),state:S,parent:ObjectId,
    context:(u32,bool,usize),profile:P,path:Vec<crate::chunk_range::TreeStep>,step:Step,
) -> (out:Result<S,crate::chunk_range::Error>)
    where Step:FnOnce(S,crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>)
        -> Result<S,crate::chunk_range::Error>,
    requires forall|node:crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>|
        #[trigger] crate::child_range::admitted_range_node(pair,context,profile,node.path,node)
            && node.path@ == path@.push(crate::chunk_range::TreeStep {
                tree:parent,child_index:pair.0.index as u16,child_count:context.2 as u16,
            }) ==> step.requires((state,node)),
    ensures out.is_ok() ==> pair.0.index <= u16::MAX && context.2 <= u16::MAX
        && (exists|node:crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>|
            crate::child_range::admitted_range_node(pair,context,profile,node.path,node)
            && node.path@ == path@.push(crate::chunk_range::TreeStep {
                tree:parent,child_index:pair.0.index as u16,child_count:context.2 as u16,
            })
            && #[trigger] step.ensures((state,node),out)),
{
    let child_path = crate::neighbor_lookup::push_tree_step(path,parent,pair.0.index,context.2)?;
    crate::child_range::append_child(pair,state,context,profile,child_path,
        |before:S,node:crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>|
            -> (result:Result<S,crate::chunk_range::Error>)
            requires step.requires((before,node)),
            ensures step.ensures((before,node),result),
        { step(before,node) },
        || crate::chunk_range::Error::Outside)
}

pub(super) struct ObservedRange {
    pub(super) bytes:Vec<u8>,
    pub(super) leaves:Vec<LoadedChunk>,
}

/// Extend both accumulators with the same admitted terminal record.
pub(super) fn append_observed_leaf<P>(
    state:ObservedRange,
    node:crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>,
    version:ObjectFormatVersion,bounds:(u32,u32),range:(u64,u64),
) -> (out:Result<ObservedRange,crate::chunk_range::Error>)
    ensures out matches Ok(next) ==> ({
        let data = node.record.contents().2;
        let lo = crate::chunk_range::begin(node.base_offset,range.0);
        let hi = crate::chunk_range::limit(node.base_offset,range.1,data.len());
        let leaf = next.leaves@.last();
        &&& 0 <= lo <= hi <= data.len()
        &&& next.bytes@ == state.bytes@ + data.subrange(lo,hi)
        &&& next.leaves@ == state.leaves@.push(leaf)
        &&& leaf.object == node.object && leaf.start == node.base_offset
        &&& leaf.path@ == node.path@ && leaf.bytes@ == data
        &&& crate::chunk_range::valid(node.record,version,node.shape.logical_bytes,
            node.shape.chunk_count,node.shape.tree_depth)
    }),
{
    let ObservedRange { mut bytes,mut leaves } = state;
    let ghost before = bytes@;
    let mut output = crate::chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == crate::chunk_range::Output::Bytes(before));
    let leaf = emit_leaf_observation(&node.record,version,node.shape,bounds,
        (node.object,node.base_offset),range,node.path,&mut output)?;
    let crate::chunk_range::RangeOutput::Buffer(result) = output else {
        assert(false);
        return Err(crate::chunk_range::Error::Outside);
    };
    assert(result@ == before + node.record.contents().2.subrange(
        crate::chunk_range::begin(node.base_offset,range.0),
        crate::chunk_range::limit(node.base_offset,range.1,node.record.contents().2.len())));
    leaves.push(leaf);
    Ok(ObservedRange { bytes:result.clone(),leaves })
}

spec fn observed_child_step<P,Step>(
    pair:(crate::child_range::Visit,ObjectRecord),before:ObservedRange,after:ObservedRange,
    parent:ObjectId,context:(u32,bool,usize),profile:P,path:Seq<crate::chunk_range::TreeStep>,step:Step,
) -> bool
    where Step:Fn(ObservedRange,crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>)
        -> Result<ObservedRange,crate::chunk_range::Error>,
{
    pair.0.index <= u16::MAX && context.2 <= u16::MAX
    && (exists|node:crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>|
        crate::child_range::admitted_range_node(pair,context,profile,node.path,node)
        && node.path@ == path.push(crate::chunk_range::TreeStep {
            tree:parent,child_index:pair.0.index as u16,child_count:context.2 as u16,
        })
        && #[trigger] step.ensures((before,node),Ok(after)))
}

/// Each decoded child extends the exact state left by its predecessor.
fn append_observed_children<P:Copy,Step>(
    pairs:Vec<(crate::child_range::Visit,ObjectRecord)>,initial:ObservedRange,parent:ObjectId,
    context:(u32,bool,usize),profile:P,path:&Vec<crate::chunk_range::TreeStep>,step:Step,
) -> (out:Result<ObservedRange,crate::chunk_range::Error>)
    where Step:Fn(ObservedRange,crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>)
        -> Result<ObservedRange,crate::chunk_range::Error>+Copy,
    requires forall|state:ObservedRange,node:crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>|
        #[trigger] step.requires((state,node)),
    ensures out matches Ok(final_state) ==> exists|states:Seq<ObservedRange>|
        states.len() == pairs.len()+1 && states.first() == initial && states.last() == final_state
        && forall|i:int| 0 <= i < pairs.len() ==>
            #[trigger] observed_child_step(pairs@[i],states[i],states[i+1],parent,context,profile,path@,step),
{
    use crate::child_range::{RangeNode,Visit};
    use crate::chunk_range::{Error,TreeStep};
    let visit = |state:ObservedRange,v:Visit,record:ObjectRecord|
        -> (result:Result<ObservedRange,Error>)
        ensures result matches Ok(after) ==>
            observed_child_step((v,record),state,after,parent,context,profile,path@,step),
    {
        let mut parent_path = Vec::with_capacity(path.len());
        parent_path.extend_from_slice(path.as_slice());
        assert(parent_path@ =~= path@);
        let ghost original = parent_path;
        let result = descend_observed_child((v,record),state,parent,context,profile,parent_path,step);
        proof {
            if let Ok(after) = &result {
                let node = choose|node:RangeNode<ObjectRecord,P,Vec<TreeStep>>|
                    crate::child_range::admitted_range_node((v,record),context,profile,node.path,node)
                    && node.path@ == original@.push(TreeStep {
                        tree:parent,child_index:v.index as u16,child_count:context.2 as u16,
                    }) && #[trigger] step.ensures((state,node),result);
                assert(node.path@ == path@.push(TreeStep {
                    tree:parent,child_index:v.index as u16,child_count:context.2 as u16,
                }));
                assert(step.ensures((state,node),Ok(*after)));
                assert(observed_child_step((v,record),state,*after,parent,context,profile,path@,step));
            }
        }
        result
    };
    let out = crate::child_range::descend_in_order(pairs,initial,visit);
    proof {
        if let Ok(final_state) = &out {
            let states = choose|states:Seq<ObservedRange>| states.len() == pairs.len()+1 &&
                states.first() == initial && states.last() == *final_state &&
                forall|i:int| 0 <= i < pairs.len() ==>
                    #[trigger] visit.ensures((states[i],pairs@[i].0,pairs@[i].1),Ok(states[i+1]));
            assert forall|i:int| 0 <= i < pairs.len() implies
                #[trigger] observed_child_step(pairs@[i],states[i],states[i+1],parent,context,profile,path@,step) by {
                assert(visit.ensures((states[i],pairs@[i].0,pairs@[i].1),Ok(states[i+1])));
            }
        }
    }
    out
}

pub(super) open spec fn leaf_slice(leaf:LoadedChunk,range:(u64,u64)) -> Seq<u8> {
    leaf.bytes@.subrange(crate::chunk_range::begin(leaf.start,range.0),
        crate::chunk_range::limit(leaf.start,range.1,leaf.bytes@.len()))
}

pub(super) open spec fn emitted_slices(leaves:Seq<LoadedChunk>,range:(u64,u64)) -> Seq<u8>
    decreases leaves.len(),
{
    if leaves.len() == 0 { Seq::empty() }
    else { emitted_slices(leaves.drop_last(),range) + leaf_slice(leaves.last(),range) }
}

pub(super) open spec fn sourced_leaf(leaf:LoadedChunk,source:spec_fn(ObjectId,ObjectRecord)->bool) -> bool {
    exists|record:ObjectRecord| #[trigger] source(leaf.object,record) && leaf.bytes@ == record.contents().2
}

pub(super) open spec fn range_state(state:ObservedRange,prefix:Seq<u8>,range:(u64,u64),
    source:spec_fn(ObjectId,ObjectRecord)->bool) -> bool {
    state.bytes@ == prefix + emitted_slices(state.leaves@,range)
    && forall|i:int| 0 <= i < state.leaves.len() ==> #[trigger] sourced_leaf(state.leaves@[i],source)
}

pub(super) type ObservedNode<P> = crate::child_range::RangeNode<ObjectRecord,P,Vec<crate::chunk_range::TreeStep>>;

pub(super) open spec fn overlap(base:u64,length:u64,range:(u64,u64)) -> int {
    crate::child_range::clip(base as int + length,range.0,range.1)
        - crate::child_range::clip(base as int,range.0,range.1)
}

proof fn ordered_range_extent<P,Step>(
    i:int,pairs:Seq<(crate::child_range::Visit,ObjectRecord)>,states:Seq<ObservedRange>,
    parent:ObjectId,context:(u32,bool,usize),profile:P,path:Seq<crate::chunk_range::TreeStep>,
    step:Step,range:(u64,u64),
)
    where Step:Fn(ObservedRange,ObservedNode<P>)->Result<ObservedRange,crate::chunk_range::Error>,
    requires 0 <= i <= pairs.len(), states.len() == pairs.len()+1,
        forall|j:int| 0 <= j < pairs.len() ==> #[trigger]
            observed_child_step(pairs[j],states[j],states[j+1],parent,context,profile,path,step),
        forall|before:ObservedRange,child:ObservedNode<P>,after:ObservedRange|
            #[trigger] step.ensures((before,child),Ok(after)) ==>
                after.bytes.len() as int == before.bytes.len() + overlap(child.base_offset,child.shape.logical_bytes,range),
    ensures states[i].bytes.len() as int == states.first().bytes.len() +
        crate::child_range::covered(pairs.take(i).map_values(|pair:(crate::child_range::Visit,ObjectRecord)| pair.0),range.0,range.1),
    decreases i,
{
    if i > 0 {
        let j = i-1;
        ordered_range_extent(j,pairs,states,parent,context,profile,path,step,range);
        assert(observed_child_step(pairs[j],states[j],states[j+1],parent,context,profile,path,step));
        let child = choose|child:ObservedNode<P>|
            crate::child_range::admitted_range_node(pairs[j],context,profile,child.path,child)
            && child.path@ == path.push(crate::chunk_range::TreeStep {
                tree:parent,child_index:pairs[j].0.index as u16,child_count:context.2 as u16,
            }) && #[trigger] step.ensures((states[j],child),Ok(states[j+1]));
        assert(step.ensures((states[j],child),Ok(states[i])));
        let plan = pairs.take(i).map_values(|pair:(crate::child_range::Visit,ObjectRecord)| pair.0);
        assert(plan.last() == pairs[j].0);
        assert(plan.drop_last() =~= pairs.take(j).map_values(|pair:(crate::child_range::Visit,ObjectRecord)| pair.0));
    }
}

proof fn preserve_range_states<P,Step>(
    i:int,pairs:Seq<(crate::child_range::Visit,ObjectRecord)>,states:Seq<ObservedRange>,
    parent:ObjectId,context:(u32,bool,usize),profile:P,path:Seq<crate::chunk_range::TreeStep>,
    step:Step,prefix:Seq<u8>,range:(u64,u64),source:spec_fn(ObjectId,ObjectRecord)->bool,
)
    where Step:Fn(ObservedRange,ObservedNode<P>)->Result<ObservedRange,crate::chunk_range::Error>,
    requires 0 <= i <= pairs.len(), states.len() == pairs.len()+1,
        range_state(states.first(),prefix,range,source),
        forall|j:int| 0 <= j < pairs.len() ==> #[trigger]
            observed_child_step(pairs[j],states[j],states[j+1],parent,context,profile,path,step),
        forall|j:int| 0 <= j < pairs.len() ==> source((#[trigger] pairs[j]).0.object,pairs[j].1),
        forall|state:ObservedRange,child:ObservedNode<P>,next:ObservedRange|
            #[trigger] step.ensures((state,child),Ok(next)) && range_state(state,prefix,range,source)
            && source(child.object,child.record) && child.shape.tree_depth < context.0
            ==> range_state(next,prefix,range,source),
    ensures range_state(states[i],prefix,range,source),
    decreases i,
{
    if i > 0 {
        let j = i-1;
        preserve_range_states(j,pairs,states,parent,context,profile,path,step,prefix,range,source);
        assert(observed_child_step(pairs[j],states[j],states[j+1],parent,context,profile,path,step));
        assert(states[j+1] == states[i]);
        let child = choose|child:ObservedNode<P>|
            crate::child_range::admitted_range_node(pairs[j],context,profile,child.path,child)
            && child.path@ == path.push(crate::chunk_range::TreeStep {
                tree:parent,child_index:pairs[j].0.index as u16,child_count:context.2 as u16,
            }) && #[trigger] step.ensures((states[j],child),Ok(states[i]));
        assert(source(child.object,child.record));
    }
}

/// Recurse through production-selected children while preserving paired byte and source evidence.
pub(super) fn append_observed_range<P:Copy,E,Read>(
    node:ObservedNode<P>,initial:ObservedRange,version:ObjectFormatVersion,
    limits:(usize,u64,(u32,u32)),range:(u64,u64),read:Read,
    prefix:Ghost<Seq<u8>>,source:Ghost<spec_fn(ObjectId,ObjectRecord)->bool>,
) -> (out:Result<ObservedRange,crate::chunk_range::Error>)
    where Read:Fn(Vec<ObjectId>)->Result<Vec<Option<ObjectRecord>>,E>+Copy,
    requires range.0 <= range.1,
        forall|ids:Vec<ObjectId>| #[trigger] read.requires((ids,)),
        forall|ids:Vec<ObjectId>,rows:Vec<Option<ObjectRecord>>,i:int|
            #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
            && (#[trigger] rows@[i]).is_some() ==> (source@)(ids@[i],rows@[i].unwrap()),
    ensures out matches Ok(next) ==> (range_state(initial,prefix@,range,source@) &&
        (source@)(node.object,node.record) ==> range_state(next,prefix@,range,source@)),
        out matches Ok(next) ==> (node.record.contents().0 == crate::ObjectKind::Chunk
        ==> next.leaves.len() == initial.leaves.len()+1),
        out matches Ok(next) ==> next.bytes.len() as int == initial.bytes.len()
            + overlap(node.base_offset,node.shape.logical_bytes,range),
    decreases node.shape.tree_depth,
{
    use crate::child_range::{RangeKind,Visit};
    use crate::chunk_range::Error;
    match crate::child_range::range_kind(&node.record,node.shape.tree_depth) {
        RangeKind::Leaf => {
            let out = append_observed_leaf(initial,node,version,limits.2,range);
            proof {
                if out.is_ok() {
                    let leaf = out->Ok_0.leaves@.last();
                    let lo = crate::chunk_range::begin(node.base_offset,range.0);
                    let hi = crate::chunk_range::limit(node.base_offset,range.1,leaf.bytes@.len());
                    assert(leaf.bytes@.len() == node.shape.logical_bytes);
                    assert(0 <= lo <= hi <= leaf.bytes@.len());
                    assert(hi-lo == overlap(node.base_offset,node.shape.logical_bytes,range));
                }
                if out.is_ok() && range_state(initial,prefix@,range,source@) && (source@)(node.object,node.record) {
                    let next = &out->Ok_0;
                    let leaf = next.leaves@.last();
                    assert(next.leaves@.drop_last() =~= initial.leaves@);
                    assert(next.bytes@ =~= prefix@ + emitted_slices(next.leaves@,range));
                    assert forall|i:int| 0 <= i < next.leaves.len() implies
                        #[trigger] sourced_leaf(next.leaves@[i],source@) by {
                        if i == initial.leaves.len() {
                            assert(next.leaves@[i] == leaf);
                            assert((source@)(leaf.object,node.record));
                            assert(sourced_leaf(leaf,source@));
                        } else {
                            assert(next.leaves@[i] == initial.leaves@[i]);
                            assert(sourced_leaf(initial.leaves@[i],source@));
                        }
                    }
                    reveal(range_state);
                    assert(next.bytes@ == prefix@ + emitted_slices(next.leaves@,range));
                    assert(range_state(*next,prefix@,range,source@));
                }
            }
            out
        },
        RangeKind::Inner => {
            let batch = |ids:Vec<ObjectId>| -> (rows:Result<Vec<Option<ObjectRecord>>,E>)
                requires read.requires((ids,)),
                ensures read.ensures((ids,),rows),
            { read(ids) };
            let Ok((count,loaded)) = crate::child_range::load_tree(
                &node.record,version,&node.shape,limits,(node.base_offset,range),batch)
            else { return Err(Error::Outside); };
            let ghost pairs = loaded@;
            let ghost plan = pairs.map_values(|pair:(Visit,ObjectRecord)| pair.0);
            assert(crate::child_range::covered(plan,range.0,range.1) ==
                overlap(node.base_offset,node.shape.logical_bytes,range));
            proof {
                if pairs.len() > 0 {
                    let (ids,rows) = choose|ids:Vec<ObjectId>,rows:Vec<Option<ObjectRecord>>|
                        ids@ == crate::child_range::keys(pairs.map_values(|pair:(Visit,ObjectRecord)| pair.0))
                        && #[trigger] batch.ensures((ids,),Ok(rows)) && rows.len() == pairs.len()
                        && forall|i:int| 0 <= i < pairs.len() ==> #[trigger] rows@[i] == Some(pairs[i].1);
                    assert(read.ensures((ids,),Ok(rows)));
                    assert forall|i:int| 0 <= i < pairs.len() implies
                        (source@)((#[trigger] pairs[i]).0.object,pairs[i].1) by {
                        assert(ids@[i] == pairs[i].0.object);
                        assert(rows@[i] == Some(pairs[i].1));
                    }
                }
            }
            let depth = node.shape.tree_depth;
            let step = |state:ObservedRange,child:ObservedNode<P>| -> (result:Result<ObservedRange,Error>)
                ensures result matches Ok(next) ==> (range_state(state,prefix@,range,source@)
                    && (source@)(child.object,child.record) && child.shape.tree_depth < depth
                    ==> range_state(next,prefix@,range,source@)),
                    result matches Ok(next) ==> next.bytes.len() as int == state.bytes.len()
                        + overlap(child.base_offset,child.shape.logical_bytes,range),
            {
                if child.shape.tree_depth >= depth { return Err(Error::Outside); }
                append_observed_range(child,state,version,limits,range,read,prefix,source)
            };
            let context = (depth,node.shape.ends_file,usize::from(count));
            let out = append_observed_children(loaded,initial,node.object,context,node.shape.profile,&node.path,step);
            proof {
                if out.is_ok() {
                    let next = &out->Ok_0;
                    let states = choose|states:Seq<ObservedRange>| states.len() == pairs.len()+1
                        && states.first() == initial && states.last() == *next
                        && forall|i:int| 0 <= i < pairs.len() ==>
                            #[trigger] observed_child_step(pairs[i],states[i],states[i+1],
                                node.object,context,node.shape.profile,node.path@,step);
                    ordered_range_extent(pairs.len() as int,pairs,states,node.object,context,node.shape.profile,
                        node.path@,step,range);
                    assert(pairs.take(pairs.len() as int) =~= pairs);
                    assert(states[pairs.len() as int] == *next);
                    if range_state(initial,prefix@,range,source@) {
                        preserve_range_states(pairs.len() as int,pairs,states,node.object,context,node.shape.profile,
                            node.path@,step,prefix@,range,source@);
                        assert(range_state(*next,prefix@,range,source@));
                    }
                }
            }
            out
        },
        _ => Err(Error::Outside),
    }
}
}
