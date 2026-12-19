//! A range spanning adjacent children emits the left suffix followed by the right prefix.
use crate::{ObjectId, ObjectRecord, ObjectFormatVersion, child_range, chunk_range};
use vstd::prelude::*;

#[path = "hosted_chunk_range_sources.rs"]
mod sources;

verus! {
fn accept(record:&ObjectRecord, version:ObjectFormatVersion, length:u64, count:u64, depth:u32)
    -> (out:Option<chunk_range::Chunk<'_>>)
    ensures ({
        let r = record.contents();
        out.is_some() == (r.0 == crate::ObjectKind::Chunk && r.1 == version.number() &&
            r.5 == crate::ObjectClass::Data && r.4 == 0 && r.3.len() == 0 &&
            r.2.len() == length && count == 1 && depth == 0)
    }),
{
    chunk_range::Chunk::from_record(record,version,length,count,depth)
}

/// The traversal's physical source receives the selected object ID, and the
/// original source error or missing-object error reaches the caller.
fn selected_content_load(object: ObjectId, observed: Result<Option<u64>,u8>)
    -> (out: Result<u64,u8>)
    ensures out == match observed { Ok(Some(row)) => Ok(row), Ok(None) => Err(7u8), Err(error) => Err(error) },
{
    crate::file_wire::load_member(object,
        |id: ObjectId| -> (out: Result<Option<u64>,u8>)
            requires id == object,
            ensures out == observed,
        { observed },
        |id: ObjectId| -> (error: u8)
            requires id == object,
            ensures error == 7u8,
        { 7u8 },
    )
}

fn load_bound_visits<R,E,L>(plan:&[child_range::Visit], read:L,
    bound:Ghost<spec_fn(ObjectId,R)->bool>)
    -> (out:Result<Vec<(child_range::Visit,R)>,child_range::LoadError<E>>)
    where L:Fn(ObjectId)->Result<Option<R>,E>,
    requires forall|id:ObjectId| #[trigger] read.requires((id,)),
        forall|id:ObjectId,record:R|
            #[trigger] read.ensures((id,),Ok(Some(record))) ==> (bound@)(id,record),
    ensures out matches Ok(pairs) ==> pairs.len() == plan.len() &&
        forall|i:int| 0 <= i < plan.len() ==> #[trigger] pairs@[i].0 == plan@[i] &&
            (bound@)(plan@[i].object,pairs@[i].1),
{
    let batch = |ids:Vec<ObjectId>| -> (result:Result<Vec<Option<R>>,E>)
        ensures result matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() ==>
                (bound@)(ids@[i],rows@[i].unwrap()),
        {
            let result = child_range::read_in_order(&ids, read);
            proof {
                if let Ok(rows) = &result {
                    assert forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() implies
                        (bound@)(ids@[i],rows@[i].unwrap()) by {
                        assert(read.ensures((ids@[i],), Ok(rows@[i])));
                    }
                }
            }
            result
        };
    let out = child_range::load(plan, batch);
    proof {
        if let Ok(pairs) = &out {
            assert(pairs.len() == plan.len());
            if plan.len() > 0 {
                let (ids, rows) = choose|ids:Vec<ObjectId>,rows:Vec<Option<R>>|
                    ids@ == child_range::keys(plan@) &&
                    #[trigger] batch.ensures((ids,),Ok(rows)) && rows.len() == pairs.len() &&
                    forall|i:int| 0 <= i < pairs.len() ==> #[trigger] pairs@[i].0 == plan@[i] &&
                        rows@[i] == Some(pairs@[i].1);
                assert forall|i:int| 0 <= i < plan.len() implies
                    #[trigger] pairs@[i].0 == plan@[i] &&
                    (bound@)(plan@[i].object,pairs@[i].1) by {
                    assert(i < pairs.len());
                    assert(ids@[i] == plan@[i].object);
                    assert(pairs@[i].0 == plan@[i]);
                    assert(rows@[i] == Some(pairs@[i].1));
                    assert((bound@)(ids@[i],pairs@[i].1));
                }
            }
        }
    }
    out
}

fn load_visits<R,E,L>(plan:&[child_range::Visit], read:L,
    expected:Ghost<spec_fn(ObjectId)->Result<Option<R>,E>>)
    -> (out:Result<Vec<(child_range::Visit,R)>,child_range::LoadError<E>>)
    where L:Fn(ObjectId)->Result<Option<R>,E>,
    requires forall|id:ObjectId| #[trigger] read.requires((id,)),
        forall|id:ObjectId,result:Result<Option<R>,E>|
            #[trigger] read.ensures((id,),result) ==> result == (expected@)(id),
    ensures match out {
        Ok(pairs) => pairs.len() == plan.len() &&
            (forall|i:int| 0 <= i < plan.len() ==> #[trigger] pairs@[i].0 == plan@[i] &&
                (expected@)(plan@[i].object) == Ok(Some(pairs@[i].1))),
        Err(_) => true,
    },
{
    let out = load_bound_visits(plan,read,Ghost(|id:ObjectId,record:R|
        (expected@)(id) == Ok::<Option<R>,E>(Some(record))));
    if let Ok(ref pairs) = out {
        assert(pairs.len() == plan.len());
        assert forall|i:int| 0 <= i < plan.len() implies #[trigger] pairs@[i].0 == plan@[i] &&
            (expected@)(plan@[i].object) == Ok(Some(pairs@[i].1)) by {
            assert(pairs@[i].0 == plan@[i]);
        }
        return out;
    }
    out
}

/// Dispatch at the same depth boundary as production traversal.
fn recursive_range_kind(record:&ObjectRecord,depth:u32) -> (out:child_range::RangeKind)
    ensures (out is Inner) == (record.contents().0 == crate::ObjectKind::ChunkTree && depth > 0),
        (out is Leaf) == (record.contents().0 == crate::ObjectKind::Chunk),
{
    child_range::range_kind(record,depth)
}

/// The native dispatch passes the original record and depth to the selected worker.
fn recursive_range_dispatch<S,T,L,I,R>(record:&ObjectRecord,depth:u32,state:S,leaf:L,inner:I,reject:R) -> (out:T)
    where L:FnOnce((&ObjectRecord,u32),S)->T, I:FnOnce((&ObjectRecord,u32),S)->T,
        R:FnOnce((&ObjectRecord,u32),S,child_range::RangeKind)->T,
    requires
        record.contents().0 == crate::ObjectKind::Chunk ==> leaf.requires(((record,depth),state)),
        record.contents().0 == crate::ObjectKind::ChunkTree && depth > 0 ==> inner.requires(((record,depth),state)),
        forall|kind:child_range::RangeKind| !(kind is Leaf || kind is Inner) ==>
            #[trigger] reject.requires(((record,depth),state,kind)),
    ensures
        record.contents().0 == crate::ObjectKind::Chunk ==> leaf.ensures(((record,depth),state),out),
        record.contents().0 == crate::ObjectKind::ChunkTree && depth > 0 ==> inner.ensures(((record,depth),state),out),
        record.contents().0 == crate::ObjectKind::ChunkTree && depth == 0 ==>
            reject.ensures(((record,depth),state,child_range::RangeKind::TerminalTree),out),
        record.contents().0 != crate::ObjectKind::Chunk && record.contents().0 != crate::ObjectKind::ChunkTree ==>
            reject.ensures(((record,depth),state,child_range::RangeKind::Unsupported),out),
{
    let kind = child_range::range_kind(record,depth);
    child_range::dispatch_range((record,depth),state,kind,leaf,inner,reject)
}

/// A recursive step decreases the depth and carries the exact selected record.
fn recursive_child_context<R>(depth:u32,parent_ends:bool,visit:child_range::Visit,record:R,count:usize)
    -> (out:child_range::Child<R>)
    requires depth > 0, visit.index < count,
    ensures out.visit == visit, out.record == record,
        out.depth as int+1 == depth,
        out.ends_file == (parent_ends && visit.index as int+1==count),
{
    child_range::recursive_child(visit,record,depth,parent_ends,count).unwrap()
}

/// The native sibling loop gives recursion the loaded pairs in exact input order.
fn recursive_order<R>(pairs:Vec<(child_range::Visit,R)>)
    -> (out:Result<Vec<(child_range::Visit,R)>,()>)
    ensures out matches Ok(seen) ==> seen@ == pairs@,
{
    let visit = |mut seen:Vec<(child_range::Visit,R)>, child:child_range::Visit, record:R|
        -> (out:Result<Vec<(child_range::Visit,R)>,()>)
        ensures out matches Ok(next) && next@ == seen@.push((child,record)),
    {
        seen.push((child,record));
        Ok(seen)
    };
    let out = child_range::descend_in_order(pairs,Vec::new(),visit);
    if let Ok(ref seen) = out {
        let ghost states = choose|states:Seq<Vec<(child_range::Visit,R)>>|
            #[trigger] states.last() == *seen && states.len() == pairs.len()+1
            && states.first().len() == 0 &&
            forall|i:int| 0 <= i < pairs.len() ==>
                #[trigger] visit.ensures((states[i],pairs@[i].0,pairs@[i].1),Ok(states[i+1]));
        proof {
            ordered_prefix(pairs@, states, visit, pairs.len() as nat);
            assert(pairs@.take(pairs.len() as int) =~= pairs@);
        }
    }
    out
}

proof fn ordered_prefix<R,F>(pairs:Seq<(child_range::Visit,R)>,
    states:Seq<Vec<(child_range::Visit,R)>>,visit:F,n:nat)
    where F:Fn(Vec<(child_range::Visit,R)>,child_range::Visit,R)->Result<Vec<(child_range::Visit,R)>,()>,
    requires n <= pairs.len(), states.len() == pairs.len()+1, states.first().len() == 0,
        forall|i:int| 0 <= i < pairs.len() ==>
            #[trigger] visit.ensures((states[i],pairs[i].0,pairs[i].1),Ok(states[i+1])),
        forall|seen:Vec<(child_range::Visit,R)>,v:child_range::Visit,r:R,next:Vec<(child_range::Visit,R)>|
            #[trigger] visit.ensures((seen,v,r),Ok(next)) ==> next@ == seen@.push((v,r)),
    ensures states[n as int]@ == pairs.take(n as int),
    decreases n,
{
    if n == 0 {
        assert(pairs.take(0) =~= Seq::empty());
    } else {
        let i = n as int-1;
        ordered_prefix(pairs,states,visit,(n-1) as nat);
        assert(visit.ensures((states[i],pairs[i].0,pairs[i].1),Ok(states[i+1])));
        assert(pairs.take(i).push(pairs[i]) =~= pairs.take(i+1));
    }
}

/// Compose native child decoding with selection. The plan covers exactly the
/// requested overlap with the header's complete logical extent.
fn decoded_range<E,F>(bytes:&[u8],refs:&[crate::ObjectReference],capacity:u64,
    logical:u64,chunks:u64,base:u64,start:u64,end:u64,profile:F)
    -> (out:Option<Vec<child_range::Visit>>)
    where F:Fn(usize,u64,u64)->Result<(),E>,
    requires forall|i:usize,l:u64,c:u64| #[trigger] profile.requires((i,l,c)),
    ensures out matches Some(plan) ==> start <= end ==> child_range::covered(plan@,start,end) ==
        child_range::clip(base as int+logical,start,end)-child_range::clip(base as int,start,end),
{
    let Ok(rows) = child_range::tree_children(bytes,refs,capacity,logical,chunks,profile) else {
        return None;
    };
    child_range::select(&rows,base,start,end)
}

/// Concatenate the contribution of each selected child in tree order.
pub(super) open spec fn sibling_bytes<R>(pairs:Seq<(child_range::Visit,R)>,
    content:spec_fn(child_range::Visit,R)->Seq<u8>) -> Seq<u8>
    decreases pairs.len(),
{
    if pairs.len() == 0 {
        Seq::empty()
    } else {
        sibling_bytes(pairs.drop_last(),content) + content(pairs.last().0,pairs.last().1)
    }
}

proof fn sibling_prefix<R,F>(pairs:Seq<(child_range::Visit,R)>, states:Seq<Vec<u8>>,
    visit:F, content:spec_fn(child_range::Visit,R)->Seq<u8>, n:nat)
    where F:Fn(Vec<u8>,child_range::Visit,R)->Result<Vec<u8>,chunk_range::Error>,
    requires n <= pairs.len(), states.len() == pairs.len()+1,
        forall|i:int| 0 <= i < pairs.len() ==>
            #[trigger] visit.ensures((states[i],pairs[i].0,pairs[i].1),Ok(states[i+1])),
        forall|prior:Vec<u8>,v:child_range::Visit,r:R,next:Vec<u8>|
            #[trigger] visit.ensures((prior,v,r),Ok(next)) ==> next@ == prior@ + content(v,r),
    ensures states[n as int]@ == states.first()@ + sibling_bytes(pairs.take(n as int),content),
    decreases n,
{
    if n == 0 {
        assert(pairs.take(0) =~= Seq::empty());
        assert(states.first()@ + Seq::<u8>::empty() =~= states.first()@);
    } else {
        let i = n as int-1;
        sibling_prefix(pairs,states,visit,content,(n-1) as nat);
        assert(visit.ensures((states[i],pairs[i].0,pairs[i].1),Ok(states[i+1])));
        let prefix = pairs.take(n as int);
        assert(prefix.drop_last() =~= pairs.take(i));
        assert(prefix.last() == pairs[i]);
        assert((states.first()@ + sibling_bytes(pairs.take(i),content)) + content(pairs[i].0,pairs[i].1)
            =~= states.first()@ + (sibling_bytes(pairs.take(i),content) + content(pairs[i].0,pairs[i].1)));
    }
}

/// A recursive callback that appends its subtree's requested bytes composes
/// across every sibling, with any already-written output kept as the prefix.
fn append_siblings<R,F>(pairs:Vec<(child_range::Visit,R)>, initial:Vec<u8>,visit:F,
    content:Ghost<spec_fn(child_range::Visit,R)->Seq<u8>>)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where F:Fn(Vec<u8>,child_range::Visit,R)->Result<Vec<u8>,chunk_range::Error>,
    requires forall|prior:Vec<u8>,v:child_range::Visit,r:R| #[trigger] visit.requires((prior,v,r)),
        forall|prior:Vec<u8>,v:child_range::Visit,r:R,next:Vec<u8>|
            #[trigger] visit.ensures((prior,v,r),Ok(next)) ==> next@ == prior@ + (content@)(v,r),
    ensures out matches Ok(bytes) ==> bytes@ == initial@ + sibling_bytes(pairs@,content@),
{
    let out = child_range::descend_in_order(pairs,initial,visit);
    if let Ok(ref bytes) = out {
        let ghost states = choose|states:Seq<Vec<u8>>|
            #[trigger] states.first() == initial && states.last() == *bytes && states.len() == pairs.len()+1
            && forall|i:int| 0 <= i < pairs.len() ==>
                #[trigger] visit.ensures((states[i],pairs@[i].0,pairs@[i].1),Ok(states[i+1]));
        proof {
            sibling_prefix(pairs@,states,visit,content@,pairs.len() as nat);
            assert(pairs@.take(pairs.len() as int) =~= pairs@);
        }
    }
    out
}

pub(super) open spec fn contribution(v:child_range::Visit,start:u64,end:u64) -> int {
    child_range::clip(v.base as int+v.length,start,end) -
        child_range::clip(v.base as int,start,end)
}

/// Convert an ordered subtree-byte witness into the selection plan's measure.
proof fn sibling_extent<R>(pairs:Seq<(child_range::Visit,R)>,plan:Seq<child_range::Visit>,
    content:spec_fn(child_range::Visit,R)->Seq<u8>,start:u64,end:u64)
    requires pairs.len() == plan.len(),
        forall|i:int| 0 <= i < plan.len() ==> {
            let pair = #[trigger] pairs[i];
            pair.0 == plan[i] && content(pair.0,pair.1).len() == contribution(plan[i],start,end)
        },
    ensures sibling_bytes(pairs,content).len() == child_range::covered(plan,start,end),
    decreases plan.len(),
{
    if plan.len() > 0 {
        let children = pairs.drop_last();
        let prefix = plan.drop_last();
        assert forall|i:int| 0 <= i < prefix.len() implies {
            let pair = #[trigger] children[i];
            pair.0 == prefix[i] && content(pair.0,pair.1).len() == contribution(prefix[i],start,end)
        } by {
            assert(children[i] == pairs[i] && prefix[i] == plan[i]);
            assert(pairs[i].0 == plan[i] &&
                content(pairs[i].0,pairs[i].1).len() == contribution(plan[i],start,end));
        }
        sibling_extent(children,prefix,content,start,end);
        let i = plan.len() as int-1;
        assert(pairs.last() == pairs[i] && plan.last() == plan[i]);
        assert(pairs[i].0 == plan[i] &&
            content(pairs[i].0,pairs[i].1).len() == contribution(plan[i],start,end));
    }
}

/// A leaf contributes precisely the number of bytes assigned by its visit.
proof fn leaf_extent(v:child_range::Visit,r:ObjectRecord,start:u64,end:u64)
    requires start <= end, r.contents().2.len() == v.length, v.base as int+v.length <= u64::MAX,
        start < v.base as int+v.length, v.base < end,
    ensures r.contents().2.subrange(
        chunk_range::begin(v.base,start),chunk_range::limit(v.base,end,r.contents().2.len())
    ).len() == contribution(v,start,end),
{
    let lo = chunk_range::begin(v.base,start);
    let hi = chunk_range::limit(v.base,end,r.contents().2.len());
    assert(0 <= lo <= hi <= r.contents().2.len());
    assert(hi-lo == contribution(v,start,end));
}

/// Leaf callbacks validate the selected record and append only its overlap.
fn append_chunk_siblings(pairs:Vec<(child_range::Visit,ObjectRecord)>,initial:Vec<u8>,
    version:ObjectFormatVersion,from:u64,to:u64) -> (out:Result<Vec<u8>,chunk_range::Error>)
    ensures out matches Ok(bytes) ==> bytes@ == initial@ + sibling_bytes(pairs@,
        |v:child_range::Visit,r:ObjectRecord| r.contents().2.subrange(
            chunk_range::begin(v.base,from),chunk_range::limit(v.base,to,r.contents().2.len()))),
{
    let visit = |mut bytes:Vec<u8>,v:child_range::Visit,r:ObjectRecord|
        -> (out:Result<Vec<u8>,chunk_range::Error>)
        ensures out matches Ok(next) ==> next@ == bytes@ + r.contents().2.subrange(
            chunk_range::begin(v.base,from),chunk_range::limit(v.base,to,r.contents().2.len())),
    {
        let chunk = chunk_range::Chunk::from_record(&r,version,v.length,v.chunks,0)
            .ok_or(chunk_range::Error::Outside)?;
        let ghost prefix = bytes@;
        let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
        assert(output.snapshot() == chunk_range::Output::Bytes(prefix));
        chunk_range::emit(&chunk,v.base,from,to,&mut output)?;
        let chunk_range::RangeOutput::Buffer(bytes) = output else {
            assert(false);
            return Err(chunk_range::Error::Outside);
        };
        Ok(bytes.clone())
    };
    append_siblings(pairs,initial,visit,Ghost(|v:child_range::Visit,r:ObjectRecord| r.contents().2.subrange(
        chunk_range::begin(v.base,from),chunk_range::limit(v.base,to,r.contents().2.len()))))
}

spec fn selected_leaf_bytes(plan:Seq<child_range::Visit>,table:spec_fn(ObjectId)->ObjectRecord,
    start:u64,end:u64) -> Seq<u8>
{
    sibling_bytes(plan.map_values(|v:child_range::Visit| (v,table(v.object))),
        |v:child_range::Visit,r:ObjectRecord| r.contents().2.subrange(
            chunk_range::begin(v.base,start),chunk_range::limit(v.base,end,r.contents().2.len())))
}

/// The production selector, batch loader, and leaf emission agree on the
/// length of every successful reconstruction from a tree of leaf children.
fn leaf_range<L>(children:&[(ObjectId,u64,u64)],version:ObjectFormatVersion,read:L,
    base:u64,start:u64,end:u64,table:Ghost<spec_fn(ObjectId)->ObjectRecord>)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8>,
    requires start <= end, base <= start, end as int <= base as int+child_range::length(children@),
        end-start <= usize::MAX,
        forall|id:ObjectId| #[trigger] read.requires((id,)),
        forall|id:ObjectId,r:Result<Option<ObjectRecord>,u8>|
            #[trigger] read.ensures((id,),r) ==> r == Ok(Some((table@)(id))),
        forall|id:ObjectId,len:u64,c:u64|
            #[trigger] child_range::valid_leaf(children@,id,len,c) ==> (table@)(id).contents().2.len() == len,
    ensures out matches Ok(bytes) ==> bytes.len() == end-start &&
        bytes@ == selected_leaf_bytes(child_range::visits(children@,base,start,end),table@,start,end),
{
    let plan = child_range::select(children,base,start,end).ok_or(chunk_range::Error::Overflow)?;
    let Ok(pairs) = load_visits(&plan,read,Ghost(|id:ObjectId| Ok(Some((table@)(id))))) else {
        return Err(chunk_range::Error::Outside);
    };
    let ghost content = |v:child_range::Visit,r:ObjectRecord| r.contents().2.subrange(
        chunk_range::begin(v.base,start),chunk_range::limit(v.base,end,r.contents().2.len()));
    proof {
        assert forall|i:int| 0 <= i < plan.len() implies {
            let pair = #[trigger] pairs@[i];
            pair.0 == plan@[i] && content(pair.0,pair.1).len() == contribution(plan@[i],start,end)
        } by {
            let pair = pairs@[i];
            let v = pair.0;
            assert(child_range::valid_leaf(children@,v.object,v.length,v.chunks));
            assert(child_range::intersects(plan@[i],start,end));
            leaf_extent(v,pair.1,start,end);
        }
        sibling_extent(pairs@,plan@,content,start,end);
        assert(pairs@ =~= plan@.map_values(|v:child_range::Visit| (v,(table@)(v.object))));
        assert(child_range::covered(plan@,start,end) == end-start);
    }
    let mut bytes = append_chunk_siblings(pairs,Vec::new(),version,start,end)?;
    let ghost reconstructed = bytes@;
    let output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(reconstructed));
    chunk_range::RangeOutput::complete(&output,end.saturating_sub(start) as usize,(),
        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    Ok(bytes.clone())
}

/// Lift the child reconstruction contract through one decoded inner node.
fn inner_range<R,E,P,L,F>(bytes:&[u8],refs:&[crate::ObjectReference],capacity:u64,
    node:child_range::Visit,start:u64,end:u64,profile:P,read:L,append:F,
    record_at:Ghost<spec_fn(ObjectId)->R>,
    child_bytes:Ghost<spec_fn(child_range::Visit,R)->Seq<u8>>)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where P:Fn(usize,u64,u64)->Result<(),E>,
        L:Fn(ObjectId)->Result<Option<R>,u8>,
        F:Fn(Vec<u8>,child_range::Visit,R)->Result<Vec<u8>,chunk_range::Error>,
    requires start <= end,
        forall|i:usize,l:u64,c:u64| #[trigger] profile.requires((i,l,c)),
        forall|id:ObjectId| #[trigger] read.requires((id,)),
        forall|id:ObjectId,r:Result<Option<R>,u8>|
            #[trigger] read.ensures((id,),r) ==> r == Ok(Some((record_at@)(id))),
        forall|prior:Vec<u8>,v:child_range::Visit,r:R| #[trigger] append.requires((prior,v,r)),
        forall|prior:Vec<u8>,v:child_range::Visit,r:R,next:Vec<u8>|
            #[trigger] append.ensures((prior,v,r),Ok(next)) ==> next@ == prior@ + (child_bytes@)(v,r),
        forall|v:child_range::Visit| #[trigger] child_range::intersects(v,start,end) ==>
            (child_bytes@)(v,(record_at@)(v.object)).len() == contribution(v,start,end),
    ensures out matches Ok(result) ==> result.len() == contribution(node,start,end)
        && (exists|rows:Seq<(ObjectId,u64,u64)>, loaded:Seq<(child_range::Visit,R)>|
            #![trigger sibling_bytes(loaded,child_bytes@), child_range::length(rows)]
            sibling_bytes(loaded,child_bytes@) == result@ &&
            rows.len() == refs.len() && child_range::length(rows) == node.length &&
            child_range::count_chunks(rows) == node.chunks &&
            (forall|i:int| 0 <= i < rows.len() ==>
                child_range::admitted_child(bytes@,refs@,capacity,profile,i,#[trigger] rows[i])) &&
            {
                let plan = child_range::visits(rows,node.base,start,end);
                loaded.len() == plan.len() &&
                child_range::covered(plan,start,end) == contribution(node,start,end) &&
                forall|j:int| 0 <= j < loaded.len() ==>
                    #[trigger] loaded[j] == (plan[j],(record_at@)(plan[j].object))
            }),
{
    let Ok(rows) = child_range::tree_children(bytes,refs,capacity,node.length,node.chunks,profile) else {
        return Err(chunk_range::Error::Outside);
    };
    let plan = child_range::select(&rows,node.base,start,end).ok_or(chunk_range::Error::Overflow)?;
    let Ok(pairs) = load_visits(&plan,read,Ghost(|id:ObjectId| Ok::<Option<R>,u8>(Some((record_at@)(id))))) else {
        return Err(chunk_range::Error::Outside);
    };
    proof {
        assert forall|i:int| 0 <= i < plan.len() implies {
            let pair = #[trigger] pairs@[i];
            pair.0 == plan@[i] &&
                (child_bytes@)(pair.0,pair.1).len() == contribution(plan@[i],start,end)
        } by {
            let v = plan@[i];
            assert(child_range::intersects(v,start,end));
            assert(pairs@[i].0 == v);
            assert(Ok::<Option<R>,u8>(Some((record_at@)(v.object))) == Ok(Some(pairs@[i].1)));
            assert(pairs@[i].1 == (record_at@)(v.object));
        }
        sibling_extent(pairs@,plan@,child_bytes@,start,end);
    }
    let out = append_siblings(pairs,Vec::new(),append,child_bytes);
    if let Ok(ref result) = out {
        assert(result@ =~= sibling_bytes(pairs@,child_bytes@));
        assert forall|j:int| 0 <= j < pairs.len() implies
            #[trigger] pairs@[j] == (plan@[j],(record_at@)(plan@[j].object)) by {
            assert(pairs@[j].0 == plan@[j]);
            assert(Ok::<Option<R>,u8>(Some((record_at@)(plan@[j].object))) == Ok(Some(pairs@[j].1)));
        }
    }
    out
}

/// One successful level of reconstruction, with selected visits in read order.
ghost struct RangeLevel {
    depth:nat,
    node:child_range::Visit,
    record:ObjectRecord,
    children:Seq<(child_range::Visit,ObjectRecord)>,
    bytes:Seq<u8>,
}

spec fn level_steps(level:RangeLevel,levels:spec_fn(nat,child_range::Visit,ObjectRecord)->RangeLevel,
    start:u64,end:u64) -> bool
{
    if level.depth == 0 {
        &&& child_range::intersects(level.node,start,end)
        &&& level.record.contents().2.len() == level.node.length
        &&& level.bytes == level.record.contents().2.subrange(
            chunk_range::begin(level.node.base,start),
            chunk_range::limit(level.node.base,end,level.record.contents().2.len()))
    } else {
        &&& child_range::covered(level.children.map_values(
            |pair:(child_range::Visit,ObjectRecord)| pair.0),start,end) == contribution(level.node,start,end)
        &&& level.bytes == sibling_bytes(level.children,
            |v:child_range::Visit,r:ObjectRecord| levels((level.depth-1) as nat,v,r).bytes)
    }
}

/// Reconstruct a finite tree solely from its selected records and leaf payloads.
spec fn reconstructed_bytes(depth:nat,visit:child_range::Visit,record:ObjectRecord,
    children:spec_fn(nat,child_range::Visit,ObjectRecord)->Seq<(child_range::Visit,ObjectRecord)>,
    start:u64,end:u64) -> Seq<u8>
    decreases depth, 0int,
{
    if depth == 0 {
        let data = record.contents().2;
        data.subrange(chunk_range::begin(visit.base,start),chunk_range::limit(visit.base,end,data.len()))
    } else {
        reconstructed_siblings((depth-1) as nat,children(depth,visit,record),children,start,end)
    }
}

spec fn reconstructed_siblings(depth:nat,pairs:Seq<(child_range::Visit,ObjectRecord)>,
    children:spec_fn(nat,child_range::Visit,ObjectRecord)->Seq<(child_range::Visit,ObjectRecord)>,
    start:u64,end:u64) -> Seq<u8>
    decreases depth, pairs.len()+1,
{
    if pairs.len() == 0 { Seq::empty() }
    else {
        reconstructed_siblings(depth,pairs.drop_last(),children,start,end) +
            reconstructed_bytes(depth,pairs.last().0,pairs.last().1,children,start,end)
    }
}

proof fn same_ordered_output(depth:nat,pairs:Seq<(child_range::Visit,ObjectRecord)>,
    actual:spec_fn(child_range::Visit,ObjectRecord)->Seq<u8>,
    children:spec_fn(nat,child_range::Visit,ObjectRecord)->Seq<(child_range::Visit,ObjectRecord)>,
    start:u64,end:u64)
    requires forall|i:int| 0 <= i < pairs.len() ==>
        actual((#[trigger] pairs[i]).0,pairs[i].1) ==
            reconstructed_bytes(depth,pairs[i].0,pairs[i].1,children,start,end),
    ensures sibling_bytes(pairs,actual) == reconstructed_siblings(depth,pairs,children,start,end),
    decreases pairs.len(),
{
    if pairs.len() > 0 {
        let prefix = pairs.drop_last();
        assert forall|i:int| 0 <= i < prefix.len() implies
            actual((#[trigger] prefix[i]).0,prefix[i].1) ==
                reconstructed_bytes(depth,prefix[i].0,prefix[i].1,children,start,end) by {
            assert(prefix[i] == pairs[i]);
        };
        same_ordered_output(depth,prefix,actual,children,start,end);
        assert(pairs.last() == pairs[pairs.len()-1]);
    }
}

/// A successful finite traversal has exactly the bytes reconstructed from its leaves.
proof fn nested_bytes(depth:nat,node:child_range::Visit,record:ObjectRecord,
    levels:spec_fn(nat,child_range::Visit,ObjectRecord)->RangeLevel,
    reached:spec_fn(nat,child_range::Visit,ObjectRecord)->bool,start:u64,end:u64)
    requires reached(depth,node,record),
        forall|d:nat,v:child_range::Visit,r:ObjectRecord| d <= depth && #[trigger] reached(d,v,r) ==> {
            let level = levels(d,v,r);
            &&& level.depth == d && level.node == v && level.record == r
            &&& level_steps(level,levels,start,end)
            &&& (d > 0 ==> forall|i:int| 0 <= i < level.children.len() ==> {
                let pair = #[trigger] level.children[i];
                reached((d-1) as nat,pair.0,pair.1)
            })
        },
    ensures levels(depth,node,record).bytes == reconstructed_bytes(depth,node,record,
        |d:nat,v:child_range::Visit,r:ObjectRecord| levels(d,v,r).children,start,end),
    decreases depth,
{
    let level = levels(depth,node,record);
    assert(level_steps(level,levels,start,end));
    let children = |d:nat,v:child_range::Visit,r:ObjectRecord| levels(d,v,r).children;
    reveal_with_fuel(reconstructed_bytes,2);
    if depth > 0 {
        let below = (depth-1) as nat;
        let actual = |v:child_range::Visit,r:ObjectRecord| levels(below,v,r).bytes;
        let expected = |v:child_range::Visit,r:ObjectRecord| reconstructed_bytes(below,v,r,children,start,end);
        assert forall|i:int| 0 <= i < level.children.len() implies
            actual((#[trigger] level.children[i]).0,level.children[i].1)
                == expected(level.children[i].0,level.children[i].1) by {
            let pair = level.children[i];
            assert(reached(below,pair.0,pair.1));
            nested_bytes(below,pair.0,pair.1,levels,reached,start,end);
        };
        same_ordered_output(below,level.children,actual,children,start,end);
        assert(level.bytes == sibling_bytes(level.children,actual));
        assert(children(depth,node,record) == level.children);
    } else {
        assert(level.record == record && level.node == node && level.depth == 0);
        assert(level.bytes == reconstructed_bytes(depth,node,record,children,start,end));
    }
}

/// A finite chain of successful decoded inner steps and validated leaves
/// preserves the exact range length through every level.
proof fn nested_extent(depth:nat,node:child_range::Visit,record:ObjectRecord,
    levels:spec_fn(nat,child_range::Visit,ObjectRecord)->RangeLevel,
    reached:spec_fn(nat,child_range::Visit,ObjectRecord)->bool,start:u64,end:u64)
    requires start <= end, reached(depth,node,record),
        forall|d:nat,v:child_range::Visit,r:ObjectRecord| d <= depth && #[trigger] reached(d,v,r) ==> {
            let level = levels(d,v,r);
            &&& level.depth == d && level.node == v && level.record == r
            &&& level_steps(level,levels,start,end)
            &&& (d > 0 ==> forall|i:int| 0 <= i < level.children.len() ==> {
                let pair = #[trigger] level.children[i];
                reached((d-1) as nat,pair.0,pair.1)
            })
        },
    ensures levels(depth,node,record).bytes.len() == contribution(node,start,end),
    decreases depth,
{
    let level = levels(depth,node,record);
    assert(level_steps(level,levels,start,end));
    if depth == 0 {
        assert(child_range::intersects(node,start,end));
        leaf_extent(node,record,start,end);
    } else {
        let below = (depth-1) as nat;
        let pairs = level.children;
        let plan = pairs.map_values(|pair:(child_range::Visit,ObjectRecord)| pair.0);
        let bytes = |v:child_range::Visit,r:ObjectRecord| levels(below,v,r).bytes;
        assert forall|i:int| 0 <= i < plan.len() implies {
            let pair = #[trigger] pairs[i];
            pair.0 == plan[i] && bytes(pair.0,pair.1).len() == contribution(plan[i],start,end)
        } by {
            let pair = pairs[i];
            assert(reached(below,pair.0,pair.1));
            nested_extent(below,pair.0,pair.1,levels,reached,start,end);
        }
        sibling_extent(pairs,plan,bytes,start,end);
    }
}

/// Tie a selected visit to its admitted reference and file profile.
pub(super) open spec fn selected_child(record:ObjectRecord,visit:child_range::Visit,capacity:u64,
    bounds:(u32,u32),ends_file:bool,range:(u64,u64)) -> bool
{
    child_range::selected_child(record,visit,capacity,bounds,ends_file,range)
}

/// Compose native admission, range selection, and the actual batch interface.
pub(super) fn load_admitted_tree<R,E,B>(record:&ObjectRecord,version:ObjectFormatVersion,node:child_range::Visit,
    fanout:usize,capacity:u64,bounds:(u32,u32),ends_file:bool,range:(u64,u64),read:B,
    admitted:Ghost<spec_fn(ObjectId,R)->bool>)
    -> (out:Option<Vec<(child_range::Visit,R)>>)
    where B:FnOnce(Vec<ObjectId>)->Result<Vec<Option<R>>,E>,
    requires forall|ids:Vec<ObjectId>| #[trigger] read.requires((ids,)),
        forall|ids:Vec<ObjectId>,rows:Vec<Option<R>>,i:int|
            #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> (admitted@)(ids@[i],rows@[i].unwrap()),
    ensures out matches Some(loaded) ==> {
        let r = record.contents();
        let plan = loaded@.map_values(|entry:(child_range::Visit,R)| entry.0);
        &&& child_range::tree_record(*record,version)
        &&& child_range::declared_tree(r.2,r.3.len(),node.length,node.chunks,fanout)
        &&& (range.0 <= range.1 ==> child_range::covered(plan,range.0,range.1)
            == contribution(node,range.0,range.1))
        &&& forall|i:int| 0 <= i < loaded.len() ==> {
            let pair = #[trigger] loaded@[i];
            &&& selected_child(*record,pair.0,capacity,bounds,ends_file,range)
            &&& (admitted@)(pair.0.object,pair.1)
        }
    },
{
    let shape = child_range::RangeShape {
        logical_bytes:node.length,chunk_count:node.chunks,tree_depth:0,profile:(),ends_file,
    };
    let Ok((_,loaded)) = child_range::load_tree(record,version,&shape,(fanout,capacity,bounds),(node.base,range),read)
        else { return None; };
    proof {
        if loaded.len() > 0 {
            let visits = loaded@.map_values(|entry:(child_range::Visit,R)| entry.0);
            let (ids,rows) = choose|ids:Vec<ObjectId>,rows:Vec<Option<R>>|
                ids@ == child_range::keys(visits) && #[trigger] read.ensures((ids,),Ok(rows))
                && rows.len() == loaded.len()
                && forall|i:int| 0 <= i < loaded.len() ==> #[trigger] rows@[i] == Some(loaded@[i].1);
            assert forall|i:int| 0 <= i < loaded.len() implies {
                let pair = #[trigger] loaded@[i];
                (admitted@)(pair.0.object,pair.1)
            } by {
                assert(visits[i] == loaded@[i].0);
                assert(ids@[i] == visits[i].object);
                assert(rows@[i] == Some(loaded@[i].1));
            }
        }
    }
    Some(loaded)
}
}

include!("hosted_chunk_range_append.rs");
