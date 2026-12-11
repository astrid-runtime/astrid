//! A range spanning adjacent children emits the left suffix followed by the right prefix.
use crate::{ObjectId, ObjectRecord, ObjectFormatVersion, child_range, chunk_range};
use vstd::prelude::*;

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

fn load_visits<R,E,L>(plan:&[child_range::Visit], read:L,
    expected:Ghost<spec_fn(ObjectId)->Result<Option<R>,E>>)
    -> (out:Result<Vec<(child_range::Visit,R)>,child_range::LoadError<E>>)
    where L:Fn(ObjectId)->Result<Option<R>,E>,
    requires forall|id:ObjectId| #[trigger] read.requires((id,)),
        forall|id:ObjectId,result:Result<Option<R>,E>|
            #[trigger] read.ensures((id,),result) ==> result == (expected@)(id),
    ensures out matches Ok(pairs) ==> pairs.len() == plan.len() &&
        forall|i:int| 0 <= i < plan.len() ==> #[trigger] pairs@[i].0 == plan@[i] &&
            (expected@)(plan@[i].object) == Ok(Some(pairs@[i].1)),
{
    let batch = |ids:Vec<ObjectId>| -> (result:Result<Vec<Option<R>>,E>)
        ensures result matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < ids.len() ==> (expected@)(#[trigger] ids@[i]) == Ok(rows@[i]),
        {
            let result = child_range::read_in_order(&ids, read);
            proof {
                if let Ok(rows) = &result {
                    assert forall|i:int| 0 <= i < ids.len() implies
                        (expected@)(#[trigger] ids@[i]) == Ok(rows@[i]) by {
                        assert(read.ensures((ids@[i],), Ok(rows@[i])));
                    }
                }
            }
            result
        };
    let out = child_range::load(plan, batch);
    proof {
        if let Ok(pairs) = &out {
            if plan.len() > 0 {
                let (ids, rows) = choose|ids:Vec<ObjectId>,rows:Vec<Option<R>>|
                    ids@ == child_range::keys(plan@) &&
                    #[trigger] batch.ensures((ids,),Ok(rows)) && rows.len() == pairs.len() &&
                    forall|i:int| 0 <= i < pairs.len() ==> #[trigger] pairs@[i].0 == plan@[i] &&
                        rows@[i] == Some(pairs@[i].1);
                assert forall|i:int| 0 <= i < plan.len() implies
                    #[trigger] pairs@[i].0 == plan@[i] &&
                    (expected@)(plan@[i].object) == Ok(Some(pairs@[i].1)) by {
                    assert(ids@[i] == plan@[i].object);
                    assert((expected@)(ids@[i]) == Ok(rows@[i]));
                }
            }
        }
    }
    out
}

/// Compose the native ordered batch with its staged-or-owner-scoped source.
/// Duplicate visits remain distinct positions, each with its selected record.
fn load_owner_visits<E,L>(
    plan: &[child_range::Visit], owner: u64,
    staged: &std::collections::BTreeMap<ObjectId,ObjectRecord>, engine: L,
    expected: Ghost<spec_fn(ObjectId)->Option<ObjectRecord>>,
) -> (out: Result<Vec<(child_range::Visit,std::sync::Arc<ObjectRecord>)>,
    child_range::LoadError<crate::record_source::Error<E>>>)
    where L: Fn(&u64,ObjectId)->Result<Option<std::sync::Arc<ObjectRecord>>,E> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,id:ObjectId| #[trigger] engine.requires((p,id)),
        forall|p:&u64,id:ObjectId,r:std::sync::Arc<ObjectRecord>|
            #[trigger] engine.ensures((p,id),Ok(Some(r))) ==> *p == owner && (expected@)(id) == Some(*r),
    ensures out matches Ok(rows) ==> rows.len() == plan.len() &&
        forall|i:int| 0 <= i < rows.len() ==> #[trigger] rows@[i].0 == plan@[i] &&
            if staged@.contains_key(plan@[i].object) {
                rows@[i].1.same_contents(&staged@[plan@[i].object])
            } else { (expected@)(plan@[i].object) == Some(*rows@[i].1) },
{
    let read = |id: ObjectId| -> (out: Result<Option<std::sync::Arc<ObjectRecord>>,crate::record_source::Error<E>>)
        ensures out matches Ok(Some(r)) ==> if staged@.contains_key(id) {
            r.same_contents(&staged@[id])
        } else { (expected@)(id) == Some(*r) },
    { Ok(Some(crate::record_source::load(staged,&owner,id,crate::record_source::shared,engine)?)) };
    let batch = |ids: Vec<ObjectId>| -> (out: Result<Vec<Option<std::sync::Arc<ObjectRecord>>>,crate::record_source::Error<E>>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < rows.len() && #[trigger] rows@[i].is_some() ==>
                (if staged@.contains_key(ids@[i]) { rows@[i].unwrap().same_contents(&staged@[ids@[i]]) }
                    else { (expected@)(ids@[i]) == Some(*rows@[i].unwrap()) }),
    {
        let result = child_range::read_in_order(&ids,read);
        proof {
            if let Ok(rows) = &result {
                assert forall|i:int| 0 <= i < rows.len() && #[trigger] rows@[i].is_some() implies
                    (if staged@.contains_key(ids@[i]) { rows@[i].unwrap().same_contents(&staged@[ids@[i]]) }
                        else { (expected@)(ids@[i]) == Some(*rows@[i].unwrap()) }) by {
                    assert(read.ensures((ids@[i],),Ok(rows@[i])));
                }
            }
        }
        result
    };
    let out = child_range::load(plan,batch);
    proof {
        if let Ok(pairs) = &out {
            if plan.len() > 0 {
                let (ids,rows) = choose|ids:Vec<ObjectId>,rows:Vec<Option<std::sync::Arc<ObjectRecord>>>|
                    ids@ == child_range::keys(plan@) && #[trigger] batch.ensures((ids,),Ok(rows)) && rows.len() == pairs.len()
                    && forall|i:int| 0 <= i < pairs.len() ==> #[trigger] pairs@[i].0 == plan@[i] && rows@[i] == Some(pairs@[i].1);
                assert forall|i:int| 0 <= i < pairs.len() implies #[trigger] pairs@[i].0 == plan@[i] &&
                    if staged@.contains_key(plan@[i].object) {pairs@[i].1.same_contents(&staged@[plan@[i].object])}
                    else {(expected@)(plan@[i].object) == Some(*pairs@[i].1)} by {
                    assert(ids@[i] == plan@[i].object);
                    assert(pairs@[i].0 == plan@[i]);
                    assert(rows@[i] == Some(pairs@[i].1));
                }
            }
        }
    }
    out
}

/// A recursive step decreases the depth and carries the exact selected record.
fn recursive_child_context<R>(depth:u32,parent_ends:bool,visit:child_range::Visit,record:R,count:usize)
    -> (out:child_range::Child<R>)
    requires depth > 0, visit.index < count,
    ensures out.visit == visit, out.record == record,
        out.depth as int+1 == depth,
        out.ends_file == (parent_ends && visit.index as int+1==count),
{
    child_range::recursive_child(visit,record,depth,parent_ends,count)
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
spec fn sibling_bytes<R>(pairs:Seq<(child_range::Visit,R)>,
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

spec fn contribution(v:child_range::Visit,start:u64,end:u64) -> int {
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

/// The staged record wins at its exact key. A cache miss uses the record
/// supplied by the engine for the captured owner and requested object.
spec fn owner_payload(staged:Map<ObjectId,ObjectRecord>,
    expected:spec_fn(ObjectId)->Option<ObjectRecord>,id:ObjectId) -> Seq<u8>
{
    if staged.contains_key(id) { staged[id].contents().2 }
    else if let Some(record) = expected(id) { record.contents().2 }
    else { Seq::empty() }
}

spec fn payload_slice(visit:child_range::Visit,payload:Seq<u8>,start:u64,end:u64) -> Seq<u8> {
    payload.subrange(chunk_range::begin(visit.base,start),
        chunk_range::limit(visit.base,end,payload.len()))
}

proof fn same_sibling_bytes<R>(pairs:Seq<(child_range::Visit,R)>,
    left:spec_fn(child_range::Visit,R)->Seq<u8>,right:spec_fn(child_range::Visit,R)->Seq<u8>)
    requires forall|i:int| 0 <= i < pairs.len() ==> {
        let pair = #[trigger] pairs[i];
        left(pair.0,pair.1) == right(pair.0,pair.1)
    },
    ensures sibling_bytes(pairs,left) == sibling_bytes(pairs,right),
    decreases pairs.len(),
{
    if pairs.len() > 0 {
        let prior = pairs.drop_last();
        assert forall|i:int| 0 <= i < prior.len() implies {
            let pair = #[trigger] prior[i];
            left(pair.0,pair.1) == right(pair.0,pair.1)
        } by {
            assert(prior[i] == pairs[i]);
            assert(left(pairs[i].0,pairs[i].1) == right(pairs[i].0,pairs[i].1));
        }
        same_sibling_bytes(prior,left,right);
        let i = pairs.len() as int-1;
        assert(pairs.last() == pairs[i]);
        assert(left(pairs[i].0,pairs[i].1) == right(pairs[i].0,pairs[i].1));
    }
}

spec fn owner_sibling_bytes(pairs:Seq<(child_range::Visit,std::sync::Arc<ObjectRecord>)>,
    staged:Map<ObjectId,ObjectRecord>,expected:spec_fn(ObjectId)->Option<ObjectRecord>,
    start:u64,end:u64) -> Seq<u8>
{
    sibling_bytes(pairs,|v:child_range::Visit,_r:std::sync::Arc<ObjectRecord>|
        payload_slice(v,owner_payload(staged,expected,v.object),start,end))
}

/// Join the production owner-scoped batch to its exact bytes before release.
fn owner_leaf_range<E,L>(plan:&[child_range::Visit],owner:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,engine:L,
    expected:Ghost<spec_fn(ObjectId)->Option<ObjectRecord>>,version:ObjectFormatVersion,
    start:u64,end:u64,length:usize) -> (out:Result<Vec<u8>,chunk_range::Error>)
    where L:Fn(&u64,ObjectId)->Result<Option<std::sync::Arc<ObjectRecord>>,E> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|p:&u64,id:ObjectId| #[trigger] engine.requires((p,id)),
        forall|p:&u64,id:ObjectId,r:std::sync::Arc<ObjectRecord>|
            #[trigger] engine.ensures((p,id),Ok(Some(r))) ==> *p == owner && (expected@)(id) == Some(*r),
    ensures out matches Ok(bytes) ==> bytes.len() == length &&
        (exists|pairs:Seq<(child_range::Visit,std::sync::Arc<ObjectRecord>)>|
            #[trigger] owner_sibling_bytes(pairs,staged@,expected@,start,end) == bytes@ &&
            pairs.map_values(|pair:(child_range::Visit,std::sync::Arc<ObjectRecord>)| pair.0) == plan@),
{
    let Ok(pairs) = load_owner_visits(plan,owner,staged,engine,expected) else {
        return Err(chunk_range::Error::Outside);
    };
    let ghost actual = |v:child_range::Visit,r:std::sync::Arc<ObjectRecord>|
        payload_slice(v,r.contents().2,start,end);
    let ghost selected = |v:child_range::Visit,_r:std::sync::Arc<ObjectRecord>|
        payload_slice(v,owner_payload(staged@,expected@,v.object),start,end);
    proof {
        assert forall|i:int| 0 <= i < pairs.len() implies {
            let pair = #[trigger] pairs@[i];
            actual(pair.0,pair.1) == selected(pair.0,pair.1)
        } by {
            let pair = pairs@[i];
            assert(pair.0 == plan@[i]);
            if staged@.contains_key(pair.0.object) {
                assert(pair.1.same_contents(&staged@[pair.0.object]));
            } else {
                assert((expected@)(pair.0.object) == Some(*pair.1));
            }
        }
        same_sibling_bytes(pairs@,actual,selected);
        assert(pairs@.map_values(|pair:(child_range::Visit,std::sync::Arc<ObjectRecord>)| pair.0) =~= plan@);
    }
    let visit = |mut bytes:Vec<u8>,v:child_range::Visit,r:std::sync::Arc<ObjectRecord>|
        -> (out:Result<Vec<u8>,chunk_range::Error>)
        ensures out matches Ok(next) ==> next@ == bytes@ + actual(v,r),
    {
        let chunk = chunk_range::Chunk::from_record(&*r,version,v.length,v.chunks,0)
            .ok_or(chunk_range::Error::Outside)?;
        let ghost prefix = bytes@;
        let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
        assert(output.snapshot() == chunk_range::Output::Bytes(prefix));
        chunk_range::emit(&chunk,v.base,start,end,&mut output)?;
        let chunk_range::RangeOutput::Buffer(bytes) = output else {
            assert(false);
            return Err(chunk_range::Error::Outside);
        };
        Ok(bytes.clone())
    };
    let mut bytes = append_siblings(pairs,Vec::new(),visit,Ghost(actual))?;
    let ghost assembled = bytes@;
    assert(assembled =~= owner_sibling_bytes(pairs@,staged@,expected@,start,end));
    let output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(assembled));
    chunk_range::RangeOutput::complete(&output,length,(),
        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    Ok(bytes.clone())
}

/// Use the staged record or the captured authenticated index for leaf readback.
fn indexed_leaf_range<D,M,H,I>(visit:child_range::Visit,owner:&u64,generation:u64,current:u64,
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,
    cache_owner:u64,cache_key:ObjectId,cached:std::sync::Arc<ObjectRecord>,
    lifecycle:u8,recovery:Result<(),u8>,tick:u64,projection:u64,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,version:ObjectFormatVersion,start:u64,end:u64,length:usize)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(bytes) ==> {
        let id = visit.object;
        &&& bytes.len() == length
        &&& if staged@.contains_key(id) {
            bytes@ == payload_slice(visit,staged@[id].contents().2,start,end)
        } else if cache_owner == *owner && cache_key == id {
            bytes@ == payload_slice(visit,cached.contents().2,start,end)
        } else if pending@.contains_key(id) {
            &&& generation == current && (current_pending@.contains_key(id) || current_index@.contains_key(id))
            &&& bytes@ == payload_slice(visit,pending@[id].record.contents().2,start,end)
        } else {
            &&& index@.contains_key(id) && reader.generation == generation
            &&& exists|record:ObjectRecord,body:Vec<u8>|
            #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
            && body@ == reader.file.image().subrange(index@[id].offset as int+52,
                index@[id].offset as int+52+index@[id].payload_len)
            && bytes@ == payload_slice(visit,record.contents().2,start,end)
            && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest())
        }
    },
{
    let id = visit.object;
    let engine = |captured_owner:&u64,key:ObjectId|
        -> (out:Result<Option<ObjectRecord>,chunk_range::Error>)
        requires captured_owner == owner, key == id, !staged@.contains_key(key),
        ensures out matches Ok(Some(owned)) ==> if cache_owner == *captured_owner && cache_key == key {
            owned.same_contents(&*cached)
        } else if pending@.contains_key(key) {
            &&& generation == current && (current_pending@.contains_key(key) || current_index@.contains_key(key))
            &&& owned.same_contents(&*pending@[key].record)
        } else {
            &&& index@.contains_key(key) && reader.generation == generation
            &&& exists|record:ObjectRecord,body:Vec<u8>|
                #[trigger] owned.same_contents(&record)
                && #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
                && body@ == reader.file.image().subrange(index@[key].offset as int+52,
                    index@[key].offset as int+52+index@[key].payload_len)
                && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == key.digest())
        },
    {
        let warm = crate::hosted_batch_slots::attached_cache_read_preserves_record(
            cache_owner,*captured_owner,cache_key,key,cached,lifecycle,recovery,tick,projection,
        ).map_err(|_| chunk_range::Error::Outside)?;
        if let Some(record) = warm { return Ok(Some(record)); }
        assert(cache_owner != *captured_owner || cache_key != key);
        if pending.contains_key(&key) {
            let Ok(attempt) = crate::hosted_batch_slots::pending_attempt_preserves_owned_record(
                captured_owner,key,generation,current,pending,index,current_pending,current_index,
            ) else { return Err(chunk_range::Error::Outside); };
            return match crate::read_admission::finish_attempt(attempt) {
                core::ops::ControlFlow::Break(Some((_owner,_key,record))) => Ok(Some(record)),
                _ => Err(chunk_range::Error::Outside),
            };
        }
        let Ok(attempt) = crate::hosted_batch_slots::captured_index_selects_the_authenticated_record(
            captured_owner,key,generation,pending,index,reader,format,hash,identify,
        ) else { return Err(chunk_range::Error::Outside); };
        match crate::read_admission::finish_attempt(attempt) {
            core::ops::ControlFlow::Break(record) => Ok(record),
            core::ops::ControlFlow::Continue(()) => Err(chunk_range::Error::Outside),
        }
    };
    let copy = |record:&ObjectRecord| -> (out:ObjectRecord)
        ensures out.same_contents(record),
    { record.owned_record() };
    let read = |captured_owner:&u64,key:ObjectId|
        -> (out:Result<Option<ObjectRecord>,chunk_range::Error>)
        requires captured_owner == owner, key == id,
        ensures !staged@.contains_key(key) ==> engine.ensures((captured_owner,key),out),
    {
        if staged.contains_key(&key) { Ok(None) } else { engine(captured_owner,key) }
    };
    let Ok(owned) = crate::record_source::load(staged,owner,id,copy,read)
        else { return Err(chunk_range::Error::Outside); };
    proof {
        if staged@.contains_key(id) {
            assert(copy.ensures((&staged@[id],),owned));
            assert(owned.same_contents(&staged@[id]));
        } else {
            assert(read.ensures((owner,id),Ok(Some(owned))));
            assert(engine.ensures((owner,id),Ok(Some(owned))));
        }
    }
    let chunk = chunk_range::Chunk::from_record(&owned,version,visit.length,visit.chunks,0)
        .ok_or(chunk_range::Error::Outside)?;
    let mut bytes = Vec::new();
    let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(Seq::empty()));
    chunk_range::emit(&chunk,visit.base,start,end,&mut output)?;
    chunk_range::RangeOutput::complete(&output,length,(),
        || -> (error:chunk_range::Error) ensures error is Outside, { chunk_range::Error::Outside })?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    let out = bytes.clone();
    assert(out@ == payload_slice(visit,owned.contents().2,start,end));
    proof {
        if !staged@.contains_key(id) && (cache_owner != *owner || cache_key != id)
            && !pending@.contains_key(id) {
            let (record,body) = choose|record:ObjectRecord,body:Vec<u8>|
                #[trigger] owned.same_contents(&record)
                && #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
                && body@ == reader.file.image().subrange(index@[id].offset as int+52,
                    index@[id].offset as int+52+index@[id].payload_len)
                && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest());
            assert(out@ == payload_slice(visit,record.contents().2,start,end));
            assert(crate::verified_record::record_at(body@,40,format.scheme,record));
        }
    }
    Ok(out)
}

/// Read a leaf after authenticating and retaining it under its owner and key.
fn retained_leaf_range<D,M,H,I>(visit:child_range::Visit,owner:u64,requester:u64,request:ObjectId,
    generation:u64,current:u64,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,version:ObjectFormatVersion,start:u64,end:u64,
    lifecycle:u8,recovery:Result<(),u8>) -> (out:Result<Vec<u8>,chunk_range::Error>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),vstd::std_specs::btree::btree_map_inv(current_index),
        !pending@.contains_key(visit.object),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(bytes) ==> {
        let id = visit.object;
        &&& requester == owner && request == id
        &&& generation == current && generation == reader.generation
        &&& index@.contains_key(id)
        &&& (current_pending@.contains_key(id) || current_index@.contains_key(id))
        &&& exists|record:ObjectRecord,body:Vec<u8>|
            #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
            && body@ == reader.file.image().subrange(index@[id].offset as int+52,
                index@[id].offset as int+52+index@[id].payload_len)
            && bytes@ == payload_slice(visit,record.contents().2,start,end)
            && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest())
    },
{
    let id = visit.object;
    let Ok(crate::read_admission::Attempt::Found(owned)) =
        crate::hosted_batch_slots::captured_index_selects_the_authenticated_record(
            &owner,id,generation,pending,index,reader,format,hash,identify,
        ) else { return Err(chunk_range::Error::Outside); };
    let Some((resident_owner,resident_key,resident)) = crate::read_admission::retain_indexed(
        &owner,id,(generation,current),owned,current_index,current_pending,
        |p:&u64,key:ObjectId,record:ObjectRecord| -> (out:(u64,ObjectId,std::sync::Arc<ObjectRecord>))
            ensures out.0 == *p && out.1 == key && *out.2 == record,
        { (*p,key,std::sync::Arc::new(record)) },
    ) else { return Err(chunk_range::Error::Outside); };
    let Ok(Some(cached)) = crate::hosted_batch_slots::attached_cache_read_preserves_record(
        resident_owner,requester,resident_key,request,resident,lifecycle,recovery,0,0,
    ) else { return Err(chunk_range::Error::Outside); };
    let ghost (record,body) = choose|record:ObjectRecord,body:Vec<u8>|
        #[trigger] owned.same_contents(&record)
        && #[trigger] crate::verified_record::record_at(body@,40,format.scheme,record)
        && body@ == reader.file.image().subrange(index@[id].offset as int+52,
            index@[id].offset as int+52+index@[id].payload_len)
        && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest());
    let chunk = chunk_range::Chunk::from_record(&cached,version,visit.length,visit.chunks,0)
        .ok_or(chunk_range::Error::Outside)?;
    let mut bytes = Vec::new();
    let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
    assert(output.snapshot() == chunk_range::Output::Bytes(Seq::empty()));
    chunk_range::emit(&chunk,visit.base,start,end,&mut output)?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else {
        assert(false);
        return Err(chunk_range::Error::Outside);
    };
    let result = bytes.clone();
    assert(result@ == payload_slice(visit,record.contents().2,start,end));
    assert(crate::verified_record::record_at(body@,40,format.scheme,record));
    Ok(result)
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

/// The production output gate releases its result only for the actual buffer
/// length, and the count-only validation mode applies the same rule.
fn finish_range<T>(output:&chunk_range::RangeOutput,expected:usize,result:T)
    -> (out:Result<T,u8>)
    ensures out == if expected == output.snapshot().written() { Ok(result) } else { Err(7u8) },
{
    chunk_range::RangeOutput::complete(output,expected,result,
        || -> (error:u8) ensures error == 7u8, { 7u8 })
}

/// Follow ordered batch loading through validation and release of a crossing range.
fn crossing<L>(children:&[(ObjectId,u64,u64)], version:ObjectFormatVersion, load:L,
    from:u64, to:u64, table:Ghost<spec_fn(ObjectId)->ObjectRecord>)
    -> (out:Result<Vec<u8>,chunk_range::Error>)
    where L:Fn(ObjectId)->ObjectRecord,
    requires children.len() == 2, children@[0].1 + children@[1].1 <= u64::MAX,
        from < children@[0].1 < to <= children@[0].1 + children@[1].1,
        to - from <= usize::MAX,
        forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|id:ObjectId,r:ObjectRecord| #[trigger] load.ensures((id,),r) ==> r == (table@)(id),
        forall|i:int| 0 <= i < 2 ==> chunk_range::valid((table@)(#[trigger] children@[i].0),
            version,children@[i].1,children@[i].2,0),
    ensures out matches Ok(bytes) ==> bytes@ ==
        (table@)(children@[0].0).contents().2.skip(from as int) +
        (table@)(children@[1].0).contents().2.take(to - children@[0].1),
        out matches Ok(bytes) ==> bytes.len() == to - from,

{
    let ghost xs = children@;
    proof {
        assert(xs.drop_last() =~= seq![xs[0]]);
        assert(xs.drop_last().drop_last() =~= Seq::empty());
        reveal_with_fuel(child_range::length,3);
        reveal_with_fuel(child_range::visits,3);
    }
    let plan = child_range::select(children,0,from,to).unwrap();
    let read = |object: ObjectId| -> (out: Result<Option<ObjectRecord>,u8>)
        ensures out == Ok(Some((table@)(object))),
    { Ok(Some(load(object))) };
    let loaded = load_visits(&plan, read,
        Ghost(|object:ObjectId| Ok::<Option<ObjectRecord>,u8>(Some((table@)(object)))));
    let Ok(records) = loaded else { return Err(chunk_range::Error::Outside); };
    let (left,a) = &records[0];
    let (right,b) = &records[1];
    let first = chunk_range::Chunk::from_record(a, version,left.length,left.chunks,0).unwrap();
    let second = chunk_range::Chunk::from_record(b, version,right.length,right.chunks,0).unwrap();
    let (first_base, first) = child_range::descend((*left, first),
        |visit:child_range::Visit, chunk:chunk_range::Chunk| -> (out:Result<(u64,chunk_range::Chunk),chunk_range::Error>)
            ensures out == Ok((visit.base,chunk)),
        { Ok((visit.base,chunk)) },
    )?;
    let (second_base, second) = child_range::descend((*right, second),
        |visit:child_range::Visit, chunk:chunk_range::Chunk| -> (out:Result<(u64,chunk_range::Chunk),chunk_range::Error>)
            ensures out == Ok((visit.base,chunk)),
        { Ok((visit.base,chunk)) },
    )?;
    let mut bytes = Vec::new();
    let mut output = chunk_range::RangeOutput::Buffer(&mut bytes);
    chunk_range::emit(&first,first_base,from,to,&mut output)?;
    chunk_range::emit(&second,second_base,from,to,&mut output)?;
    let chunk_range::RangeOutput::Buffer(bytes) = output else { assert(false); return Err(chunk_range::Error::Outside); };
    assert(a.contents().2.subrange(from as int,a.contents().2.len() as int) =~= a.contents().2.skip(from as int));
    assert(b.contents().2.subrange(0,to - right.base) =~= b.contents().2.take(to - right.base));
    let expected = to.saturating_sub(from) as usize;
    crate::file_wire::complete_range(expected, bytes.len(), bytes.clone(),
        || -> (error: chunk_range::Error) ensures error == chunk_range::Error::Outside,
        { chunk_range::Error::Outside },
    )
}
}
