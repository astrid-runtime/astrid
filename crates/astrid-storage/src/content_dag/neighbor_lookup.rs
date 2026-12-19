//! Select and validate the immutable chunk covering a requested neighbor byte.
use super::chunk_range::{AdmissionError, Chunk, Error, LoadedChunk, TreeStep};
#[cfg(verus_keep_ghost)]
use super::chunk_range::{max_profile_bytes, min_profile_bytes, valid};
use super::{ObjectFormatVersion, ObjectId, ObjectRecord};
use std::sync::Arc;
use vstd::prelude::*;

verus! {
/// Append the exact parent and child position carried by a point descent.
pub(super) fn push_tree_step(path:Vec<TreeStep>,tree:ObjectId,index:usize,count:usize)
    -> (out:Result<Vec<TreeStep>,Error>)
    ensures match out {
        Ok(next) => index <= u16::MAX && count <= u16::MAX
            && next@ == path@.push(TreeStep {tree,child_index:index as u16,child_count:count as u16}),
        Err(error) => error is Overflow && (index > u16::MAX || count > u16::MAX),
    },
{
    let Ok(child_index) = u16::try_from(index) else { return Err(Error::Overflow); };
    let Ok(child_count) = u16::try_from(count) else { return Err(Error::Overflow); };
    let mut next = path;
    next.push(TreeStep { tree,child_index,child_count });
    Ok(next)
}

pub(super) struct OffsetPosition<P> {
    pub(super) object:ObjectId,
    pub(super) shape:super::child_range::RangeShape<P>,
    pub(super) base:u64,
    pub(super) path:Vec<TreeStep>,
}

pub(super) enum OffsetStep<P> { Next(OffsetPosition<P>), Leaf(LoadedChunk) }

pub(super) open spec fn offset_history<P,R,E,Load,Step>(
    root:OffsetPosition<P>,target:u64,load:Load,step:Step,chunk:LoadedChunk,
    nodes:Seq<OffsetPosition<P>>,records:Seq<R>,
) -> bool
    where Load:Fn(ObjectId)->Result<R,E>, Step:Fn(OffsetPosition<P>,u64,R)->Result<OffsetStep<P>,E>,
{
    nodes.len() > 0 && nodes[0] == root && nodes.len() == records.len()
    && (forall|i:int| 0 <= i < nodes.len() ==> #[trigger] load.ensures((nodes[i].object,),Ok(records[i])))
    && (forall|i:int| 0 <= i < nodes.len()-1 ==> #[trigger]
        step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))))
    && step.ensures((nodes.last(),target,records.last()),Ok(OffsetStep::Leaf(chunk)))
}

/// Walk a point lookup from the supplied root through each exact returned child.
pub(super) fn walk_offset<P,R,E,Load,Step>(
    root:OffsetPosition<P>,target:u64,load:Load,step:Step,
) -> (out:Result<LoadedChunk,E>)
    where Load:Fn(ObjectId)->Result<R,E>, Step:Fn(OffsetPosition<P>,u64,R)->Result<OffsetStep<P>,E>,
    requires forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|node:OffsetPosition<P>,record:R| #[trigger] load.ensures((node.object,),Ok(record))
            ==> step.requires((node,target,record)),
        forall|node:OffsetPosition<P>,record:R,next:OffsetPosition<P>|
            #[trigger] step.ensures((node,target,record),Ok(OffsetStep::Next(next)))
            ==> next.shape.tree_depth < node.shape.tree_depth,
    ensures out.is_ok() ==> (exists|nodes:Seq<OffsetPosition<P>>,records:Seq<R>| #[trigger]
        offset_history(root,target,load,step,out->Ok_0,nodes,records)),
{
    let mut current = root;
    let ghost mut nodes = seq![root];
    let ghost mut records = Seq::<R>::empty();
    loop
        invariant nodes.len() > 0, nodes[0] == root, nodes.last() == current, nodes.len() == records.len()+1,
            forall|i:int| 0 <= i < records.len() ==> #[trigger] load.ensures((nodes[i].object,),Ok(records[i])),
            forall|i:int| 0 <= i < records.len() ==> #[trigger]
                step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))),
            forall|id:ObjectId| #[trigger] load.requires((id,)),
            forall|node:OffsetPosition<P>,record:R| #[trigger] load.ensures((node.object,),Ok(record))
                ==> step.requires((node,target,record)),
            forall|node:OffsetPosition<P>,record:R,next:OffsetPosition<P>|
                #[trigger] step.ensures((node,target,record),Ok(OffsetStep::Next(next)))
                ==> next.shape.tree_depth < node.shape.tree_depth,
        decreases current.shape.tree_depth,
    {
        let record = load(current.object)?;
        let action = step(current,target,record)?;
        proof {
            let prior = records;
            records = prior.push(record);
            assert forall|i:int| 0 <= i < records.len() implies #[trigger]
                load.ensures((nodes[i].object,),Ok(records[i])) by {
                if i < prior.len() { assert(records[i] == prior[i]); }
                else { assert(nodes[i] == current && records[i] == record); }
            }
            assert forall|i:int| 0 <= i < nodes.len()-1 implies #[trigger]
                step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))) by {
                assert(records[i] == prior[i]);
            }
        }
        match action {
            OffsetStep::Leaf(chunk) => {
                proof {
                    let result:Result<LoadedChunk,E> = Ok(chunk);
                    assert(result->Ok_0 == chunk);
                    assert(records.last() == record);
                    assert(offset_history(root,target,load,step,result->Ok_0,nodes,records));
                }
                return Ok(chunk);
            },
            OffsetStep::Next(next) => {
                proof {
                    let prior = nodes;
                    nodes = prior.push(next);
                    assert forall|i:int| 0 <= i < records.len() implies #[trigger]
                        load.ensures((nodes[i].object,),Ok(records[i])) by { assert(nodes[i] == prior[i]); }
                    assert forall|i:int| 0 <= i < records.len() implies #[trigger]
                        step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))) by {
                        if i+1 < prior.len() { assert(nodes[i] == prior[i] && nodes[i+1] == prior[i+1]); }
                        else { assert(nodes[i] == current && nodes[i+1] == next && records[i] == record); }
                    }
                }
                current = next;
            },
        }
    }
}

pub(super) struct OffsetChild<P> {
    pub(super) visit:super::child_range::Visit,
    pub(super) shape:super::child_range::RangeShape<P>,
    pub(super) path:Vec<TreeStep>,
}

/// Bind one neighbor descent to the exact covering row and extend its path.
pub(super) fn descend_at_offset<P:Copy>(
    children:&[(ObjectId,u64,u64)],tree:ObjectId,parent:super::child_range::RangeShape<P>,
    location:(u64,u64),path:Vec<TreeStep>,
) -> (out:Result<Option<OffsetChild<P>>,Error>)
    ensures out matches Ok(Some(child)) ==> {
        let visit = child.visit;
        &&& super::child_range::visit_position(children@,location.0,visit)
        &&& visit.base <= location.1 < visit.base + visit.length <= u64::MAX
        &&& child.shape.logical_bytes == visit.length && child.shape.chunk_count == visit.chunks
        &&& child.shape.tree_depth as int == if parent.tree_depth == 0 {0int} else {parent.tree_depth as int - 1}
        &&& child.shape.profile == parent.profile
        &&& child.shape.ends_file == (parent.ends_file && visit.index + 1 == children.len())
        &&& visit.index <= u16::MAX && children.len() <= u16::MAX
        &&& child.path@ == path@.push(TreeStep {tree,child_index:visit.index as u16,child_count:children.len() as u16})
    },
{
    let Some(visit) = super::child_range::at_offset(children,location.0,location.1)? else { return Ok(None); };
    let shape = super::child_range::offset_child(visit,parent,children.len());
    let path = push_tree_step(path,tree,visit.index,children.len())?;
    Ok(Some(OffsetChild {visit,shape,path}))
}

pub(super) enum OffsetStepError {
    Leaf(OffsetLeafError), Tree(super::child_range::TreeError), Overflow, NoChild, TerminalTree, Unsupported,
}

pub(super) open spec fn admitted_step<P>(
    node:OffsetPosition<P>,target:u64,record:ObjectRecord,version:ObjectFormatVersion,
    out:Result<OffsetStep<P>,OffsetStepError>,
) -> bool {
    match out {
        Ok(OffsetStep::Leaf(chunk)) => valid(record,version,node.shape.logical_bytes,node.shape.chunk_count,node.shape.tree_depth)
            && chunk.object == node.object && chunk.start == node.base && chunk.path == node.path
            && chunk.bytes@ == record.contents().2 && chunk.start <= target < chunk.start + chunk.bytes@.len(),
        Ok(OffsetStep::Next(next)) => {
            let rows = super::child_range::wire_rows(record);
            &&& super::child_range::tree_record(record,version)
            &&& next.shape.tree_depth < node.shape.tree_depth && next.shape.profile == node.shape.profile
            &&& (exists|visit:super::child_range::Visit| #[trigger] super::child_range::visit_position(rows,node.base,visit)
                && visit.base <= target < visit.base + visit.length
                && next.object == visit.object && next.base == visit.base
                && next.shape.logical_bytes == visit.length && next.shape.chunk_count == visit.chunks
                && next.path@ == node.path@.push(TreeStep {tree:node.object,child_index:visit.index as u16,child_count:rows.len() as u16}))
        },
        Err(_) => true,
    }
}

/// Dispatch the loaded record using the same checked leaf and tree admission as traversal.
pub(super) fn step_at_offset<P:Copy>(
    node:OffsetPosition<P>,target:u64,record:&ObjectRecord,version:ObjectFormatVersion,
    bounds:(u32,u32),fanout:usize,
) -> (out:Result<OffsetStep<P>,OffsetStepError>)
    ensures admitted_step(node,target,*record,version,out),
{
    let object = node.object;
    let shape = node.shape;
    let base = node.base;
    let path = node.path;
    match super::child_range::range_kind(record,shape.tree_depth) {
        super::child_range::RangeKind::Leaf => match admit_offset_leaf(record,version,&shape,bounds,object,(base,target),path) {
            Ok(chunk) => Ok(OffsetStep::Leaf(chunk)),
            Err(error) => Err(OffsetStepError::Leaf(error)),
        },
        super::child_range::RangeKind::Inner => {
            let capacity = super::child_range::tree_capacity(shape.tree_depth.saturating_sub(1));
            let rows = match super::child_range::admit_tree(record,version,&shape,fanout,capacity,bounds) {
                Ok(rows) => rows,
                Err(error) => return Err(OffsetStepError::Tree(error)),
            };
            let child = match descend_at_offset(&rows,object,shape,(base,target),path) {
                Ok(Some(child)) => child,
                Ok(None) => return Err(OffsetStepError::NoChild),
                Err(_) => return Err(OffsetStepError::Overflow),
            };
            assert(rows@ =~= super::child_range::wire_rows(*record));
            Ok(OffsetStep::Next(OffsetPosition {object:child.visit.object,shape:child.shape,base:child.visit.base,path:child.path}))
        },
        super::child_range::RangeKind::TerminalTree => Err(OffsetStepError::TerminalTree),
        super::child_range::RangeKind::Unsupported => Err(OffsetStepError::Unsupported),
    }
}

/// Run the production walk with its concrete node dispatcher and preserve the loaded records.
pub(super) fn read_neighbor<P:Copy,E,Load,Reject>(
    root:OffsetPosition<P>,target:u64,version:ObjectFormatVersion,bounds:(u32,u32),
    fanout:usize,load:Load,reject:Reject,
) -> (out:Result<LoadedChunk,E>)
    where Load:Fn(ObjectId)->Result<Arc<ObjectRecord>,E>, Reject:Fn(ObjectId,OffsetStepError)->E,
    requires forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|id:ObjectId,error:OffsetStepError| #[trigger] reject.requires((id,error)),
    ensures out.is_ok() ==> (exists|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>| #[trigger]
        native_history(root,target,version,load,out->Ok_0,nodes,records)),
{
    let step = |node:OffsetPosition<P>,requested:u64,record:Arc<ObjectRecord>|
        -> (result:Result<OffsetStep<P>,E>)
        ensures result matches Ok(action) ==> admitted_step(node,requested,*record,version,Ok(action)),
    {
        let object = node.object;
        match step_at_offset(node,requested,&record,version,bounds,fanout) {
            Ok(action) => Ok(action),
            Err(error) => Err(reject(object,error)),
        }
    };
    let result = walk_offset(root,target,load,step);
    proof {
        if let Ok(chunk) = &result {
            let (nodes,records) = choose|nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>| #[trigger]
                offset_history(root,target,load,step,*chunk,nodes,records);
            assert forall|i:int| 0 <= i < nodes.len()-1 implies #[trigger]
                admitted_step(nodes[i],target,*records[i],version,Ok(OffsetStep::Next(nodes[i+1]))) by {
                assert(step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))));
            }
            assert(step.ensures((nodes.last(),target,records.last()),Ok(OffsetStep::Leaf(*chunk))));
            assert(native_history(root,target,version,load,result->Ok_0,nodes,records));
        }
    }
    result
}

pub(super) open spec fn native_history<P,E,Load>(
    root:OffsetPosition<P>,target:u64,version:ObjectFormatVersion,load:Load,chunk:LoadedChunk,
    nodes:Seq<OffsetPosition<P>>,records:Seq<Arc<ObjectRecord>>,
) -> bool where Load:Fn(ObjectId)->Result<Arc<ObjectRecord>,E> {
    nodes.len() > 0 && nodes[0] == root && nodes.len() == records.len()
    && (forall|i:int| 0 <= i < nodes.len() ==> #[trigger] load.ensures((nodes[i].object,),Ok(records[i])))
    && (forall|i:int| 0 <= i < nodes.len()-1 ==> #[trigger]
        admitted_step(nodes[i],target,*records[i],version,Ok(OffsetStep::Next(nodes[i+1]))))
    && admitted_step(nodes.last(),target,*records.last(),version,Ok(OffsetStep::Leaf(chunk)))
}

pub(super) enum OffsetLeafError { Admission(AdmissionError), Overflow, Outside }

/// Load a retained leaf only when its admitted payload covers the exact target byte.
pub(super) fn admit_offset_leaf<P>(
    record:&ObjectRecord,version:ObjectFormatVersion,shape:&super::child_range::RangeShape<P>,bounds:(u32,u32),
    object:ObjectId,location:(u64,u64),path:Vec<TreeStep>,
) -> (out:Result<LoadedChunk,OffsetLeafError>)
    ensures out matches Ok(chunk) ==> valid(*record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth)
        && min_profile_bytes(shape.chunk_count,bounds.0,shape.ends_file) <= shape.logical_bytes
            <= max_profile_bytes(shape.chunk_count,bounds.1)
        && chunk.object == object && chunk.start == location.0 && chunk.path == path
        && chunk.bytes@ == record.contents().2
        && location.0 <= location.1 < location.0 + chunk.bytes@.len() <= u64::MAX,
{
    let chunk = match Chunk::admit_range(record,version,shape,bounds) {
        Ok(chunk) => chunk,
        Err(error) => return Err(OffsetLeafError::Admission(error)),
    };
    let (base,target) = location;
    let Some(end) = base.checked_add(shape.logical_bytes) else { return Err(OffsetLeafError::Overflow); };
    if target < base || target >= end { return Err(OffsetLeafError::Outside); }
    Ok(LoadedChunk::retain(object,base,chunk.bytes(),path))
}

}
