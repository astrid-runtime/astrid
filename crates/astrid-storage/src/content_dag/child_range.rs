//! Select chunk-tree children for a range using their decoded order and lengths.
use super::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {
pub(crate) const FANOUT: usize = 128;

pub(super) open spec fn tier_capacity(depth:nat) -> nat {
    if depth == 0 { 1 }
    else if depth == 1 { 128 }
    else if depth == 2 { 16384 }
    else if depth == 3 { 2097152 }
    else if depth == 4 { 268435456 }
    else if depth == 5 { 34359738368 }
    else if depth == 6 { 4398046511104 }
    else if depth == 7 { 562949953421312 }
    else if depth == 8 { 72057594037927936 }
    else if depth == 9 { 9223372036854775808 }
    else { u64::MAX as nat }
}

pub(super) proof fn next_tier(depth:nat)
    ensures tier_capacity(depth+1) == if tier_capacity(depth)*128 > u64::MAX {
        u64::MAX as nat
    } else { tier_capacity(depth)*128 },
{}

/// Find the first tier that can hold the file, and the preceding tier's capacity.
pub(super) fn canonical_tiers(chunks:u64) -> (out:(u32,u64))
    ensures out.0 <= 10, chunks <= tier_capacity(out.0 as nat),
        out.0 == 0 ==> chunks <= 1 && out.1 == 1,
        out.0 > 0 ==> out.1 == tier_capacity((out.0-1) as nat) && out.1 < chunks,
{
    let mut depth = 0u32;
    let mut capacity = 1u64;
    let mut previous = 1u64;
    while capacity < chunks
        invariant depth <= 10, capacity == tier_capacity(depth as nat),
            depth == 10 ==> capacity == u64::MAX,
            depth == 0 ==> previous == 1,
            depth > 0 ==> previous < chunks && previous == tier_capacity((depth-1) as nat),
        decreases 10-depth,
    {
        previous = capacity;
        capacity = capacity.saturating_mul(FANOUT as u64);
        proof { next_tier(depth as nat); }
        depth = depth.saturating_add(1);
    }
    (depth,previous)
}

/// Capacity for the declared depth, saturating at the representation limit.
pub(super) fn tree_capacity(depth:u32) -> (out:u64)
    ensures out == tier_capacity(depth as nat),
{
    let mut capacity = 1u64;
    let mut i = 0u32;
    while i < depth
        invariant i <= depth, capacity == tier_capacity(i as nat),
        decreases depth-i,
    {
        proof { next_tier(i as nat); }
        capacity = capacity.saturating_mul(FANOUT as u64);
        i = i.saturating_add(1);
    }
    capacity
}

/// The tree header contains a child count followed by two little-endian totals.
pub(super) fn tree_header(bytes:&[u8]) -> (out:Option<(usize,u64,u64)>)
    ensures out.is_some() == (bytes.len() >= 18),
        out matches Some((count,logical,chunks)) ==>
            count == vstd::bytes::spec_u16_from_le_bytes(bytes@.subrange(0,2)) &&
            logical == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(2,10)) &&
            chunks == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(10,18)),
{
    if bytes.len() < 18 { return None; }
    Some((
        usize::from(u16::from_le_bytes(super::file_wire::fixed(bytes,0))),
        u64::from_le_bytes(super::file_wire::fixed(bytes,2)),
        u64::from_le_bytes(super::file_wire::fixed(bytes,10)),
    ))
}

/// Bind the exact reference target and the two fields at its wire position.
pub(super) fn tree_child(bytes:&[u8],index:usize,reference:&ObjectReference)
    -> (out:Option<(ObjectId,u64,u64)>)
    ensures out.is_some() == (18+16*(index as int+1) <= bytes.len()),
        out matches Some((target,logical,chunks)) ==> {
            let at = 18+16*index as int;
            target == reference.fields().1 &&
            logical == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(at,at+8)) &&
            chunks == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(at+8,at+16))
        },
{
    let at = index.checked_mul(16)?.checked_add(18)?;
    let end = at.checked_add(16)?;
    if end > bytes.len() { return None; }
    Some((
        reference.target(),
        u64::from_le_bytes(super::file_wire::fixed(bytes,at)),
        u64::from_le_bytes(super::file_wire::fixed(bytes,at.saturating_add(8))),
    ))
}

pub(super) enum ChildError<E> {
    Overflow,
    Reference,
    Shape,
    Profile(E),
    Totals,
}

pub(super) open spec fn count_chunks(rows:Seq<(ObjectId,u64,u64)>) -> nat
    decreases rows.len(),
{
    if rows.len() == 0 { 0 } else { count_chunks(rows.drop_last()) + rows.last().2 as nat }
}

pub(super) open spec fn wire_child(bytes:Seq<u8>,index:int,reference:ObjectReference)
    -> (ObjectId,u64,u64)
{
    let at = 18+16*index;
    (reference.fields().1,
        vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at,at+8)),
        vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at+8,at+16)))
}

pub(super) open spec fn canonical_ref(index:int, reference:ObjectReference) -> bool {
    reference.fields().0 == seq![(index / 256) as u8,(index % 256) as u8] &&
        reference.fields().2 == super::ReferenceKind::Owns
}

pub(super) open spec fn child_shape(bytes:Seq<u8>,refs:Seq<ObjectReference>,
    capacity:u64,i:int,row:(ObjectId,u64,u64)) -> bool
{
    &&& i <= u16::MAX && canonical_ref(i,refs[i])
    &&& 18+16*(i+1) <= bytes.len() && row == wire_child(bytes,i,refs[i])
    &&& row.1 > 0 && 0 < row.2 <= capacity
    &&& (i+1 < refs.len() ==> row.2 == capacity)
}

pub(super) open spec fn admitted_child<E,F>(bytes:Seq<u8>,refs:Seq<ObjectReference>,
    capacity:u64,profile:F,i:int,row:(ObjectId,u64,u64)) -> bool
    where F:Fn(usize,u64,u64)->Result<(),E>,
{
    child_shape(bytes,refs,capacity,i,row) && profile.ensures((i as usize,row.1,row.2),Ok(()))
}

pub(super) enum TreeError {
    Record,
    Header,
    Child(ChildError<super::chunk_range::ProfileError>),
}

pub(super) open spec fn tree_record(record:ObjectRecord,version:ObjectFormatVersion) -> bool {
    let r = record.contents();
    r.0 == ObjectKind::ChunkTree && r.1 == version.number() && r.4 == 0 && r.5 == ObjectClass::Metadata
}

pub(super) open spec fn declared_tree(bytes:Seq<u8>,count:nat,logical:u64,chunks:u64,fanout:usize) -> bool {
    &&& 0 < count <= fanout
    &&& bytes.len() == 18 + 16 * count
    &&& count == vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(0,2))
    &&& logical == vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(2,10))
    &&& chunks == vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(10,18))
}

/// Admit a native inner node and its exact ordered, profile-checked children.
pub(super) fn admit_tree<P>(record:&ObjectRecord,version:ObjectFormatVersion,shape:&RangeShape<P>,
    fanout:usize,capacity:u64,bounds:(u32,u32))
    -> (out:Result<Vec<(ObjectId,u64,u64)>,TreeError>)
    ensures out matches Ok(rows) ==> {
        let r = record.contents();
        &&& tree_record(*record,version)
        &&& declared_tree(r.2,r.3.len(),shape.logical_bytes,shape.chunk_count,fanout)
        &&& rows.len() == r.3.len()
        &&& length(rows@) == shape.logical_bytes && count_chunks(rows@) == shape.chunk_count
        &&& forall|i:int| 0 <= i < rows.len() ==> {
            let row = #[trigger] rows@[i];
            &&& child_shape(r.2,r.3,capacity,i,row)
            &&& super::chunk_range::min_profile_bytes(row.2,bounds.0,shape.ends_file && i+1 == rows.len())
                <= row.1 <= super::chunk_range::max_profile_bytes(row.2,bounds.1)
        }
    },
{
    if !matches!(record.kind(),ObjectKind::ChunkTree)
        || record.format_version().get() != version.get()
        || !matches!(record.class(),ObjectClass::Metadata) || record.logical_bytes() != 0 {
        return Err(TreeError::Record);
    }
    let bytes = record.canonical_bytes();
    let refs = record.references();
    let (count,logical,chunks) = tree_header(bytes).ok_or(TreeError::Record)?;
    assert(count <= u16::MAX);
    assert(18 + 16 * count as int <= usize::MAX);
    if count == 0 || count > fanout || refs.len() != count
        || bytes.len() != 18_usize.saturating_add(count.saturating_mul(16))
        || (logical,chunks) != (shape.logical_bytes,shape.chunk_count) {
        return Err(TreeError::Header);
    }
    let profile = |index:usize,len:u64,count_at_child:u64| -> (result:Result<(),super::chunk_range::ProfileError>)
        ensures result.is_ok() ==>
            super::chunk_range::min_profile_bytes(count_at_child,bounds.0,shape.ends_file && index as int+1 == count)
                <= len <= super::chunk_range::max_profile_bytes(count_at_child,bounds.1),
    {
        let last = shape.ends_file && index.saturating_add(1) == count;
        assert(last == (shape.ends_file && index as int+1 == count));
        super::chunk_range::profile_bounds(len,count_at_child,bounds.0,bounds.1,last)
    };
    let rows = match tree_children(bytes,refs,capacity,logical,chunks,profile) {
        Ok(rows) => rows,
        Err(error) => return Err(TreeError::Child(error)),
    };
    assert forall|i:int| 0 <= i < rows.len() implies {
        let row = #[trigger] rows@[i];
        &&& child_shape(bytes@,refs@,capacity,i,row)
        &&& super::chunk_range::min_profile_bytes(row.2,bounds.0,shape.ends_file && i+1 == rows.len())
            <= row.1 <= super::chunk_range::max_profile_bytes(row.2,bounds.1)
    } by {
        assert(admitted_child(bytes@,refs@,capacity,profile,i,rows@[i]));
    }
    Ok(rows)
}

pub(super) enum PlanError {
    Tree(TreeError),
    Overflow,
}

pub(super) open spec fn selected_child(record:ObjectRecord,visit:Visit,capacity:u64,
    bounds:(u32,u32),ends_file:bool,range:(u64,u64)) -> bool
{
    let r = record.contents();
    &&& intersects(visit,range.0,range.1)
    &&& visit.index < r.3.len()
    &&& child_shape(r.2,r.3,capacity,visit.index as int,(visit.object,visit.length,visit.chunks))
    &&& super::chunk_range::min_profile_bytes(visit.chunks,bounds.0,ends_file && visit.index as int+1 == r.3.len())
        <= visit.length <= super::chunk_range::max_profile_bytes(visit.chunks,bounds.1)
}

pub(super) open spec fn wire_rows(record:ObjectRecord) -> Seq<(ObjectId,u64,u64)> {
    let r = record.contents();
    Seq::new(r.3.len(), |i:int| wire_child(r.2,i,r.3[i]))
}

/// Decode the inner node and select the exact overlapping positions in wire order.
pub(super) fn plan_tree<P>(record:&ObjectRecord,version:ObjectFormatVersion,shape:&RangeShape<P>,
    fanout:usize,capacity:u64,bounds:(u32,u32),window:(u64,(u64,u64)))
    -> (out:Result<(u16,Vec<Visit>),PlanError>)
    ensures out matches Ok((count,plan)) ==> {
        let r = record.contents();
        let (base,range) = window;
        &&& tree_record(*record,version)
        &&& declared_tree(r.2,r.3.len(),shape.logical_bytes,shape.chunk_count,fanout)
        &&& count == r.3.len()
        &&& plan@ == visits(wire_rows(*record),base,range.0,range.1)
        &&& (range.0 <= range.1 ==> covered(plan@,range.0,range.1)
            == clip(base as int+shape.logical_bytes,range.0,range.1)-clip(base as int,range.0,range.1))
        &&& forall|i:int| 0 <= i < plan.len() ==>
            selected_child(*record,#[trigger] plan@[i],capacity,bounds,shape.ends_file,range)
    },
{
    let (base,range) = window;
    let rows = match admit_tree(record,version,shape,fanout,capacity,bounds) {
        Ok(rows) => rows,
        Err(error) => return Err(PlanError::Tree(error)),
    };
    proof {
        let wire = wire_rows(*record);
        assert(rows@ =~= wire) by {
            assert forall|i:int| 0 <= i < rows.len() implies rows@[i] == wire[i] by {
                assert(child_shape(record.contents().2,record.contents().3,capacity,i,rows@[i]));
            }
        }
    }
    let count = u16::try_from(rows.len()).map_err(|_| PlanError::Overflow)?;
    let plan = select(&rows,base,range.0,range.1).ok_or(PlanError::Overflow)?;
    assert forall|i:int| 0 <= i < plan.len() implies
        selected_child(*record,#[trigger] plan@[i],capacity,bounds,shape.ends_file,range) by {
        let v = plan@[i];
        assert(visit_position(rows@,base,v));
        assert(rows@[v.index as int] == (v.object,v.length,v.chunks));
    }
    Ok((count,plan))
}

pub(super) enum TreeLoadError<E> {
    Plan(PlanError),
    Batch(LoadError<E>),
}

pub(super) type LoadedTree<R> = (u16,Vec<(Visit,R)>);

/// Fetch the checked plan in one batch, keeping the original visit for each record.
pub(super) fn load_tree<R,P,E,F>(record:&ObjectRecord,version:ObjectFormatVersion,shape:&RangeShape<P>,
    limits:(usize,u64,(u32,u32)),window:(u64,(u64,u64)),read:F)
    -> (out:Result<LoadedTree<R>,TreeLoadError<E>>)
    where F:FnOnce(Vec<ObjectId>)->Result<Vec<Option<R>>,E>,
    requires forall|ids:Vec<ObjectId>| #[trigger] read.requires((ids,)),
    ensures out matches Ok((count,pairs)) ==> {
        let r = record.contents();
        let (fanout,capacity,bounds) = limits;
        let (base,range) = window;
        let selected = pairs@.map_values(|pair:(Visit,R)| pair.0);
        &&& tree_record(*record,version)
        &&& declared_tree(r.2,r.3.len(),shape.logical_bytes,shape.chunk_count,fanout)
        &&& count == r.3.len()
        &&& selected == visits(wire_rows(*record),base,range.0,range.1)
        &&& (range.0 <= range.1 ==> covered(selected,range.0,range.1)
            == clip(base as int+shape.logical_bytes,range.0,range.1)-clip(base as int,range.0,range.1))
        &&& forall|i:int| 0 <= i < pairs.len() ==>
            selected_child(*record,(#[trigger] pairs@[i]).0,capacity,bounds,shape.ends_file,range)
        &&& (pairs.len() == 0 || exists|ids:Vec<ObjectId>,rows:Vec<Option<R>>|
            ids@ == keys(selected) && #[trigger] read.ensures((ids,),Ok(rows)) && rows.len() == pairs.len()
            && forall|i:int| 0 <= i < pairs.len() ==> #[trigger] rows@[i] == Some(pairs@[i].1))
    },
{
    let (fanout,capacity,bounds) = limits;
    let (count,plan) = match plan_tree(record,version,shape,fanout,capacity,bounds,window) {
        Ok(value) => value,
        Err(error) => return Err(TreeLoadError::Plan(error)),
    };
    let pairs = match load(&plan,read) {
        Ok(value) => value,
        Err(error) => return Err(TreeLoadError::Batch(error)),
    };
    proof {
        let visits = pairs@.map_values(|pair:(Visit,R)| pair.0);
        if plan.len() > 0 {
            let (ids,rows) = choose|ids:Vec<ObjectId>,rows:Vec<Option<R>>|
                ids@ == keys(plan@) && #[trigger] read.ensures((ids,),Ok(rows)) && rows.len() == pairs.len()
                && forall|i:int| 0 <= i < pairs.len() ==> #[trigger] pairs@[i].0 == plan@[i]
                    && rows@[i] == Some(pairs@[i].1);
            assert(visits =~= plan@);
            assert forall|i:int| 0 <= i < pairs.len() implies {
                let pair = #[trigger] pairs@[i];
                selected_child(*record,pair.0,capacity,bounds,shape.ends_file,window.1)
            } by { assert(pairs@[i].0 == plan@[i]); }
            assert forall|i:int| 0 <= i < pairs.len() implies
                #[trigger] rows@[i] == Some(pairs@[i].1) by { assert(pairs@[i].0 == plan@[i]); }
            assert(exists|request:Vec<ObjectId>,observed:Vec<Option<R>>|
                request@ == keys(visits) && #[trigger] read.ensures((request,),Ok(observed))
                && observed.len() == pairs.len() && forall|i:int| 0 <= i < pairs.len() ==>
                    #[trigger] observed@[i] == Some(pairs@[i].1));
        } else {
            assert(visits =~= plan@);
        }
    }
    Ok((count,pairs))
}

/// Decode and validate each child in reference order and check both header totals.
pub(super) fn tree_children<E,F>(bytes:&[u8],refs:&[ObjectReference], capacity:u64,
    logical:u64,chunks:u64,profile:F) -> (out:Result<Vec<(ObjectId,u64,u64)>,ChildError<E>>)
    where F:Fn(usize,u64,u64)->Result<(),E>,
    requires forall|i:usize,l:u64,c:u64| #[trigger] profile.requires((i,l,c)),
    ensures out matches Ok(rows) ==> rows.len() == refs.len()
        && length(rows@) == logical && count_chunks(rows@) == chunks
        && (forall|i:int| 0 <= i < rows.len() ==>
            admitted_child(bytes@,refs@,capacity,profile,i,#[trigger] rows@[i])),
{
    let mut rows = Vec::with_capacity(refs.len());
    let mut total = 0u64;
    let mut total_chunks = 0u64;
    let mut i = 0usize;
    while i < refs.len()
        invariant i <= refs.len(), rows.len() == i,
            total == length(rows@), total_chunks == count_chunks(rows@),
            forall|j:usize,l:u64,c:u64| #[trigger] profile.requires((j,l,c)),
            forall|j:int| 0 <= j < i ==>
                admitted_child(bytes@,refs@,capacity,profile,j,#[trigger] rows@[j]),
        decreases refs.len()-i,
    {
        let reference = &refs[i];
        assert(*reference == refs@[i as int]);
        let index = u16::try_from(i).map_err(|_| ChildError::Overflow)?;
        let low = u8::try_from(index % 256).map_err(|_| ChildError::Overflow)?;
        let label = [(index / 256) as u8,low];
        assert(label@ =~= seq![(i as int / 256) as u8,(i as int % 256) as u8]);
        let actual = reference.label_bytes();
        if actual.len() != 2 || actual[0] != label[0] || actual[1] != label[1]
            || !matches!(reference.kind(),super::ReferenceKind::Owns) {
            return Err(ChildError::Reference);
        }
        assert(actual@ =~= label@);
        let (target,len,count) = tree_child(bytes,i,reference).ok_or(ChildError::Overflow)?;
        assert(canonical_ref(i as int,*reference));
        assert(18+16*(i as int+1) <= bytes.len());
        assert((target,len,count) == wire_child(bytes@,i as int,*reference));
        if len == 0 || count == 0 || count > capacity || (i.saturating_add(1) < refs.len() && count != capacity) {
            return Err(ChildError::Shape);
        }
        let result = profile(i,len,count);
        match result {
            Ok(_value) => {
                assert(result == Ok(_value));
                assert(_value == ());
            },
            Err(error) => return Err(ChildError::Profile(error)),
        }
        assert(profile.ensures((i,len,count),Ok(())));
        assert(0 < len && 0 < count <= capacity);
        assert(i <= u16::MAX);
        assert(i as int+1 < refs.len() ==> count == capacity);
        total = total.checked_add(len).ok_or(ChildError::Overflow)?;
        total_chunks = total_chunks.checked_add(count).ok_or(ChildError::Overflow)?;
        let ghost prior = rows@;
        rows.push((target,len,count));
        assert(rows@.drop_last() =~= prior);
        assert(admitted_child(bytes@,refs@,capacity,profile,i as int,(target,len,count)));
        assert forall|j:int| 0 <= j <= i implies
            admitted_child(bytes@,refs@,capacity,profile,j,#[trigger] rows@[j]) by {
            if j < i {
                assert(admitted_child(bytes@,refs@,capacity,profile,j,prior[j]));
                assert(rows@[j] == prior[j]);
            } else {
                assert(j == i);
                assert(rows@[j] == (target,len,count));
            }
        }
        i = i.saturating_add(1);
    }
    if total != logical || total_chunks != chunks { return Err(ChildError::Totals); }
    assert(i == refs.len());
    assert(length(rows@) == logical && count_chunks(rows@) == chunks);
    assert forall|j:int| 0 <= j < rows.len() implies
        admitted_child(bytes@,refs@,capacity,profile,j,#[trigger] rows@[j]) by {
        assert(j < i);
        assert(admitted_child(bytes@,refs@,capacity,profile,j,rows@[j]));
    }
    Ok(rows)
}

#[derive(Clone, Copy)]
pub(super) struct Visit {
    pub(super) index: usize,
    pub(super) object: ObjectId,
    pub(super) length: u64,
    pub(super) chunks: u64,
    pub(super) base: u64,
}

pub(super) open spec fn length(children:Seq<(ObjectId,u64,u64)>) -> nat
    decreases children.len(),
{
    if children.len() == 0 { 0 } else { length(children.drop_last()) + children.last().1 as nat }
}

pub(super) open spec fn visits(children:Seq<(ObjectId,u64,u64)>, base:u64, start:u64, end:u64) -> Seq<Visit>
    decreases children.len(),
{
    if children.len() == 0 { Seq::empty() } else {
        let prefix = children.drop_last();
        let before = visits(prefix,base,start,end);
        let at = base + length(prefix);
        let (object,len,chunks) = children.last();
        if start < at+len && end > at {
            before.push(Visit { index:prefix.len() as usize,object,length:len,chunks,base:at as u64 })
        } else { before }
    }
}

/// Clamp a file offset to the requested interval.
pub(super) open spec fn clip(offset:int,start:u64,end:u64) -> int {
    if offset <= start { start as int } else if offset >= end { end as int } else { offset }
}

pub(super) open spec fn covered(plan:Seq<Visit>,start:u64,end:u64) -> int
    decreases plan.len(),
{
    if plan.len() == 0 { 0 } else {
        let visit = plan.last();
        covered(plan.drop_last(),start,end) +
            clip(visit.base as int+visit.length,start,end) -
            clip(visit.base as int,start,end)
    }
}

pub(super) open spec fn intersects(v:Visit,start:u64,end:u64) -> bool {
    v.base as int+v.length <= u64::MAX && start < v.base as int+v.length && v.base < end
}

pub(super) open spec fn valid_leaf(children:Seq<(ObjectId,u64,u64)>,id:ObjectId,len:u64,chunks:u64) -> bool {
    children.contains((id,len,chunks))
}

/// Bind a visit to its precise wire position, even when object IDs repeat.
pub(super) open spec fn visit_position(children:Seq<(ObjectId,u64,u64)>,base:u64,v:Visit) -> bool {
    &&& v.index < children.len()
    &&& children[v.index as int] == (v.object,v.length,v.chunks)
    &&& v.base == base + length(children.take(v.index as int))
}

/// Select the exact child whose half-open extent covers the requested byte.
pub(super) fn at_offset(children:&[(ObjectId,u64,u64)],base:u64,target:u64)
    -> (out:Result<Option<Visit>,super::chunk_range::Error>)
    ensures match out {
        Ok(Some(visit)) => visit_position(children@,base,visit)
            && visit.base <= target < visit.base + visit.length && visit.base + visit.length <= u64::MAX,
        Ok(None) => target < base || base + length(children@) <= target,
        Err(error) => error is Overflow && base + length(children@) > u64::MAX,
    },
{
    let mut cursor = base;
    let mut index = 0usize;
    while index < children.len()
        invariant index <= children.len(), cursor == base + length(children@.take(index as int)),
            target < base || cursor <= target,
        decreases children.len()-index,
    {
        let (object,len,chunks) = children[index];
        let ghost prefix = children@.take(index as int);
        let ghost next_prefix = children@.take(index as int+1);
        assert(next_prefix.drop_last() =~= prefix);
        assert(next_prefix.last() == children@[index as int]);
        let Some(end) = cursor.checked_add(len) else {
            proof { prefix_bound(children@,index as nat+1); }
            return Err(super::chunk_range::Error::Overflow);
        };
        if cursor <= target && target < end {
            let visit = Visit { index,object,length:len,chunks,base:cursor };
            assert(visit_position(children@,base,visit));
            return Ok(Some(visit));
        }
        cursor = end;
        index = index.saturating_add(1);
    }
    assert(children@.take(index as int) =~= children@);
    Ok(None)
}

pub(super) fn select(children:&[(ObjectId,u64,u64)],base:u64,start:u64,end:u64)
    -> (out:Option<Vec<Visit>>)
    ensures out.is_some() == (base + length(children@) <= u64::MAX),
        out matches Some(plan) ==> plan@ == visits(children@,base,start,end),
        out matches Some(plan) ==> forall|i:int| 0 <= i < plan.len() ==>
            intersects(#[trigger] plan@[i],start,end) && visit_position(children@,base,plan@[i]) &&
                valid_leaf(children@,plan@[i].object,plan@[i].length,plan@[i].chunks),
        out matches Some(plan) ==> start <= end ==> covered(plan@,start,end) ==
            clip(base as int+length(children@),start,end)-clip(base as int,start,end),
{
    let mut chosen = Vec::new();
    let mut cursor = base;
    let mut index = 0usize;
    while index < children.len()
        invariant index <= children.len(), cursor == base + length(children@.take(index as int)),
            chosen@ == visits(children@.take(index as int),base,start,end),
            forall|i:int| 0 <= i < chosen.len() ==> intersects(#[trigger] chosen@[i],start,end)
                && valid_leaf(children@,chosen@[i].object,chosen@[i].length,chosen@[i].chunks),
            forall|i:int| 0 <= i < chosen.len() ==> #[trigger] chosen@[i].index < index,
            forall|i:int| 0 <= i < chosen.len() ==> visit_position(children@,base,#[trigger] chosen@[i]),
            start <= end ==> covered(chosen@,start,end) ==
                clip(cursor as int,start,end)-clip(base as int,start,end),
        decreases children.len()-index,
    {
        let (object,len,chunks) = children[index];
        let ghost prefix = children@.take(index as int);
        let ghost next_prefix = children@.take(index as int+1);
        assert(next_prefix.drop_last() =~= prefix);
        assert(next_prefix.last() == children@[index as int]);
        let Some(next) = cursor.checked_add(len) else {
            proof { prefix_bound(children@,index as nat+1); }
            return None;
        };
        if start < next && end > cursor {
            let ghost previous = chosen@;
            chosen.push(Visit { index,object,length:len,chunks,base:cursor });
            assert(chosen@.drop_last() =~= previous);
            assert(chosen@.last().base as int+chosen@.last().length == next);
            assert(visit_position(children@,base,chosen@.last()));
            assert forall|i:int| 0 <= i < chosen.len() implies
                visit_position(children@,base,#[trigger] chosen@[i]) && chosen@[i].index <= index by {
                if i < previous.len() {
                    assert(chosen@[i] == previous[i]);
                } else {
                    assert(chosen@[i] == chosen@.last());
                }
            };
            assert forall|i:int| 0 <= i < chosen.len() implies
                intersects(#[trigger] chosen@[i],start,end) &&
                    valid_leaf(children@,chosen@[i].object,chosen@[i].length,chosen@[i].chunks) by {
                if i < previous.len() {
                    assert(chosen@[i] == previous[i]);
                    assert(intersects(previous[i],start,end));
                    assert(valid_leaf(children@,previous[i].object,previous[i].length,previous[i].chunks));
                } else {
                    assert(chosen@[i] == chosen@.last());
                    assert(children@[index as int] == (object,len,chunks));
                    assert(children@.contains((object,len,chunks)));
                }
            };
        } else {
            assert(start <= end ==> clip(next as int,start,end) == clip(cursor as int,start,end));
        }
        cursor = next;
        index = index.saturating_add(1);
    }
    assert(children@.take(index as int) =~= children@);
    Some(chosen)
}

proof fn prefix_bound(children:Seq<(ObjectId,u64,u64)>,n:nat)
    requires n <= children.len(),
    ensures length(children.take(n as int)) <= length(children),
    decreases children.len()-n,
{
    if n < children.len() {
        assert(children.drop_last().take(n as int) =~= children.take(n as int));
        prefix_bound(children.drop_last(),n);
    } else { assert(children.take(n as int) =~= children); }
}

/// Read each requested object in order, returning the first source error unchanged.
pub(crate) fn read_in_order<R,E,F>(ids:&[ObjectId],read:F) -> (out:Result<Vec<Option<R>>,E>)
    where F:Fn(ObjectId)->Result<Option<R>,E>,
    requires forall|id:ObjectId| #[trigger] read.requires((id,)),
    ensures out matches Ok(rows) ==> rows.len() == ids.len() &&
        forall|i:int| 0 <= i < ids.len() ==> #[trigger] read.ensures((ids@[i],),Ok(rows@[i])),
{
    let mut rows = Vec::new();
    let mut index = 0;
    while index < ids.len()
        invariant index <= ids.len(), rows.len() == index,
            forall|id:ObjectId| #[trigger] read.requires((id,)),
            forall|i:int| 0 <= i < index ==> #[trigger] read.ensures((ids@[i],),Ok(rows@[i])),
        decreases ids.len()-index,
    {
        rows.push(read(ids[index])?);
        index = index.saturating_add(1);
    }
    Ok(rows)
}

pub(super) enum LoadError<E> { Source(E), Length(ObjectId), Missing(ObjectId) }

pub(super) open spec fn keys(plan: Seq<Visit>) -> Seq<ObjectId> {
    plan.map_values(|v:Visit| v.object)
}

/// Request records in visit order and pair each complete result with its original visit.
pub(super) fn load<R,E,F>(plan:&[Visit],read:F) -> (out:Result<Vec<(Visit,R)>,LoadError<E>>)
    where F:FnOnce(Vec<ObjectId>)->Result<Vec<Option<R>>,E>,
    requires forall|ids:Vec<ObjectId>| ids@ == keys(plan@) ==> #[trigger] read.requires((ids,)),
    ensures
        out matches Ok(pairs) ==> pairs.len() == plan.len() && (plan.len() == 0 ||
            exists|ids:Vec<ObjectId>,rows:Vec<Option<R>>| ids@ == keys(plan@) &&
            #[trigger] read.ensures((ids,),Ok(rows)) && rows.len() == pairs.len() &&
            forall|i:int| 0 <= i < pairs.len() ==> #[trigger] pairs@[i].0 == plan@[i] &&
                rows@[i] == Some(pairs@[i].1)),
        out matches Err(LoadError::Source(e)) ==> exists|ids:Vec<ObjectId>| #[trigger] ids@ == keys(plan@) &&
            read.ensures((ids,),Err(e)),
        out matches Err(LoadError::Length(id)) ==> plan.len() > 0 && id == plan@[0].object &&
            exists|ids:Vec<ObjectId>,rows:Vec<Option<R>>| ids@ == keys(plan@) &&
                #[trigger] read.ensures((ids,),Ok(rows)) && rows.len() != plan.len(),
        out matches Err(LoadError::Missing(id)) ==> exists|ids:Vec<ObjectId>,rows:Vec<Option<R>>,i:int|
            ids@ == keys(plan@) && #[trigger] read.ensures((ids,),Ok(rows)) && rows.len() == plan.len()
            && 0 <= i < plan.len() && #[trigger] plan@[i].object == id && rows@[i].is_none()
            && forall|j:int| 0 <= j < i ==> (#[trigger] rows@[j]).is_some(),
{
    let mut pairs = Vec::with_capacity(plan.len());
    if plan.is_empty() { return Ok(pairs); }
    let mut ids = Vec::with_capacity(plan.len());
    let mut i = 0usize;
    while i < plan.len()
        invariant i <= plan.len(), ids.len() == i,
            forall|j:int| 0 <= j < i ==> #[trigger] ids@[j] == plan@[j].object,
        decreases plan.len()-i,
    {
        ids.push(plan[i].object);
        i = i.saturating_add(1);
    }
    assert(ids@ =~= keys(plan@));
    let ghost request = ids;
    let mut rows = match read(ids) { Ok(rows) => rows, Err(e) => {
        assert(read.ensures((request,),Err(e)));
        assert(request@ == keys(plan@));
        assert(exists|w:Vec<ObjectId>| #[trigger] w@ == keys(plan@) && read.ensures((w,),Err(e)));
        return Err(LoadError::Source(e));
    } };
    if rows.len() != plan.len() { return Err(LoadError::Length(plan[0].object)); }
    let ghost initial = rows;
    let mut j = 0usize;
    while j < plan.len()
        invariant j <= plan.len(), pairs.len() == j, rows.len() == initial.len() == plan.len(),
            request@ == keys(plan@), read.ensures((request,),Ok(initial)),
            forall|k:int| j <= k < plan.len() ==> #[trigger] rows@[k] == initial@[k],
            forall|k:int| 0 <= k < j ==> #[trigger] pairs@[k].0 == plan@[k] && initial@[k] == Some(pairs@[k].1),
        decreases plan.len()-j,
    {
        let visit = plan[j];
        let Some(record) = rows[j].take() else {
            assert forall|k:int| 0 <= k < j implies (#[trigger] initial@[k]).is_some() by { assert(pairs@[k].0 == plan@[k]); }
            return Err(LoadError::Missing(visit.object));
        };
        pairs.push((visit,record));
        j = j.saturating_add(1);
    }
    Ok(pairs)
}
/// Select the range worker, refusing an inner record at terminal depth.
pub(super) enum RangeKind {
    Leaf,
    Inner,
    TerminalTree,
    Unsupported,
}

pub(super) fn range_kind(record:&ObjectRecord,depth:u32) -> (out:RangeKind)
    ensures match out {
        RangeKind::Leaf => record.contents().0 == ObjectKind::Chunk,
        RangeKind::Inner => record.contents().0 == ObjectKind::ChunkTree && depth > 0,
        RangeKind::TerminalTree => record.contents().0 == ObjectKind::ChunkTree && depth == 0,
        RangeKind::Unsupported => record.contents().0 != ObjectKind::Chunk
            && record.contents().0 != ObjectKind::ChunkTree,
    },
{
    match record.kind() {
        ObjectKind::Chunk => RangeKind::Leaf,
        ObjectKind::ChunkTree => {
            if depth == 0 { RangeKind::TerminalTree } else { RangeKind::Inner }
        },
        _ => RangeKind::Unsupported,
    }
}

/// Dispatch the original node and state to the worker selected by its record and depth.
pub(super) fn dispatch_range<N,S,T,L,I,R>(node:N,state:S,kind:RangeKind,leaf:L,inner:I,reject:R) -> (out:T)
    where L:FnOnce(N,S)->T, I:FnOnce(N,S)->T, R:FnOnce(N,S,RangeKind)->T,
    requires
        kind is Leaf ==> leaf.requires((node,state)),
        kind is Inner ==> inner.requires((node,state)),
        !(kind is Leaf || kind is Inner) ==> reject.requires((node,state,kind)),
    ensures match kind {
        RangeKind::Leaf => leaf.ensures((node,state),out),
        RangeKind::Inner => inner.ensures((node,state),out),
        _ => reject.ensures((node,state,kind),out),
    },
{
    match kind {
        RangeKind::Leaf => leaf(node,state),
        RangeKind::Inner => inner(node,state),
        _ => reject(node,state,kind),
    }
}

/// Depth and end-of-file status inherited by a selected tree child.
pub(super) fn child_context(parent_depth:u32,parent_ends:bool,position:usize,children:usize)
    -> (out:(u32,bool))
    ensures out.0 as int == if parent_depth==0 {0int} else {parent_depth as int-1},
        out.1 == (parent_ends && (if position==usize::MAX {position as int} else {position as int+1})==children),
{
    (parent_depth.saturating_sub(1),parent_ends && position.saturating_add(1)==children)
}

pub(super) struct Child<R> {
    pub(super) visit:Visit,
    pub(super) record:R,
    pub(super) depth:u32,
    pub(super) ends_file:bool,
}

/// Admit a recursive step only for a selected child of a nonterminal node.
pub(super) fn recursive_child<R>(visit:Visit,record:R,parent_depth:u32,parent_ends:bool,children:usize)
    -> (out:Option<Child<R>>)
    ensures out.is_some() == (parent_depth > 0 && visit.index < children),
        out matches Some(child) ==> child.visit == visit && child.record == record
            && child.depth as int+1 == parent_depth
            && child.ends_file == (parent_ends && visit.index as int+1 == children),
{
    if parent_depth == 0 || visit.index >= children { return None; }
    let (depth,ends_file) = child_context(parent_depth,parent_ends,visit.index,children);
    Some(Child { visit,record,depth,ends_file })
}

#[derive(Clone, Copy)]
pub(super) struct RangeShape<P> {
    pub(super) logical_bytes:u64,
    pub(super) chunk_count:u64,
    pub(super) tree_depth:u32,
    pub(super) profile:P,
    pub(super) ends_file:bool,
}

/// Carry the selected wire row and its inherited profile into offset descent.
pub(super) fn offset_child<P:Copy>(visit:Visit,parent:RangeShape<P>,children:usize) -> (out:RangeShape<P>)
    ensures out.logical_bytes == visit.length, out.chunk_count == visit.chunks,
        out.tree_depth as int == if parent.tree_depth == 0 {0int} else {parent.tree_depth as int - 1},
        out.profile == parent.profile,
        out.ends_file == (parent.ends_file && (if visit.index == usize::MAX {visit.index as int} else {visit.index as int + 1}) == children),
{
    let (tree_depth,ends_file) = child_context(parent.tree_depth,parent.ends_file,visit.index,children);
    RangeShape { logical_bytes:visit.length,chunk_count:visit.chunks,tree_depth,profile:parent.profile,ends_file }
}

pub(super) struct RangeNode<R,P,Q> {
    pub(super) object:ObjectId,
    pub(super) record:R,
    pub(super) shape:RangeShape<P>,
    pub(super) base_offset:u64,
    pub(super) path:Q,
}

/// Load the chosen file root and retain its role and shape for traversal.
pub(super) fn load_range_root<R,P,Q,E,L>(
    object:ObjectId,shape:RangeShape<P>,path:Q,load:L,
) -> (out:Result<RangeNode<R,P,Q>,E>)
    where L:FnOnce(ObjectId)->Result<R,E>,
    requires load.requires((object,)),
    ensures match out {
        Ok(node) => node.object == object && node.shape == shape && node.path == path
            && node.base_offset == 0 && load.ensures((object,),Ok(node.record)),
        Err(error) => load.ensures((object,),Err(error)),
    },
{
    let record = load(object)?;
    Ok(RangeNode {object,record,shape,base_offset:0,path})
}

impl<R> Child<R> {
    /// Construct the exact node passed to the recursive walker.
    pub(super) fn into_range_node<P,Q>(self,profile:P,path:Q) -> (out:RangeNode<R,P,Q>)
        ensures out.object == self.visit.object && out.record == self.record
            && out.shape.logical_bytes == self.visit.length && out.shape.chunk_count == self.visit.chunks
            && out.shape.tree_depth == self.depth && out.shape.profile == profile
            && out.shape.ends_file == self.ends_file && out.base_offset == self.visit.base && out.path == path,
    {
        RangeNode {
            object:self.visit.object,
            record:self.record,
            shape:RangeShape {
                logical_bytes:self.visit.length,
                chunk_count:self.visit.chunks,
                tree_depth:self.depth,
                profile,
                ends_file:self.ends_file,
            },
            base_offset:self.visit.base,
            path,
        }
    }

}

/// Construct the child passed to the recursive walker after checking depth and index.
pub(super) fn admit_range_node<R,P,Q>(pair:(Visit,R),context:(u32,bool,usize),profile:P,path:Q)
    -> (out:Option<RangeNode<R,P,Q>>)
    ensures out.is_some() == (context.0 > 0 && pair.0.index < context.2),
        out matches Some(node) ==> admitted_range_node(pair,context,profile,path,node),
{
    let child = recursive_child(pair.0,pair.1,context.0,context.1,context.2)?;
    Some(child.into_range_node(profile,path))
}

/// Hand the exact admitted node and original state to the recursive worker.
pub(super) fn append_child<R,P,Q,S,E,F,G>(pair:(Visit,R),state:S,context:(u32,bool,usize),
    profile:P,path:Q,step:F,reject:G) -> (out:Result<S,E>)
    where F:FnOnce(S,RangeNode<R,P,Q>)->Result<S,E>, G:FnOnce()->E,
    requires
        forall|node:RangeNode<R,P,Q>| admitted_range_node(pair,context,profile,path,node)
            ==> #[trigger] step.requires((state,node)),
        (context.0 == 0 || pair.0.index >= context.2) ==> reject.requires(()),
    ensures if context.0 > 0 && pair.0.index < context.2 {
        exists|node:RangeNode<R,P,Q>| admitted_range_node(pair,context,profile,path,node)
            && #[trigger] step.ensures((state,node),out)
    } else {
        out matches Err(e) && reject.ensures((),e)
    },
{
    let Some(node) = admit_range_node(pair,context,profile,path) else {
        return Err(reject());
    };
    assert(admitted_range_node(pair,context,profile,path,node));
    let result = step(state,node);
    assert(step.ensures((state,node),result));
    result
}

pub(super) open spec fn admitted_range_node<R,P,Q>(pair:(Visit,R),context:(u32,bool,usize),profile:P,path:Q,
    node:RangeNode<R,P,Q>) -> bool
{
    &&& context.0 > 0 && pair.0.index < context.2
    &&& node.object == pair.0.object && node.record == pair.1 && node.base_offset == pair.0.base
    &&& node.shape.logical_bytes == pair.0.length && node.shape.chunk_count == pair.0.chunks
    &&& node.shape.tree_depth as int+1 == context.0 && node.shape.profile == profile
    &&& node.shape.ends_file == (context.1 && pair.0.index as int+1 == context.2)
    &&& node.path == path
}

/// Pass the selected visit and its paired record together into recursion.
pub(super) fn descend<R,T,E,VisitChild>(
    pair: (Visit,R), visit: VisitChild,
) -> (out: Result<T,E>)
    where VisitChild: FnOnce(Visit,R) -> Result<T,E>,
    requires visit.requires((pair.0,pair.1)),
    ensures visit.ensures((pair.0,pair.1),out),
{
    visit(pair.0,pair.1)
}

/// Pull the next exact loaded visit and record, preserving the remaining sequence.
pub(super) fn next_loaded<R>(iter:&mut std::vec::IntoIter<(Visit,R)>) -> (out:Option<(Visit,R)>)
    ensures match out {
        Some(pair) => (*old(iter)).remaining().len() > 0 && pair == (*old(iter)).remaining().first()
            && (*final(iter)).remaining() == (*old(iter)).remaining().drop_first(),
        None => (*old(iter)).remaining().len() == 0 && (*final(iter)).remaining().len() == 0,
    },
{
    iter.next()
}

/// Thread traversal state through the loaded children in their original order.
pub(super) fn descend_in_order<R,S,E,F>(pairs:Vec<(Visit,R)>,initial:S,visit:F)
    -> (out:Result<S,E>)
    where F:Fn(S,Visit,R)->Result<S,E>,
    requires forall|state:S,v:Visit,r:R| #[trigger] visit.requires((state,v,r)),
    ensures exists|states:Seq<S>| #[trigger] states.first() == initial &&
        1 <= states.len() <= pairs.len()+1 &&
        (forall|i:int| 0 <= i < states.len()-1 ==>
            #[trigger] visit.ensures((states[i],pairs@[i].0,pairs@[i].1),Ok(states[i+1]))) &&
        match out {
            Ok(state) => states.len() == pairs.len()+1 && states.last() == state,
            Err(error) => states.len() <= pairs.len() &&
                visit.ensures((states.last(),pairs@[states.len()-1].0,pairs@[states.len()-1].1),Err(error)),
        },
{
    let mut state = initial;
    let mut iter = pairs.into_iter();
    let ghost mut steps = seq![initial];
    let ghost mut n = 0int;
    loop
        invariant 0 <= n <= pairs.len(), iter.remaining() == pairs@.skip(n),
            steps.len() == n+1, steps.first() == initial, steps.last() == state,
            forall|s:S,v:Visit,r:R| #[trigger] visit.requires((s,v,r)),
            forall|i:int| 0 <= i < n ==>
                #[trigger] visit.ensures((steps[i],pairs@[i].0,pairs@[i].1),Ok(steps[i+1])),
        decreases pairs.len()-n,
    {
        let Some(pair) = next_loaded(&mut iter) else {
            assert(n == pairs.len());
            return Ok(state);
        };
        assert(pair == pairs@[n]);
        match descend(pair, |v:Visit,r:R| -> (result:Result<S,E>)
            requires visit.requires((state,v,r)),
            ensures visit.ensures((state,v,r),result),
        { visit(state,v,r) }) {
            Ok(next) => {
                let ghost previous = steps;
                proof {
                    steps = steps.push(next);
                    assert forall|i:int| 0 <= i < n+1 implies
                        #[trigger] visit.ensures((steps[i],pairs@[i].0,pairs@[i].1),Ok(steps[i+1])) by {
                        if i < n {
                            assert(steps[i] == previous[i] && steps[i+1] == previous[i+1]);
                        }
                    };
                    n = n+1;
                }
                state = next;
            },
            Err(error) => { return Err(error); },
        }
    }
}

}
