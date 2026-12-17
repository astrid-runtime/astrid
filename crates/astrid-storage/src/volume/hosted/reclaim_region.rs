//! Bind a reclaimed region's destination extent to its streamed copy.
use std::collections::BTreeMap;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
#[path = "reclaim_region/overlay_replay.rs"]
mod overlay_replay;

#[path = "reclaim_region/state_update.rs"]
mod state_update;

pub(super) use state_update::{install_recovered_overlay, install_truncate};

verus! {

/// Complete publication only after the active name is durable and cleanup succeeds.
pub(super) fn finish_name_publication<E,S,C>(pending:&mut bool,sync:S,cleanup:C)
    -> (out:Result<(),E>)
    where S:FnOnce()->Result<(),E>, C:FnOnce()->Result<(),E>,
    requires *old(pending) ==> sync.requires(()) && cleanup.requires(()),
    ensures
        out.is_ok() ==> !*final(pending),
        out.is_err() ==> *final(pending)==*old(pending),
        *old(pending) && out.is_ok() ==> sync.ensures((),Ok(())) && cleanup.ensures((),Ok(())),
{
    if !*pending {
        return Ok(());
    }
    sync()?;
    cleanup()?;
    *pending=false;
    Ok(())
}

pub(super) enum SwapError<E> { Prepare(E), Publish(E) }

/// Submit the staged handle for publication only after syncing and locking it.
pub(super) fn publish_prepared<T,E,S,L,P>(file:&T,sync:S,lock:L,publish:P)
    -> (out:Result<(),SwapError<E>>)
    where S:FnOnce(&T)->Result<(),E>, L:FnOnce(&T)->Result<(),E>, P:FnOnce(&T)->Result<(),E>,
    requires sync.requires((file,)), lock.requires((file,)), publish.requires((file,)),
    ensures match out {
        Ok(())=>sync.ensures((file,),Ok(())) && lock.ensures((file,),Ok(()))
            && publish.ensures((file,),Ok(())),
        Err(SwapError::Prepare(error))=>sync.ensures((file,),Err(error))
            || (sync.ensures((file,),Ok(())) && lock.ensures((file,),Err(error))),
        Err(SwapError::Publish(error))=>sync.ensures((file,),Ok(()))
            && lock.ensures((file,),Ok(())) && publish.ensures((file,),Err(error)),
    },
{
    match sync(file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(SwapError::Prepare(error)),
    }
    match lock(file) {
        Ok(_value)=>{ assert(_value==()); },
        Err(error)=>return Err(SwapError::Prepare(error)),
    }
    match publish(file) {
        Ok(_value)=>{ assert(_value==()); Ok(()) },
        Err(error)=>Err(SwapError::Publish(error)),
    }
}

pub(super) enum RecoveryArtifact { Active, Previous, Temporary, Create }

/// Preserve the active volume, or select a locked predecessor before staging.
pub(super) fn select_artifact(active:bool,previous:bool,temporary:bool) -> (out:RecoveryArtifact)
    ensures
        (out is Active)==active,
        (out is Previous)==(!active && previous),
        (out is Temporary)==(!active && !previous && temporary),
        (out is Create)==(!active && !previous && !temporary),
{
    if active { RecoveryArtifact::Active }
    else if previous { RecoveryArtifact::Previous }
    else if temporary { RecoveryArtifact::Temporary }
    else { RecoveryArtifact::Create }
}

#[derive(Clone,Copy)]
pub(super) struct ReadExtent {
    pub(super) start:u64,
    pub(super) stop:u64,
    pub(super) physical:u64,
}

/// Retain exactly the observed extents affected by the new logical end.
pub(super) fn push_truncate(rows:&mut Vec<ReadExtent>,row:ReadExtent,length:u64)
    ensures final(rows)@==if row.start>=length || row.stop>length {old(rows)@.push(row)} else {old(rows)@},
{
    if row.start>=length || row.stop>length {
        rows.push(row);
    }
}

/// The predecessor bound admits all affected rows from a nonoverlapping map.
pub(super) proof fn truncate_in_scan(
    rows:Seq<ReadExtent>,length:u64,previous:int,first:u64,index:int,
)
    requires
        -1<=previous<rows.len(), 0<=index<rows.len(),
        rows[index].start>=length || rows[index].stop>length,
        previous>=0 ==> rows[previous].start<=length,
        forall|i:int| previous<i<rows.len() ==> (#[trigger] rows[i]).start>length,
        forall|i:int,j:int| 0<=i<j<rows.len() ==> (#[trigger] rows[i]).stop<=(#[trigger] rows[j]).start,
        forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows[i]).start<rows[i].stop,
        first==if previous>=0 && rows[previous].stop>length {rows[previous].start} else {length},
    ensures first<=rows[index].start,
{
    if index<previous {
        assert(rows[index].stop<=rows[previous].start);
        assert(rows[index].start<rows[index].stop);
    } else if index>previous {
        assert(rows[index].start>length);
    }
}

#[derive(Clone,Copy,Debug)]
pub(super) struct Extent {
    pub(super) logical_end:u64,
    pub(super) physical_offset:u64,
}

/// Mutable logical region state shared by legacy and paged recovery.
#[derive(Debug)]
pub(super) struct RegionState<Page> {
    pub(super) length: u64,
    // Legacy namespaces retain their map here until conversion. Paged
    // namespaces retain only writes since their last bounded checkpoint.
    pub(super) extents: BTreeMap<u64,Extent>,
    pub(super) root: Option<Page>,
    // A truncate permanently clips the old base, even after logical regrowth.
    pub(super) base_limit: u64,
}

/// Install the decoded legacy map without carrying a paged base.
pub(super) fn legacy_region_state<Page>(length:u64,extents:BTreeMap<u64,Extent>)
    -> (state:RegionState<Page>)
    ensures state.length==length, state.extents@==extents@,
        state.root is None, state.base_limit==0,
        vstd::std_specs::btree::btree_map_inv(&extents)
            ==> vstd::std_specs::btree::btree_map_inv(&state.extents),
{
    RegionState {length,extents,root:None,base_limit:0}
}

pub(super) open spec fn insert_fragment(rows:Map<u64,Extent>,part:Option<ReadExtent>) -> Map<u64,Extent> {
    match part {
        None=>rows,
        Some(r)=>rows.insert(r.start,Extent{logical_end:r.stop,physical_offset:r.physical}),
    }
}

pub(super) open spec fn replaced(rows:Map<u64,Extent>,row:ReadExtent,start:u64,end:u64) -> Map<u64,Extent> {
    insert_fragment(insert_fragment(rows.remove(row.start),
            if row.start<start {Some(ReadExtent{start:row.start,stop:start,physical:row.physical})}
            else {None}),
            if end<row.stop {Some(ReadExtent{start:end,stop:row.stop,
                physical: if row.physical as int+end-row.start<=u64::MAX {
                    (row.physical as int+end-row.start) as u64
                } else {u64::MAX}})}
            else {None})
}

/// Replace one old entry with precisely its surviving fragments.
fn replace_extent(rows:&mut BTreeMap<u64,Extent>,row:ReadExtent,start:u64,end:u64)
    requires vstd::std_specs::btree::btree_map_inv(old(rows)), vstd::laws_cmp::obeys_cmp::<u64>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        row.start<end, start<row.stop, start<end,
    ensures vstd::std_specs::btree::btree_map_inv(final(rows)),
        final(rows)@==replaced(old(rows)@,row,start,end),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let (left,right)=split_overlay(row,start,end);
    rows.remove(&row.start);
    if let Some(part)=left {
        rows.insert(part.start,Extent{logical_end:part.stop,physical_offset:part.physical});
    }
    if let Some(part)=right {
        rows.insert(part.start,Extent{logical_end:part.stop,physical_offset:part.physical});
    }
}

pub(super) open spec fn replaced_prefix(
    initial:Map<u64,Extent>,selected:Seq<ReadExtent>,count:nat,start:u64,end:u64,
) -> Map<u64,Extent>
    recommends count<=selected.len(),
    decreases count,
{
    if count==0 { initial }
    else { replaced(replaced_prefix(initial,selected,(count-1) as nat,start,end),selected[count-1],start,end) }
}

/// The overwrite fold preserves every key that no replacement can touch.
pub(super) proof fn overwrite_preserves_other_key(
    initial:Map<u64,Extent>,selected:Seq<ReadExtent>,count:nat,write:ReadExtent,key:u64,
)
    requires count<=selected.len(), key!=write.start, key!=write.stop,
        forall|i:int| 0<=i<count ==> (#[trigger] selected[i]).start!=key,
    ensures
        replaced_prefix(initial,selected,count,write.start,write.stop).contains_key(key)
            ==initial.contains_key(key),
        initial.contains_key(key) ==>
            replaced_prefix(initial,selected,count,write.start,write.stop)[key]==initial[key],
    decreases count,
{
    if count>0 {
        assert(selected[count-1].start!=key);
        overwrite_preserves_other_key(initial,selected,(count-1) as nat,write,key);
    }
}

/// Apply the overwrite to all selected old rows, then install the new extent.
pub(super) fn install_overlay(rows:&mut BTreeMap<u64,Extent>,selected:&[ReadExtent],write:ReadExtent)
    requires vstd::std_specs::btree::btree_map_inv(old(rows)), vstd::laws_cmp::obeys_cmp::<u64>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        write.start<write.stop,
        forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<write.stop
            && write.start<selected@[i].stop,
    ensures vstd::std_specs::btree::btree_map_inv(final(rows)),
        final(rows)@==replaced_prefix(old(rows)@,selected@,selected.len() as nat,write.start,write.stop)
            .insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical}),
        final(rows)@.contains_key(write.start),
        final(rows)@[write.start]==(Extent{logical_end:write.stop,physical_offset:write.physical}),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut index=0usize;
    while index<selected.len()
        invariant index<=selected.len(), write.start<write.stop,
            vstd::std_specs::btree::btree_map_inv(rows),
            vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
            forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<write.stop
                && write.start<selected@[i].stop,
            rows@==replaced_prefix(old(rows)@,selected@,index as nat,write.start,write.stop),
        decreases selected.len()-index,
    {
        replace_extent(rows,selected[index],write.start,write.stop);
        index=index.saturating_add(1);
    }
    rows.insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical});
}

pub(super) open spec fn recovered_overlay<Page>(
    before:RegionState<Page>,after:RegionState<Page>,selected:Seq<ReadExtent>,write:ReadExtent,length:u64,
) -> bool {
    &&& after.extents@==replaced_prefix(before.extents@,selected,selected.len() as nat,write.start,write.stop)
        .insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical})
    &&& after.length==length
    &&& after.root==before.root && after.base_limit==before.base_limit
}

pub(super) open spec fn covers(row:ReadExtent,at:int) -> bool {
    row.start<=at<row.stop
}

pub(super) open spec fn physical_at(row:ReadExtent,at:int) -> int {
    row.physical as int+at-row.start
}

pub(super) open spec fn disjoint(left:ReadExtent,right:ReadExtent) -> bool {
    left.stop<=right.start || right.stop<=left.start
}

/// Keep a row's original physical prefix below the new region length.
fn truncate_extent(row:ReadExtent,length:u64) -> (out:Option<ReadExtent>)
    requires row.start<row.stop,
    ensures out.is_some()==(row.start<length),
        out matches Some(kept) ==> kept.start==row.start && kept.physical==row.physical
            && kept.start<kept.stop
            && kept.stop==(if row.stop<length {row.stop} else {length}),
{
    if row.start>=length {
        None
    } else {
        Some(ReadExtent{start:row.start,stop:row.stop.min(length),physical:row.physical})
    }
}

pub(super) open spec fn truncated_prefix(
    initial:Map<u64,Extent>,selected:Seq<ReadExtent>,count:nat,length:u64,
) -> Map<u64,Extent>
    recommends count<=selected.len(),
    decreases count,
{
    if count==0 { initial } else {
        let row=selected[count-1];
        let prior=truncated_prefix(initial,selected,(count-1) as nat,length).remove(row.start);
        if row.start>=length { prior } else {
            prior.insert(row.start,Extent{
                logical_end:if row.stop<length {row.stop} else {length},
                physical_offset:row.physical,
            })
        }
    }
}

/// When selection is faithful and covers the clipped suffix, each key is
/// removed at or beyond the new end or preserves its clipped old extent.
pub(super) proof fn truncate_map_key(
    initial:Map<u64,Extent>,selected:Seq<ReadExtent>,count:nat,length:u64,key:u64,
)
    requires
        count<=selected.len(),
        forall|i:int| 0<=i<count ==> initial.contains_key((#[trigger] selected[i]).start)
            && initial[selected[i].start].logical_end==selected[i].stop
            && initial[selected[i].start].physical_offset==selected[i].physical,
        initial.contains_key(key) && (key>=length || initial[key].logical_end>length)
            ==> exists|i:int| 0<=i<count && (#[trigger] selected[i]).start==key,
    ensures
        truncated_prefix(initial,selected,count,length).contains_key(key)
            == (initial.contains_key(key) && key<length),
        initial.contains_key(key) && key<length ==>
            truncated_prefix(initial,selected,count,length)[key]==(Extent{
                logical_end:if initial[key].logical_end<length {initial[key].logical_end} else {length},
                physical_offset:initial[key].physical_offset,
            }),
    decreases count,
{
    if count==0 {
        assert(initial.contains_key(key) ==> key<length && initial[key].logical_end<=length);
    } else {
        let last=selected[count-1];
        if last.start==key {
            assert(initial.contains_key(key));
        } else {
            assert(initial.contains_key(key) && (key>=length || initial[key].logical_end>length)
                ==> exists|i:int| 0<=i<count-1 && (#[trigger] selected[i]).start==key) by {
                if initial.contains_key(key) && (key>=length || initial[key].logical_end>length) {
                    let i=choose|i:int| 0<=i<count && (#[trigger] selected[i]).start==key;
                    assert(i<count-1);
                }
            }
            truncate_map_key(initial,selected,(count-1) as nat,length,key);
        }
    }
}

/// Remove the selected suffix entries and retain only their clipped prefixes.
pub(super) fn truncate_selected(rows:&mut BTreeMap<u64,Extent>,selected:&[ReadExtent],length:u64)
    requires vstd::std_specs::btree::btree_map_inv(old(rows)), vstd::laws_cmp::obeys_cmp::<u64>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<selected@[i].stop,
    ensures vstd::std_specs::btree::btree_map_inv(final(rows)),
        final(rows)@==truncated_prefix(old(rows)@,selected@,selected.len() as nat,length),
        (forall|i:int| 0<=i<selected.len() ==> old(rows)@.contains_key((#[trigger] selected@[i]).start)
            && old(rows)@[selected@[i].start].logical_end==selected@[i].stop
            && old(rows)@[selected@[i].start].physical_offset==selected@[i].physical)
        ==> (forall|key:u64|
            (old(rows)@.contains_key(key) && (key>=length || old(rows)@[key].logical_end>length)
                ==> exists|i:int| 0<=i<selected.len() && (#[trigger] selected@[i]).start==key)
            ==> (#[trigger] final(rows)@.contains_key(key)) == (old(rows)@.contains_key(key) && key<length)),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut index=0usize;
    while index<selected.len()
        invariant index<=selected.len(), vstd::std_specs::btree::btree_map_inv(rows),
            vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
            forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<selected@[i].stop,
            rows@==truncated_prefix(old(rows)@,selected@,index as nat,length),
        decreases selected.len()-index,
    {
        let row=selected[index];
        rows.remove(&row.start);
        if let Some(kept)=truncate_extent(row,length) {
            rows.insert(kept.start,Extent{logical_end:kept.stop,physical_offset:kept.physical});
        }
        index=index.saturating_add(1);
    }
    assert forall|key:u64|
        ((forall|i:int| 0<=i<selected.len() ==> old(rows)@.contains_key((#[trigger] selected@[i]).start)
            && old(rows)@[selected@[i].start].logical_end==selected@[i].stop
            && old(rows)@[selected@[i].start].physical_offset==selected@[i].physical)
        && (old(rows)@.contains_key(key) && (key>=length || old(rows)@[key].logical_end>length)
            ==> exists|i:int| 0<=i<selected.len() && (#[trigger] selected@[i]).start==key))
        implies (#[trigger] rows@.contains_key(key))==(old(rows)@.contains_key(key) && key<length)
    by {
        truncate_map_key(old(rows)@,selected@,selected.len() as nat,length,key);
    };
}

/// A truncate followed by growth cannot enlarge the original base visibility.
pub(super) fn truncate_base(base:u64,length:u64) -> (out:u64)
    ensures out<=base && out<=length,
        out==(if base<length {base} else {length}),
{
    base.min(length)
}

/// Retain precisely the old fragments outside an overriding write.
pub(super) fn split_overlay(row:ReadExtent,start:u64,end:u64)
    -> (parts:(Option<ReadExtent>,Option<ReadExtent>))
    requires row.start<end, start<row.stop, start<end,
    ensures
        parts.0.is_some()==(row.start<start),
        parts.1.is_some()==(end<row.stop),
        parts.0 matches Some(left) ==> left.start==row.start && left.stop==start
            && left.physical==row.physical,
        parts.1 matches Some(right) ==> right.start==end && right.stop==row.stop
            && right.physical==(if row.physical as int+end-row.start<=u64::MAX {
                row.physical as int+end-row.start
            } else {u64::MAX as int}),
        forall|at:int| (#[trigger] covers(row,at)) && (at<start || end<=at) <==>
            ((parts.0 matches Some(left) && covers(left,at))
                || (parts.1 matches Some(right) && covers(right,at))),
        parts.0 matches Some(left) ==> forall|at:int| #[trigger] covers(left,at)
            ==> physical_at(left,at)==physical_at(row,at),
        parts.1 matches Some(right) ==> forall|at:int| #[trigger] covers(right,at)
            && physical_at(row,at)<=u64::MAX ==> physical_at(right,at)==physical_at(row,at),
        forall|neighbor:ReadExtent| #[trigger] disjoint(row,neighbor) ==>
            (parts.0 matches Some(left) ==> disjoint(left,neighbor))
            && (parts.1 matches Some(right) ==> disjoint(right,neighbor)),
{
    let left=if row.start<start {
        Some(ReadExtent{start:row.start,stop:start,physical:row.physical})
    } else { None };
    let right=if end<row.stop {
        Some(ReadExtent{
            start:end,stop:row.stop,physical:row.physical.saturating_add(end.saturating_sub(row.start)),
        })
    } else { None };
    (left,right)
}

/// Retain an extent from the bounded map scan exactly when it overlaps.
pub(super) fn push_overlap(rows:&mut Vec<ReadExtent>,row:ReadExtent,offset:u64,end:u64)
    ensures final(rows)@==if row.start<end && row.stop>offset {old(rows)@.push(row)} else {old(rows)@},
{
    if row.start<end && row.stop>offset {
        rows.push(row);
    }
}

/// The bounded map scan contains every overlapping row when the predecessor
/// is the last start at or before the read, and extents do not overlap.
pub(super) proof fn overlap_in_scan(
    rows:Seq<ReadExtent>,offset:u64,end:u64,previous:int,first:u64,index:int,
)
    requires
        offset<end,
        -1<=previous<rows.len(),
        0<=index<rows.len(),
        rows[index].start<end && rows[index].stop>offset,
        previous>=0 ==> rows[previous].start<=offset,
        forall|i:int| previous<i<rows.len() ==> (#[trigger] rows[i]).start>offset,
        forall|i:int,j:int| 0<=i<j<rows.len() ==> (#[trigger] rows[i]).stop<=(#[trigger] rows[j]).start,
        first==if previous>=0 && rows[previous].stop>offset {rows[previous].start} else {offset},
    ensures first<=rows[index].start<end,
{
    if index<previous {
        assert(rows[index].stop<=rows[previous].start);
    } else if index>previous {
        assert(rows[index].start>offset);
    }
}

/// A bounded raw scan followed by the overlap filter retains exactly the
/// extents that can affect the window, in their original order.
pub(super) proof fn complete_overlap_selection(
    rows:Seq<ReadExtent>,offset:u64,end:u64,previous:int,first:u64,
)
    requires
        offset<end, -1<=previous<rows.len(),
        previous>=0 ==> rows[previous].start<=offset,
        forall|i:int| previous<i<rows.len() ==> (#[trigger] rows[i]).start>offset,
        forall|i:int,j:int| 0<=i<j<rows.len() ==> (#[trigger] rows[i]).stop<=(#[trigger] rows[j]).start,
        first==if previous>=0 && rows[previous].stop>offset {rows[previous].start} else {offset},
    ensures
        rows.filter(|row:ReadExtent| first<=row.start<end)
            .filter(|row:ReadExtent| row.start<end && row.stop>offset)
        ==rows.filter(|row:ReadExtent| row.start<end && row.stop>offset),
{
    let candidate=|row:ReadExtent| first<=row.start<end;
    let overlaps=|row:ReadExtent| row.start<end && row.stop>offset;
    assert forall|row:ReadExtent| rows.contains(row) && overlaps(row) implies candidate(row) by {
        let index=rows.index_of(row);
        assert(rows[index]==row);
        overlap_in_scan(rows,offset,end,previous,first,index);
    }
    filter_covering_selection(rows,candidate,overlaps);
}

proof fn filter_covering_selection(
    rows:Seq<ReadExtent>,candidate:spec_fn(ReadExtent)->bool,keep:spec_fn(ReadExtent)->bool,
)
    requires forall|r:ReadExtent| #[trigger] rows.contains(r) && keep(r) ==> candidate(r),
    ensures rows.filter(candidate).filter(keep)==rows.filter(keep),
    decreases rows.len(),
{
    reveal_with_fuel(Seq::<_>::filter,3);
    if rows.len()>0 {
        let prior=rows.drop_last();
        assert forall|r:ReadExtent| #[trigger] prior.contains(r) implies rows.contains(r) by {
            assert(rows[prior.index_of(r)]==r);
        }
        filter_covering_selection(prior,candidate,keep);
        let last=rows.last();
        assert(rows.contains(last));
        if candidate(last) {
            let filtered=prior.filter(candidate);
            assert(filtered.push(last).drop_last() =~= filtered);
            assert(filtered.push(last).last()==last);
        } else {
            assert(!keep(last));
        }
    }
}

pub(super) open spec fn painted(
    image:Seq<u8>,rows:Seq<ReadExtent>,count:nat,initial:Seq<u8>,offset:u64,end:u64,
) -> Seq<u8>
    recommends count<=rows.len(),
    decreases count,
{
    if count==0 { initial }
    else {
        let row=rows[count-1];
        paint_extent(image,painted(image,rows,(count-1) as nat,initial,offset,end),
            row.start,row.stop,row.physical,offset,end)
    }
}

/// The last selected extent covering a byte determines that byte. Holes
/// retain the byte already supplied by the base and zero-fill layers.
pub(super) open spec fn overlay_byte_at(
    image:Seq<u8>,rows:Seq<ReadExtent>,count:nat,base:u8,logical:int,
) -> u8
    decreases count,
{
    if count==0 {base} else {
        let row=rows[count-1];
        if row.start<=logical<row.stop {
            image[row.physical as int+logical-row.start]
        } else {
            overlay_byte_at(image,rows,(count-1) as nat,base,logical)
        }
    }
}

pub(super) proof fn painted_byte_matches_layers(
    image:Seq<u8>,rows:Seq<ReadExtent>,count:nat,initial:Seq<u8>,
    offset:u64,end:u64,at:int,
)
    requires count<=rows.len(), offset<=end,
        end as int-offset<=initial.len(), 0<=at<end as int-offset,
        forall|i:int| 0<=i<count ==> (#[trigger] rows[i]).start<=rows[i].stop
            && rows[i].physical as int+rows[i].stop-rows[i].start<=image.len(),
    ensures
        painted(image,rows,count,initial,offset,end).len()==initial.len(),
        painted(image,rows,count,initial,offset,end)[at]
            ==overlay_byte_at(image,rows,count,initial[at],offset as int+at),
    decreases count,
{
    if count==0 {return;}
    let previous=(count-1) as nat;
    painted_byte_matches_layers(image,rows,previous,initial,offset,end,at);
    let before=painted(image,rows,previous,initial,offset,end);
    let row=rows[previous as int];
    let first=if row.start>offset {row.start} else {offset};
    let last=if row.stop<end {row.stop} else {end};
    let logical=offset as int+at;
    assert(row.start<=row.stop && row.physical as int+row.stop-row.start<=image.len());
    if first<last {
        let prefix=before.take(first as int-offset);
        let start=row.physical as int+first-row.start;
        let body=image.subrange(start,start+last-first);
        let suffix=before.skip(last as int-offset);
        let painted_now=painted(image,rows,count,initial,offset,end);
        assert(painted_now==prefix+body+suffix);
        if logical<first {
            assert(painted_now[at]==prefix[at]);
        } else if logical<last {
            assert(painted_now[at]==body[logical-first]);
        } else {
            assert(painted_now[at]==suffix[logical-last]);
        }
    }
}

/// Apply all selected overlay extents in their supplied order.
pub(super) fn apply_overlay<S:ExtentInput>(source:&S,rows:&[ReadExtent],offset:u64,end:u64,buffer:&mut [u8])
    -> (out:Result<(),CopyExtentError<S::Error>>)
    requires end as int<=offset as int+old(buffer).len(),
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> final(buffer)@==painted(source.image(),rows@,rows.len() as nat,old(buffer)@,offset,end),
{
    let mut index=0usize;
    while index<rows.len()
        invariant index<=rows.len(), buffer.len()==old(buffer).len(),
            end as int<=offset as int+buffer.len(),
            buffer@==painted(source.image(),rows@,index as nat,old(buffer)@,offset,end),
        decreases rows.len()-index,
    {
        let row=rows[index];
        read_extent(source,row.start,row.stop,row.physical,offset,end,buffer)?;
        index=index.saturating_add(1);
    }
    Ok(())
}

/// Include the predecessor only if its extent crosses the read start.
pub(super) fn overlay_start(offset:u64,predecessor:Option<(u64,u64)>) -> (first:u64)
    requires predecessor matches Some((start,_)) ==> start<=offset,
    ensures first<=offset,
        first==match predecessor {
            Some((start,end)) if end>offset=>start,
            _=>offset,
        },
{
    match predecessor {
        Some((start,end)) if end>offset=>start,
        _=>offset,
    }
}

/// For ordered nonoverlapping extents, no row preceding the predecessor
/// can contribute to a range starting at offset.
pub(super) proof fn earlier_extents_end_before_read(
    rows:Seq<(u64,u64)>,predecessor:int,offset:u64,
)
    requires 0<=predecessor<rows.len(), rows[predecessor].0<=offset,
        forall|left:int,right:int| 0<=left<right<rows.len()
            ==> (#[trigger] rows[left]).1<=(#[trigger] rows[right]).0,
    ensures forall|left:int| 0<=left<predecessor ==> (#[trigger] rows[left]).1<=offset,
{
    assert forall|left:int| 0<=left<predecessor implies (#[trigger] rows[left]).1<=offset by {
        assert(rows[left].1<=rows[predecessor].0);
    }
}

pub(super) trait RegionLayers {
    type Error;
    spec fn base_byte(&self,at:int) -> Option<u8>;
    spec fn overlay_byte(&self,at:int) -> Option<u8>;

    fn zero(&self,buffer:&mut [u8])
        ensures final(buffer).len()==old(buffer).len(),
            forall|at:int| 0<=at<old(buffer).len() ==> (#[trigger] final(buffer)@[at])==0;

    fn base(&self,buffer:&mut [u8]) -> (out:Result<(),Self::Error>)
        ensures final(buffer).len()==old(buffer).len(),
            out.is_ok() ==> forall|at:int| 0<=at<old(buffer).len() ==>
                (#[trigger] final(buffer)@[at]) == self.base_byte(at).unwrap_or(old(buffer)@[at]);

    fn overlay(&self,buffer:&mut [u8]) -> (out:Result<(),Self::Error>)
        ensures final(buffer).len()==old(buffer).len(),
            out.is_ok() ==> forall|at:int| 0<=at<old(buffer).len() ==>
                (#[trigger] final(buffer)@[at]) == self.overlay_byte(at).unwrap_or(old(buffer)@[at]);
}

/// Select the logical interval read from a region, clamped to EOF and the
/// caller's capacity. The caller leaves bytes beyond this interval untouched.
// The proof bounds subtraction, the narrowing conversions and the final end.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation, clippy::cast_lossless)]
pub(super) fn region_read_window(length:u64,offset:u64,capacity:usize)
    -> (out:Option<(usize,u64)>)
    ensures
        out.is_none() == (offset>=length || capacity==0),
        out matches Some((count,end)) ==> offset<end<=length
            && count as int==end as int-offset && count<=capacity
            && (end==length || count==capacity),
{
    if offset>=length || capacity==0 { return None; }
    let remaining=length-offset;
    let count=if remaining as u128 <= capacity as u128 { remaining as usize } else { capacity };
    Some((count,offset+count as u64))
}

/// Limit paged base traversal to the part of the window still backed by
/// the checkpoint. A truncation may leave an older root with a longer range.
pub(super) fn paged_base_window<R:Copy>(
    root:Option<R>,offset:u64,end:u64,base_limit:u64,
) -> (out:Option<(R,u64)>)
    ensures
        out matches Some((selected,stop)) ==> root==Some(selected)
            && offset<stop<=end && stop<=base_limit && (stop==end || stop==base_limit),
        out.is_none() == (root.is_none() || offset>=end || offset>=base_limit),
{
    let root=root?;
    let stop=if end<base_limit {end} else {base_limit};
    if offset<stop {Some((root,stop))} else {None}
}

/// Assemble sparse bytes, giving the overlay priority over the base.
pub(super) fn read_layers<S:RegionLayers>(source:&S,buffer:&mut [u8])
    -> (out:Result<(),S::Error>)
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> forall|at:int| 0<=at<old(buffer).len() ==>
            (#[trigger] final(buffer)@[at]) == source.overlay_byte(at).unwrap_or(source.base_byte(at).unwrap_or(0)),
{
    source.zero(buffer);
    let ghost empty=buffer@;
    source.base(buffer)?;
    let ghost base=buffer@;
    source.overlay(buffer)?;
    assert forall|at:int| 0<=at<buffer.len() implies
        (#[trigger] buffer@[at]) == source.overlay_byte(at).unwrap_or(source.base_byte(at).unwrap_or(0))
    by {
        assert(empty[at]==0);
        assert(base[at]==source.base_byte(at).unwrap_or(empty[at]));
        assert(buffer@[at]==source.overlay_byte(at).unwrap_or(base[at]));
    }
    Ok(())
}

/// Limit the native layer reader to the exact window and leave the buffer
/// beyond the returned count untouched.
pub(super) fn read_region_window<E,Read>(
    length:u64,offset:u64,buffer:&mut [u8],read:Read,
) -> (out:Result<usize,E>)
    where Read:FnOnce(u64,u64,&mut [u8])->Result<(),E>,
    requires forall|end:u64,part:&mut [u8]|
        #[trigger] read.requires((offset,end,part)),
    ensures final(buffer).len()==old(buffer).len(),
        out matches Ok(count) ==> final(buffer)@.skip(count as int)==old(buffer)@.skip(count as int)
            && count<=old(buffer).len()
            && if offset>=length {count==0}
                else {count as int==if length as int-offset<old(buffer).len()
                    {length as int-offset} else {old(buffer).len() as int}},
{
    let Some((count,end))=region_read_window(length,offset,buffer.len()) else {return Ok(0);};
    read(offset,end,&mut buffer[..count])?;
    assert(buffer@.skip(count as int) =~= old(buffer)@.skip(count as int));
    Ok(count)
}

pub(super) trait ExtentInput {
    type Error;
    spec fn image(&self) -> Seq<u8>;

    fn read(&self,at:u64,buffer:&mut [u8]) -> (out:Result<(),Self::Error>)
        ensures final(buffer).len()==old(buffer).len(),
            out.is_ok() ==> at as int+old(buffer).len()<=self.image().len()
                && final(buffer)@==self.image().subrange(at as int,at as int+old(buffer).len());
}

/// Replace the selected destination interval with the physical bytes read.
pub(super) fn fill_extent<S:ExtentInput>(source:&S,at:u64,from:usize,to:usize,buffer:&mut [u8])
    -> (out:Result<(),S::Error>)
    requires from<=to<=old(buffer).len(),
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> at as int+to-from<=source.image().len()
            && final(buffer)@==old(buffer)@.take(from as int)
                +source.image().subrange(at as int,at as int+to-from)
                +old(buffer)@.skip(to as int),
{
    let part=&mut buffer[from..to];
    source.read(at,part)?;
    assert(buffer@.take(from as int) =~= old(buffer)@.take(from as int));
    assert(buffer@.skip(to as int) =~= old(buffer)@.skip(to as int));
    assert(buffer@.subrange(from as int,to as int) =~= source.image().subrange(at as int,at as int+to-from));
    assert(buffer@ =~= old(buffer)@.take(from as int)
        +source.image().subrange(at as int,at as int+to-from)+old(buffer)@.skip(to as int));
    Ok(())
}

pub(super) enum ExtentError { Physical, Destination, Length, End }
pub(super) enum CopyExtentError<E> { Range(ExtentError), Read(E) }

pub(super) open spec fn paint_extent(
    image:Seq<u8>,before:Seq<u8>,start:u64,stop:u64,physical:u64,offset:u64,end:u64,
) -> Seq<u8> {
    let first=if start>offset {start} else {offset};
    let last=if stop<end {stop} else {end};
    if first>=last { before } else {
        let at=physical as int+first-start;
        before.take(first as int-offset)+image.subrange(at,at+last-first)+before.skip(last as int-offset)
    }
}

/// Read only the intersection of the selected extent and the destination window.
pub(super) fn read_extent<S:ExtentInput>(
    source:&S,start:u64,stop:u64,physical:u64,offset:u64,end:u64,buffer:&mut [u8],
) -> (out:Result<(),CopyExtentError<S::Error>>)
    requires end as int<=offset as int+old(buffer).len(),
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> final(buffer)@==paint_extent(source.image(),old(buffer)@,start,stop,physical,offset,end),
{
    match extent_slice(start,stop,physical,offset,end) {
        Err(error)=>Err(CopyExtentError::Range(error)),
        Ok(None)=>Ok(()),
        Ok(Some((at,from,to)))=>match fill_extent(source,at,from,to,buffer) {
            Ok(())=>Ok(()),
            Err(error)=>Err(CopyExtentError::Read(error)),
        },
    }
}

/// Copy the part of a decoded paged extent that survives the base cutoff.
pub(super) fn read_paged_extent<S:ExtentInput>(
    source:&S,entry:ReadExtent,offset:u64,end:u64,base_end:u64,buffer:&mut [u8],
) -> (out:Result<(),CopyExtentError<S::Error>>)
    requires end as int<=offset as int+old(buffer).len(),
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> final(buffer)@==paint_extent(source.image(),old(buffer)@,entry.start,
            if entry.stop<base_end {entry.stop} else {base_end},entry.physical,offset,end),
{
    let stop=if entry.stop<base_end {entry.stop} else {base_end};
    read_extent(source,entry.start,stop,entry.physical,offset,end,buffer)
}

/// Translate the intersection of a logical extent and a read into one copy.
pub(super) fn extent_slice(start:u64,stop:u64,physical:u64,offset:u64,end:u64)
    -> (out:Result<Option<(u64,usize,usize)>,ExtentError>)
    ensures match out {
        Ok(None)=>(if start>offset {start} else {offset}) >= (if stop<end {stop} else {end}),
        Ok(Some((at,from,to)))=>{
            let first=if start>offset {start} else {offset};
            let last=if stop<end {stop} else {end};
            first<last && at==physical as int+first-start
                && from==first as int-offset && to==last as int-offset
        },
        Err(_)=>true,
    },
{
    let first=start.max(offset);
    let last=stop.min(end);
    if first>=last { return Ok(None); }
    let at=physical.checked_add(first.saturating_sub(start)).ok_or(ExtentError::Physical)?;
    let from=usize::try_from(first.saturating_sub(offset)).map_err(|_| ExtentError::Destination)?;
    let length=usize::try_from(last.saturating_sub(first)).map_err(|_| ExtentError::Length)?;
    let to=from.checked_add(length).ok_or(ExtentError::End)?;
    Ok(Some((at,from,to)))
}

pub(super) trait StreamOutput {
    type Error;
    spec fn hashed(&self) -> Seq<u8>;
    spec fn written(&self) -> Seq<u8>;

    fn hash(&mut self,bytes:&[u8])
        ensures final(self).hashed()==old(self).hashed()+bytes@,
            final(self).written()==old(self).written();

    fn write(&mut self,bytes:&[u8]) -> (out:Result<(),Self::Error>)
        ensures final(self).hashed()==old(self).hashed(),
            out.is_ok() ==> final(self).written()==old(self).written()+bytes@;
}

pub(super) trait StreamInput {
    type Error;
    spec fn remaining(&self) -> Seq<u8>;

    fn fill(&mut self,buffer:&mut [u8]) -> (out:Result<(),Self::Error>)
        ensures final(buffer).len()==old(buffer).len(),
            out.is_ok() ==> old(buffer).len()<=old(self).remaining().len()
                && final(buffer)@==old(self).remaining().take(old(buffer).len() as int)
                && final(self).remaining()==old(self).remaining().skip(old(buffer).len() as int);
}

/// Copy the specified prefix in order, using the same stream for the checksum.
pub(super) fn copy_stream<I:StreamInput,S:StreamOutput<Error=I::Error>>(
    source:&mut I,sink:&mut S,length:u64,buffer:&mut [u8],
) -> (out:Result<(),I::Error>)
    requires length==0 || 0<old(buffer).len()<=u64::MAX,
    ensures out.is_ok() ==> length<=old(source).remaining().len()
        && final(source).remaining()==old(source).remaining().skip(length as int)
        && final(sink).hashed()==old(sink).hashed()+old(source).remaining().take(length as int)
        && final(sink).written()==old(sink).written()+old(source).remaining().take(length as int),
{
    let ghost input=old(source).remaining();
    let ghost hashed=old(sink).hashed();
    let ghost written=old(sink).written();
    let mut remaining=length;
    while remaining!=0
        invariant remaining<=length,buffer.len()==old(buffer).len(),
            length==0 || 0<buffer.len()<=u64::MAX,
            length as int-remaining<=input.len(),
            source.remaining()==input.skip(length as int-remaining),
            sink.hashed()==hashed+input.take(length as int-remaining),
            sink.written()==written+input.take(length as int-remaining),
        decreases remaining,
    {
        let amount=remaining.min(buffer.len() as u64);
        let count=usize::try_from(amount).unwrap_or(buffer.len());
        let ghost prior=source.remaining();
        let part=&mut buffer[..count];
        source.fill(part)?;
        hash_and_write(sink,part)?;
        let ghost start=length as int-remaining;
        remaining=remaining.saturating_sub(amount);
        assert(prior.skip(count as int) =~= input.skip(length as int-remaining));
        assert(input.take(start)+part@ =~= input.take(length as int-remaining));
    }
    Ok(())
}

/// Hash and submit the same initialized slice, propagating the write outcome.
pub(super) fn hash_and_write<S:StreamOutput>(sink:&mut S,bytes:&[u8])
    -> (out:Result<(),S::Error>)
    ensures final(sink).hashed()==old(sink).hashed()+bytes@,
        out.is_ok() ==> final(sink).written()==old(sink).written()+bytes@,
{
    sink.hash(bytes);
    sink.write(bytes)
}

/// Read exactly the next bounded logical interval and advance only on success.
pub(super) fn read_next<E,F>(offset:&mut u64,end:u64,capacity:usize,read:F)
    -> (out:Result<usize,E>)
    where F:FnOnce(u64,usize)->Result<(),E>,
    requires capacity<=u64::MAX,
        forall|count:usize| 0<count<=capacity ==> #[trigger] read.requires((*old(offset),count)),
    ensures match out {
        Ok(count)=>count as int==(if *old(offset)>=end {0int}
            else if end as int-*old(offset)<capacity {end as int-*old(offset)}
            else {capacity as int})
            && (count>0 ==> read.ensures((*old(offset),count),Ok(()))),
        Err(_)=>*final(offset)==*old(offset),
    }, out matches Ok(count) ==> *final(offset)==*old(offset) as int+count,
{
    let remaining=end.saturating_sub(*offset);
    let length=usize::try_from(remaining.min(capacity as u64)).unwrap_or(capacity);
    if length==0 {
        return Ok(0);
    }
    let start=*offset;
    let result=read(start,length);
    assert(read.ensures((start,length),result));
    match result {
        Err(error)=>return Err(error),
        Ok(_value)=>{
            assert(result==Ok(_value));
            assert(_value==());
            assert(read.ensures((start,length),Ok(())));
        },
    }
    *offset=start.saturating_add(length as u64);
    Ok(length)
}

/// Leave an empty region empty. Install nonempty bytes using the exact
/// destination offset returned by copying the selected source.
pub(super) fn copy_region<K,S,E,C>(key:&K,source:&S,length:u64,copy:C)
    -> (out:Result<Option<(u64,u64)>,E>)
    where C:FnOnce(&K,&S,u64)->Result<u64,E>,
    requires length!=0 ==> copy.requires((key,source,length)),
    ensures match out {
        Ok(None)=>length==0,
        Ok(Some((width,at)))=>length>0 && width==length && copy.ensures((key,source,length),Ok(at)),
        Err(error)=>length>0 && copy.ensures((key,source,length),Err(error)),
    },
{
    if length==0 {
        return Ok(None);
    }
    let at=copy(key,source,length)?;
    Ok(Some((length,at)))
}

/// Reclaimed bytes occupy one contiguous extent at logical offset zero.
pub(super) fn reclaimed_extent(length:u64,at:u64) -> (rows:BTreeMap<u64,Extent>)
    requires 0<length, vstd::laws_cmp::obeys_cmp::<u64>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures rows@ == Map::<u64,Extent>::empty().insert(0,Extent{
        logical_end:length,physical_offset:at,
    }), vstd::std_specs::btree::btree_map_inv(&rows),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut rows=BTreeMap::new();
    rows.insert(0,Extent{logical_end:length,physical_offset:at});
    rows
}

/// Install the exact range returned by a successful streamed region copy.
pub(super) fn install_reclaimed_extent<Page>(state:&mut RegionState<Page>,length:u64,at:u64)
    requires 0<length, vstd::laws_cmp::obeys_cmp::<u64>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures final(state).length==length,
        final(state).extents@==Map::<u64,Extent>::empty().insert(0,Extent{
            logical_end:length,physical_offset:at,
        }),
        final(state).root==old(state).root, final(state).base_limit==old(state).base_limit,
        vstd::std_specs::btree::btree_map_inv(&final(state).extents),
{
    state.extents=reclaimed_extent(length,at);
    state.length=length;
}

/// Every in-bounds logical read of the rebuilt extent selects precisely the
/// corresponding window of the copied stream, independent of file placement.
pub(super) proof fn read_reclaimed_window(
    rows:Map<u64,Extent>, image:Seq<u8>, copied:Seq<u8>, physical:u64,
    length:u64, offset:u64, end:u64, before:Seq<u8>,
)
    requires
        0<length,
        rows == Map::<u64,Extent>::empty().insert(0,Extent{
            logical_end:length,physical_offset:physical,
        }),
        offset<=end<=length,
        before.len()==end as int-offset,
        physical as int+length<=image.len(),
        copied==image.subrange(physical as int,physical as int+length),
    ensures
        paint_extent(image,before,0,rows[0].logical_end,rows[0].physical_offset,offset,end)
            == copied.subrange(offset as int,end as int),
{
    assert(rows[0].logical_end==length);
    assert(rows[0].physical_offset==physical);
    if offset==end {
        assert(before =~= copied.subrange(offset as int,end as int));
    } else {
        assert(before.take(0) =~= Seq::<u8>::empty());
        assert(before.skip(end as int-offset) =~= Seq::<u8>::empty());
        assert(image.subrange(physical as int+offset,physical as int+end)
            =~= copied.subrange(offset as int,end as int));
    }
}

/// Locate the checksum slot and establish that its write stays in the header.
pub(super) fn checksum_slot(
    start:u64,fixed:u64,offset:u64,width:u64,
) -> (slot:Option<u64>)
    ensures slot matches Some(at) ==> at as int==start as int+offset
        && at as int+width<=start as int+fixed,
{
    match offset.checked_add(width) {
        Some(end) if end<=fixed=>start.checked_add(offset),
        _=>None,
    }
}

pub(super) trait ChecksumWriter {
    type Error;
    spec fn cursor(&self) -> int;
    spec fn image(&self) -> Seq<u8>;

    fn seek_checksum(&mut self,at:u64) -> (out:Result<(),Self::Error>)
        ensures out.is_ok() ==> final(self).cursor()==at
            && final(self).image()==old(self).image();

    fn write_checksum(&mut self,bytes:&[u8]) -> (out:Result<(),Self::Error>)
        ensures out.is_ok() && 0<=old(self).cursor()
            && old(self).cursor()+bytes.len()<=old(self).image().len()
            ==> final(self).image()==old(self).image().take(old(self).cursor())
                +bytes@+old(self).image().skip(old(self).cursor()+bytes.len());
}

/// Patching the checksum preserves the entire suffix after the header slot.
pub(super) fn patch_checksum<W:ChecksumWriter>(file:&mut W,at:u64,bytes:&[u8])
    -> (out:Result<(),W::Error>)
    ensures out.is_ok() && at as int+bytes.len()<=old(file).image().len()
        ==> final(file).image().skip(at as int+bytes.len())
            ==old(file).image().skip(at as int+bytes.len()),
{
    file.seek_checksum(at)?;
    file.write_checksum(bytes)?;
    proof {
        if at as int+bytes.len()<=old(file).image().len() {
            let end=at as int+bytes.len();
            assert(file.image().skip(end) =~= old(file).image().skip(end));
        }
    }
    Ok(())
}

/// A header-only rewrite preserves every logical read of the copied payload.
pub(super) proof fn read_reclaimed_after_checksum(
    original:Seq<u8>, patched:Seq<u8>, patch_end:int,
    rows:Map<u64,Extent>, copied:Seq<u8>, physical:u64,
    length:u64, offset:u64, end:u64, before:Seq<u8>,
)
    requires
        0<=patch_end<=physical,
        original.skip(patch_end)==patched.skip(patch_end),
        physical as int+length<=original.len(),
        physical as int+length<=patched.len(),
        copied==original.subrange(physical as int,physical as int+length),
        0<length,
        rows == Map::<u64,Extent>::empty().insert(0,Extent{
            logical_end:length,physical_offset:physical,
        }),
        offset<=end<=length,
        before.len()==end as int-offset,
    ensures
        paint_extent(patched,before,0,rows[0].logical_end,rows[0].physical_offset,offset,end)
            == copied.subrange(offset as int,end as int),
{
    let start=physical as int;
    let stop=start+length;
    assert(patched.subrange(start,stop) =~= original.subrange(start,stop)) by {
        assert(patched.subrange(start,stop).len()==length);
        assert(original.subrange(start,stop).len()==length);
        assert forall|i:int| 0<=i<length implies
            #[trigger] patched.subrange(start,stop)[i]
                == #[trigger] original.subrange(start,stop)[i] by {
            assert(patched.skip(patch_end)[start+i-patch_end]==patched[start+i]);
            assert(original.skip(patch_end)[start+i-patch_end]==original[start+i]);
            assert(patched.subrange(start,stop)[i]==patched[start+i]);
            assert(original.subrange(start,stop)[i]==original[start+i]);
        }
    }
    read_reclaimed_window(rows,patched,copied,physical,length,offset,end,before);
}

pub(super) trait ReclaimRegionVisitor<K,V> {
    type Error;
    spec fn visited(&self) -> Seq<(K,V)>;

    fn visit(&mut self,key:&K,value:&V) -> (out:Result<(),Self::Error>)
        ensures out.is_ok() ==> final(self).visited()==old(self).visited().push((*key,*value));
}

/// Visit entries from the retained source iterator, stopping on error.
pub(super) fn visit_reclaim_regions<K:Ord,V,F:ReclaimRegionVisitor<K,V>>(
    regions:&BTreeMap<K,V>, visitor:&mut F,
) -> (out:Result<(),F::Error>)
    requires vstd::std_specs::btree::btree_map_inv(regions),
        vstd::laws_cmp::obeys_cmp::<K>(),
    ensures out.is_ok() ==> final(visitor).visited().skip(old(visitor).visited().len() as int).to_set()
        ==regions@.kv_pairs(),
{
    #[cfg(verus_keep_ghost)]
    use vstd::std_specs::{btree::into_iter,iter::IteratorSpec};
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut iter=regions.iter();
    let ghost rows=into_iter(iter);
    let ghost refs=iter.remaining();
    let ghost initial=visitor.visited();
    let ghost index=0int;
    loop
        invariant
            0<=index<=rows.len(),
            rows.to_set()==regions@.kv_pairs(), initial==old(visitor).visited(),
            refs.unref()==rows,
            refs.len()==rows.len(),
            iter.remaining()==refs.skip(index),
            visitor.visited()==initial+rows.take(index),
        decreases rows.len()-index,
    {
        let Some((key,value))=iter.next() else {
            assert(refs.skip(index).len()==0);
            assert(index==rows.len());
            assert(rows.take(index) =~= rows);
            assert(visitor.visited()==initial+rows);
            assert(visitor.visited().skip(initial.len() as int) =~= rows);
            assert(initial==old(visitor).visited());
            return Ok(());
        };
        visitor.visit(key,value)?;
        proof {
            assert(index<refs.len());
            assert((key,value)==refs[index]);
            assert(refs.unref()[index]==(*key,*value));
            assert((*key,*value)==rows[index]);
            assert(rows.take(index).push((*key,*value)) =~= rows.take(index+1));
            assert(initial+rows.take(index).push((*key,*value))
                =~= (initial+rows.take(index)).push((*key,*value)));
            index=index+1;
        };
    }
}

}
