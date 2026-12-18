//! Checked reads from the recovered region and page index.
use crate::hosted_volume_reclaim_region::{RegionLayers, read_layers, select_read_region};
use crate::hosted_volume_region_key::VolumeRegion;
use std::collections::BTreeMap;

use super::{JournalRegions, read_reclaimed_window};
use vstd::prelude::*;

verus! {

/// An indexed read of one recovered legacy extent transfers the certified
/// logical bytes from the rebuilt image into the supplied read window.
fn read_reclaimed_window_from_media<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M, physical:u64, length:u64, offset:u64, end:u64, buffer:&mut [u8],
    Ghost(copied):Ghost<Seq<u8>>,
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires
        0<length, offset<=end<=length, old(buffer).len()==end as int-offset,
        physical as int+length<=media.image().len(),
        copied==media.image().subrange(physical as int,physical as int+length),
    ensures out.is_ok() ==> final(buffer)@==copied.subrange(offset as int,end as int),
{
    use crate::hosted_volume_reclaim_region::{Extent, read_extent};
    let ghost original=buffer@;
    let out=read_extent(media,0,length,physical,offset,end,buffer);
    proof {
        if out.is_ok() {
            let rows=Map::<u64,Extent>::empty().insert(0,Extent{
                logical_end:length,physical_offset:physical,
            });
            read_reclaimed_window(rows,media.image(),copied,physical,length,offset,end,original);
        }
    }
    out
}

/// Feed the sequential recovery cursor from the certified rebuilt extent.
fn read_reclaimed_at_recovery_cursor<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,physical:u64,length:u64,cursor:&mut u64,buffer:&mut [u8],
    Ghost(copied):Ghost<Seq<u8>>,
) -> (out:Result<usize,()>)
    requires 0<length,
        *old(cursor) as int+old(buffer).len()<=length,
        physical as int+length<=media.image().len(),
        copied==media.image().subrange(physical as int,physical as int+length),
    ensures out matches Ok(count) ==> count==old(buffer).len()
        && *final(cursor) as int==*old(cursor) as int+count
        && final(buffer)@==copied.subrange(*old(cursor) as int,*final(cursor) as int),
        out.is_err() ==> *final(cursor)==*old(cursor),
{
    let start=*cursor;
    let count=buffer.len();
    let end=start+count as u64;
    let result=read_reclaimed_window_from_media(media,physical,length,start,end,buffer,Ghost(copied));
    if result.is_err() { return Err(()); }
    let consume=|offset:u64| -> (out:Result<usize,()>)
        ensures out==if offset==start {Ok(count)} else {Err(())},
    {
        if offset==start { Ok(count) } else { Err(()) }
    };
    let out=crate::hosted_volume_read_cursor::read(cursor,consume,|| ());
    if let Ok(n)=out {
        assert(consume.ensures((start,),Ok(n)));
        assert(n==count);
        assert(*cursor==end);
    }
    out
}

/// Read a journal and arena range through the rebuilt image's exact
/// certified extent for each region. Both reads use the same selected media.
fn read_reclaimed_journal_and_arena<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M, journal:(u64,u64,u64,u64), arena:(u64,u64,u64,u64),
    journal_out:&mut [u8], arena_out:&mut [u8],
    Ghost(bytes):Ghost<JournalRegions>,
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires
        0<journal.1, journal.2<=journal.3<=journal.1,
        old(journal_out).len()==journal.3 as int-journal.2,
        journal.0 as int+journal.1<=media.image().len(),
        bytes.journal==media.image().subrange(journal.0 as int,journal.0 as int+journal.1),
        0<arena.1, arena.2<=arena.3<=arena.1,
        old(arena_out).len()==arena.3 as int-arena.2,
        arena.0 as int+arena.1<=media.image().len(),
        bytes.arena==media.image().subrange(arena.0 as int,arena.0 as int+arena.1),
    ensures out.is_ok() ==>
        final(journal_out)@==bytes.journal.subrange(journal.2 as int,journal.3 as int)
            && final(arena_out)@==bytes.arena.subrange(arena.2 as int,arena.3 as int),
{
    read_reclaimed_window_from_media(media,journal.0,journal.1,journal.2,journal.3,
        journal_out,Ghost(bytes.journal))?;
    read_reclaimed_window_from_media(media,arena.0,arena.1,arena.2,arena.3,
        arena_out,Ghost(bytes.arena))
}

/// Consume the actual production overlay fold with a certified ordered
/// selection. A byte is read from the final covering extent or retained
/// from the already reconstructed base and zero-fill layers.
fn read_recovered_overlay<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,rows:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<=end, end as int-offset<=old(buffer).len(),
        forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows@[i]).start<=rows@[i].stop
            && rows@[i].physical as int+rows@[i].stop-rows@[i].start<=media.image().len(),
    ensures out.is_ok() ==> forall|at:int| 0<=at<end as int-offset ==>
        #[trigger] final(buffer)@[at] == crate::hosted_volume_reclaim_region::overlay_byte_at(
            media.image(),rows@,rows.len() as nat,old(buffer)@[at],offset as int+at),
{
    use crate::hosted_volume_reclaim_region::{apply_overlay,painted_byte_matches_layers};
    let ghost base=buffer@;
    let out=apply_overlay(media,rows,offset,end,buffer);
    proof {
        if out.is_ok() {
            assert forall|at:int| 0<=at<end as int-offset implies
                #[trigger] buffer@[at]==crate::hosted_volume_reclaim_region::overlay_byte_at(
                    media.image(),rows@,rows.len() as nat,base[at],offset as int+at) by {
                painted_byte_matches_layers(media.image(),rows@,rows.len() as nat,base,offset,end,at);
            }
        }
    }
    out
}

/// For a faithful bounded map scan, the native overlay reader returns the
/// same bytes as if it applied every intersecting extent in the full map.
fn read_complete_recovered_overlay<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M, selected:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,buffer:&mut [u8],
    Ghost(rows):Ghost<Seq<crate::hosted_volume_reclaim_region::ReadExtent>>,
    Ghost(previous):Ghost<int>, Ghost(first):Ghost<u64>,
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<end, end as int-offset<=old(buffer).len(),
        -1<=previous<rows.len(),
        previous>=0 ==> rows[previous].start<=offset,
        forall|i:int| previous<i<rows.len() ==> (#[trigger] rows[i]).start>offset,
        forall|i:int,j:int| 0<=i<j<rows.len() ==> (#[trigger] rows[i]).stop<=(#[trigger] rows[j]).start,
        first==if previous>=0 && rows[previous].stop>offset {rows[previous].start} else {offset},
        selected@==rows.filter(|row:crate::hosted_volume_reclaim_region::ReadExtent| first<=row.start<end)
            .filter(|row:crate::hosted_volume_reclaim_region::ReadExtent| row.start<end && row.stop>offset),
        forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<=selected@[i].stop
            && selected@[i].physical as int+selected@[i].stop-selected@[i].start<=media.image().len(),
    ensures out.is_ok() ==> forall|at:int| 0<=at<end as int-offset ==>
        #[trigger] final(buffer)@[at] == ({
            let all=rows.filter(|row:crate::hosted_volume_reclaim_region::ReadExtent| row.start<end && row.stop>offset);
            crate::hosted_volume_reclaim_region::overlay_byte_at(
                media.image(),all,all.len() as nat,old(buffer)@[at],offset as int+at)
        }),
{
    proof {
        crate::hosted_volume_reclaim_region::complete_overlap_selection(rows,offset,end,previous,first);
    }
    read_recovered_overlay(media,selected,offset,end,buffer)
}

/// The native page and child-bound checks justify skipping an entire branch
/// for the selected base window, including after a logical truncation.
fn pruned_page_has_no_visible_child<R:Copy>(
    root:Option<R>,offset:u64,end:u64,base_limit:u64,
    parent:(u8,u64,u64,u64),child:(u8,u64,u64,u64),
) -> (out:Option<bool>)
    requires child.1<child.2,
    ensures out==Some(false) ==> exists|stop:u64|
        offset<stop<=end && stop<=base_limit && (stop==end || stop==base_limit)
            && !crate::hosted_paged_checkpoint_wire::ranges_intersect(child.1,child.2,offset,stop),
{
    use crate::hosted_paged_checkpoint_wire::{child_summary_matches,page_range_intersects};
    let (_,stop)=crate::hosted_volume_reclaim_region::paged_base_window(root,offset,end,base_limit)?;
    if !child_summary_matches(parent,child) { return None; }
    let visit=page_range_intersects(parent.1,parent.2,offset,stop);
    proof {
        if !visit {
            assert(!crate::hosted_paged_checkpoint_wire::ranges_intersect(child.1,child.2,offset,stop));
        }
    }
    Some(visit)
}

/// Copy one checked paged entry into the visible base window while preserving
/// bytes past the recovered truncation boundary.
fn read_visible_paged_entry<M:crate::hosted_volume_reclaim_region::ExtentInput,R:Copy>(
    media:&M,root:Option<R>,offset:u64,end:u64,base_limit:u64,
    entry:crate::hosted_volume_reclaim_region::ReadExtent,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<=end, end as int-offset<=old(buffer).len(),
        entry.start<=entry.stop,
        entry.physical as int+entry.stop-entry.start<=media.image().len(),
    ensures out.is_ok() ==> forall|at:int| 0<=at<end as int-offset ==>
        #[trigger] final(buffer)@[at] == (
            if root.is_some() && offset as int+at<base_limit
                && entry.start<=offset as int+at<entry.stop
            {media.image()[entry.physical as int+offset+at-entry.start]}
            else {old(buffer)@[at]}),
{
    use crate::hosted_volume_reclaim_region::{paged_base_window,read_paged_extent,ReadExtent,painted_byte_matches_layers};
    let Some((_,base_end))=paged_base_window(root,offset,end,base_limit) else {return Ok(());};
    let stop=if entry.stop<base_end {entry.stop} else {base_end};
    let ghost initial=buffer@;
    let result=read_paged_extent(media,entry,offset,end,base_end,buffer);
    proof {
        if result.is_ok() {
            if stop<=entry.start {
                assert(buffer@==initial);
            } else {
                let clipped=ReadExtent{start:entry.start,stop,physical:entry.physical};
                let rows=seq![clipped];
                assert forall|at:int| 0<=at<end as int-offset implies
                    #[trigger] buffer@[at] == (
                        if root.is_some() && offset as int+at<base_limit
                            && entry.start<=offset as int+at<entry.stop
                        {media.image()[entry.physical as int+offset+at-entry.start]}
                        else {initial[at]}) by {
                    painted_byte_matches_layers(media.image(),rows,1,initial,offset,end,at);
                }
            }
        }
    }
    result
}

pub(crate) enum SelectedRegionReadError<E> {
    Missing,
    Read(E),
}

/// Read one in-bounds recovered window using the production named
/// selection and layer precedence. The layer adapter supplies the
/// recovered base and overlay bytes for that selected region.
pub(crate) fn read_recovered_region_window<'a,V,S,Layers>(
    regions:&'a BTreeMap<VolumeRegion,V>,key:&VolumeRegion,offset:u64,buffer:&mut [u8],
    layers:Layers,Ghost(bytes):Ghost<spec_fn(V)->Seq<u8>>,
) -> (out:Result<(),SelectedRegionReadError<S::Error>>)
    where S:RegionLayers, Layers:FnOnce(&'a V,u64)->S,
    requires
        vstd::std_specs::btree::btree_map_inv(regions),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
        regions@.contains_key(*key) ==> offset as int+old(buffer).len()<=bytes(regions@[*key]).len(),
        forall|selected:&'a V| *selected==regions@[*key] && regions@.contains_key(*key)
            ==> #[trigger] layers.requires((selected,offset)),
        forall|selected:&'a V,source:S,at:int|
            *selected==regions@[*key] && regions@.contains_key(*key)
            && 0<=at<old(buffer).len()
            && #[trigger] layers.ensures((selected,offset),source)
            && #[trigger] source.overlay_byte(at)
                == source.overlay_byte(at)
            ==> source.overlay_byte(at).unwrap_or(source.base_byte(at).unwrap_or(0))
                ==bytes(*selected)[offset as int+at],
    ensures
        final(buffer).len()==old(buffer).len(),
        out matches Err(SelectedRegionReadError::Missing) ==> final(buffer)@==old(buffer)@,
        out.is_ok() ==> regions@.contains_key(*key)
            && final(buffer)@==bytes(regions@[*key]).subrange(offset as int,offset as int+old(buffer).len()),
{
    let Some(selected)=select_read_region(regions,key) else {
        return Err(SelectedRegionReadError::Missing);
    };
    let source=layers(selected,offset);
    assert(layers.ensures((selected,offset),source));
    if let Err(error)=read_layers(&source,buffer) {
        return Err(SelectedRegionReadError::Read(error));
    }
    assert(buffer@ =~= bytes(*selected).subrange(offset as int,offset as int+buffer.len())) by {
        assert forall|at:int| 0<=at<buffer.len() implies
            #[trigger] buffer@[at]==bytes(*selected)[offset as int+at] by {
            assert(source.overlay_byte(at)==source.overlay_byte(at));
        }
    }
    Ok(())
}

}
