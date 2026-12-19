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

struct ReclaimedInput<'a,M:crate::hosted_volume_reclaim_region::ExtentInput> {
    media:&'a M,
    physical:u64,
    length:u64,
    copied:Ghost<Seq<u8>>,
}

impl<'a,M:crate::hosted_volume_reclaim_region::ExtentInput> ReclaimedInput<'a,M> {
    #[verifier::type_invariant]
    spec fn valid(self) -> bool {
        self.length>0 && self.physical as int+self.length<=self.media.image().len()
            && self.copied@==self.media.image().subrange(self.physical as int,self.physical as int+self.length)
    }
}

impl<M:crate::hosted_volume_reclaim_region::ExtentInput> crate::hosted_volume_reclaim_region::RegionWindowInput for ReclaimedInput<'_,M> {
    type Error=();

    closed spec fn image(&self) -> Seq<u8> { self.copied@ }

    fn read_window(&self,offset:u64,end:u64,buffer:&mut [u8]) -> (out:Result<(),()>) {
        proof { use_type_invariant(self); }
        assert(self.copied@.len()==self.length);
        read_reclaimed_window_from_media(self.media,self.physical,self.length,offset,end,buffer,self.copied)
            .map_err(|_| ())
    }
}

impl<M:crate::hosted_volume_reclaim_region::ExtentInput> crate::hosted_volume_read_cursor::RegionInput for ReclaimedInput<'_,M> {
    type Error=();

    closed spec fn image(&self) -> Seq<u8> { self.copied@ }

    fn read_at(&self,offset:u64,buffer:&mut [u8]) -> (out:Result<usize,()>) {
        proof { use_type_invariant(self); }
        assert(self.copied@.len()==self.length);
        crate::hosted_volume_reclaim_region::read_region_window(self.length,offset,buffer,self)
    }
}

/// Feed the sequential recovery cursor from the certified rebuilt extent.
fn read_reclaimed_at_recovery_cursor<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,physical:u64,length:u64,cursor:&mut u64,buffer:&mut [u8],
    Ghost(copied):Ghost<Seq<u8>>,
) -> (out:Result<usize,()>)
    requires 0<length,
        physical as int+length<=media.image().len(),
        copied==media.image().subrange(physical as int,physical as int+length),
    ensures out matches Ok(count) ==> count<=old(buffer).len()
        && *final(cursor) as int==*old(cursor) as int+count
        && (count>0 ==> final(buffer)@.take(count as int)==copied.subrange(*old(cursor) as int,*final(cursor) as int)),
        out.is_err() ==> *final(cursor)==*old(cursor),
{
    let input=ReclaimedInput {media,physical,length,copied:Ghost(copied)};
    crate::hosted_volume_read_cursor::read(&input,cursor,buffer,|| ())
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

/// Run the same clipped extent copier as the paged region visitor
/// over every selected base entry. Later selected entries win.
fn read_recovered_paged_base<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,rows:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,base_end:u64,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<=end, base_end<=end, end as int-offset<=old(buffer).len(),
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> final(buffer)@==crate::hosted_volume_reclaim_region::painted(
            media.image(),rows@,rows.len() as nat,old(buffer)@,offset,base_end,
        ),
{
    use crate::hosted_volume_reclaim_region::{painted,read_paged_extent,paint_extent};
    let mut index=0usize;
    while index<rows.len()
        invariant index<=rows.len(),buffer.len()==old(buffer).len(),
            offset<=end,base_end<=end,end as int-offset<=buffer.len(),
            buffer@==painted(media.image(),rows@,index as nat,old(buffer)@,offset,base_end),
        decreases rows.len()-index,
    {
        let row=rows[index];
        let ghost prior=buffer@;
        read_paged_extent(media,row,offset,end,base_end,buffer)?;
        proof {
            reveal_with_fuel(painted,1);
            let clipped=if row.stop<base_end {row.stop} else {base_end};
            let first=if row.start>offset {row.start} else {offset};
            let last=if row.stop<base_end {row.stop} else {base_end};
            assert(first==if row.start>offset {row.start} else {offset});
            assert(clipped<=base_end && last==clipped);
            assert(paint_extent(media.image(),prior,row.start,clipped,row.physical,offset,end)
                ==paint_extent(media.image(),prior,row.start,row.stop,row.physical,offset,base_end));
            assert(buffer@==painted(media.image(),rows@,(index as nat)+1,old(buffer)@,offset,base_end));
        }
        index=index.saturating_add(1);
    }
    Ok(())
}

/// Compose actual paged copies and the native overlay fold. Bytes beyond
/// the base truncation boundary retain zero unless covered by an overlay.
fn read_recovered_paged_and_overlay<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,base:&[crate::hosted_volume_reclaim_region::ReadExtent],
    overlay:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,base_end:u64,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<=end,base_end<=end,end as int-offset==old(buffer).len(),
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> final(buffer)@==crate::hosted_volume_reclaim_region::painted(
            media.image(),overlay@,overlay.len() as nat,
            crate::hosted_volume_reclaim_region::painted(
                media.image(),base@,base.len() as nat,Seq::new(old(buffer).len() as nat,|_|0u8),
                offset,base_end,
            ),offset,end,
        ),
{
    use crate::hosted_volume_reclaim_region::apply_overlay;
    let mut index=0usize;
    while index<buffer.len()
        invariant index<=buffer.len(),buffer.len()==old(buffer).len(),
            forall|at:int| 0<=at<index ==> #[trigger] buffer@[at]==0,
        decreases buffer.len()-index,
    {
        buffer[index]=0;
        index=index.saturating_add(1);
    }
    assert(buffer@ =~= Seq::new(buffer.len() as nat,|_|0u8));
    read_recovered_paged_base(media,base,offset,end,base_end,buffer)?;
    apply_overlay(media,overlay,offset,end,buffer)
}

struct SelectedBaseEntries {
    entries:Vec<crate::hosted_volume_reclaim_region::ReadExtent>,
}

impl crate::hosted_paged_checkpoint_wire::LeafRangeVisitor<crate::hosted_volume_reclaim_region::ReadExtent>
    for SelectedBaseEntries
{
    type Error=();
    closed spec fn visited(&self) -> Seq<crate::hosted_volume_reclaim_region::ReadExtent> {
        self.entries@
    }
    fn visit(&mut self,entry:crate::hosted_volume_reclaim_region::ReadExtent) -> Result<(),Self::Error> {
        self.entries.push(entry);
        Ok(())
    }
}

/// Compose the native leaf visitor's ordered selection with the exact
/// physical copies and overlay for that recovered logical window.
fn read_recovered_leaf_and_overlay<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,leaf:&[crate::hosted_volume_reclaim_region::ReadExtent],
    overlay:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,base_end:u64,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<=base_end<=end,end as int-offset==old(buffer).len(),
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> final(buffer)@==crate::hosted_volume_reclaim_region::painted(
            media.image(),overlay@,overlay.len() as nat,
            ({
                let visible=leaf@.filter(|row:crate::hosted_volume_reclaim_region::ReadExtent|
                    crate::hosted_paged_checkpoint_wire::ranges_intersect(row.start,row.stop,offset,base_end));
                crate::hosted_volume_reclaim_region::painted(
                    media.image(),visible,visible.len() as nat,
                    Seq::new(old(buffer).len() as nat,|_|0u8),offset,base_end,
                )
            }),offset,end,
        ),
{
    use crate::hosted_paged_checkpoint_wire::{visit_leaf_range,ranges_intersect};
    use crate::hosted_volume_reclaim_region::{ReadExtent,CopyExtentError,ExtentError};
    let mut selected=SelectedBaseEntries {entries:Vec::new()};
    let bounds=|entry:&ReadExtent| -> (range:(u64,u64))
        ensures range==(entry.start,entry.stop)
    { (entry.start,entry.stop) };
    if visit_leaf_range(leaf,offset,base_end,bounds,&mut selected).is_err() {
        return Err(CopyExtentError::Range(ExtentError::Destination));
    }
    proof {
        let spans=choose|spans:Seq<(u64,u64)>|
            spans.len()==leaf.len()
            && (forall|i:int| 0<=i<leaf.len() ==> bounds.ensures((&leaf@[i],),#[trigger] spans[i]))
            && selected.entries@==Seq::new(spans.len(),|i:int| (leaf@[i],spans[i]))
                .filter(|item:(ReadExtent,(u64,u64))| ranges_intersect(item.1.0,item.1.1,offset,base_end))
                .map_values(|item:(ReadExtent,(u64,u64))| item.0);
        let paired=Seq::new(spans.len(),|i:int| (leaf@[i],spans[i]));
        assert(paired =~= leaf@.map_values(|row:ReadExtent| (row,(row.start,row.stop)))) by {
            assert forall|i:int| 0<=i<leaf.len() implies paired[i]==(leaf@[i],(leaf@[i].start,leaf@[i].stop)) by {
                assert(bounds.ensures((&leaf@[i],),spans[i]));
            }
        }
        visible_pairs(leaf@,offset,base_end);
    }
    read_recovered_paged_and_overlay(media,&selected.entries,overlay,offset,end,base_end,buffer)
}

proof fn visible_pairs(rows:Seq<crate::hosted_volume_reclaim_region::ReadExtent>,offset:u64,end:u64)
    ensures rows.map_values(|row:crate::hosted_volume_reclaim_region::ReadExtent| (row,(row.start,row.stop)))
        .filter(|item:(crate::hosted_volume_reclaim_region::ReadExtent,(u64,u64))|
            crate::hosted_paged_checkpoint_wire::ranges_intersect(item.1.0,item.1.1,offset,end))
        .map_values(|item:(crate::hosted_volume_reclaim_region::ReadExtent,(u64,u64))| item.0)
        ==rows.filter(|row:crate::hosted_volume_reclaim_region::ReadExtent|
            crate::hosted_paged_checkpoint_wire::ranges_intersect(row.start,row.stop,offset,end)),
    decreases rows.len(),
{
    use crate::hosted_paged_checkpoint_wire::ranges_intersect;
    use crate::hosted_volume_reclaim_region::ReadExtent;
    let pair=|row:ReadExtent| (row,(row.start,row.stop));
    let keep_pair=|item:(ReadExtent,(u64,u64))| ranges_intersect(item.1.0,item.1.1,offset,end);
    let keep_row=|row:ReadExtent| ranges_intersect(row.start,row.stop,offset,end);
    let unpack=|item:(ReadExtent,(u64,u64))| item.0;
    reveal_with_fuel(Seq::<_>::filter,2);
    if rows.len()>0 {
        let prefix=rows.drop_last();
        let last=rows.last();
        visible_pairs(prefix,offset,end);
        assert(rows =~= prefix.push(last));
        assert(rows.map_values(pair) =~= prefix.map_values(pair).push(pair(last)));
        assert(rows.map_values(pair).drop_last() =~= prefix.map_values(pair));
        if keep_row(last) {
            let selected=prefix.map_values(pair).filter(keep_pair);
            assert(selected.push(pair(last)).map_values(unpack) =~= selected.map_values(unpack).push(last));
        }
    } else {
        assert(rows.map_values(pair).filter(keep_pair).map_values(unpack) =~= rows.filter(keep_row));
    }
}

/// A branch read consumes the ordered concatenation supplied by its
/// child readers, before applying the overlay for the whole window.
fn read_recovered_branch_and_overlay<M,V>(
    media:&M,children:&[u64],visitor:&mut V,overlay:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,base_end:u64,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    where M:crate::hosted_volume_reclaim_region::ExtentInput,
        V:crate::hosted_paged_checkpoint_wire::BranchRangeVisitor<u64,crate::hosted_volume_reclaim_region::ReadExtent,Error=crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>
            + RecoveredBranchEntries,
    requires offset<=base_end<=end,end as int-offset==old(buffer).len(),
        old(visitor).extents().len()==0,
    ensures final(buffer).len()==old(buffer).len(),
        out.is_ok() ==> final(buffer)@==crate::hosted_volume_reclaim_region::painted(
            media.image(),overlay@,overlay.len() as nat,
            ({
                let base=crate::hosted_paged_checkpoint_wire::branch_extents(
                    children@,children.len() as nat,old(visitor),
                );
                crate::hosted_volume_reclaim_region::painted(
                    media.image(),base,base.len() as nat,Seq::new(old(buffer).len() as nat,|_|0u8),
                    offset,base_end,
                )
            }),offset,end,
        ),
{
    crate::hosted_paged_checkpoint_wire::visit_branch_children(children,visitor)?;
    let base=visitor.entries();
    read_recovered_paged_and_overlay(media,base,overlay,offset,end,base_end,buffer)
}

trait RecoveredBranchEntries:
    crate::hosted_paged_checkpoint_wire::BranchRangeVisitor<u64,crate::hosted_volume_reclaim_region::ReadExtent>
{
    fn entries(&self) -> (out:&[crate::hosted_volume_reclaim_region::ReadExtent])
        ensures out@==self.extents();
}

/// The range filters read only intersecting extents in original order.
pub(crate) open spec fn visible_descendants(
    rows:Seq<crate::hosted_volume_reclaim_region::ReadExtent>,offset:u64,end:u64,
) -> Seq<crate::hosted_volume_reclaim_region::ReadExtent> {
    rows.filter(|row:crate::hosted_volume_reclaim_region::ReadExtent|
        crate::hosted_paged_checkpoint_wire::ranges_intersect(row.start,row.stop,offset,end))
}

/// Bounds from the validated child chain enclose every descendant.
proof fn pruned_descendants_are_empty(
    rows:Seq<crate::hosted_volume_reclaim_region::ReadExtent>,start:u64,stop:u64,
    offset:u64,end:u64,
)
    requires start<stop,
        !crate::hosted_paged_checkpoint_wire::ranges_intersect(start,stop,offset,end),
        forall|i:int| 0<=i<rows.len() ==> start<=(#[trigger] rows[i]).start
            && rows[i].start<rows[i].stop<=stop,
    ensures visible_descendants(rows,offset,end).len()==0,
    decreases rows.len(),
{
    use crate::hosted_paged_checkpoint_wire::ranges_intersect;
    if rows.len()>0 {
        let prefix=rows.drop_last();
        let last=rows.last();
        assert forall|i:int| 0<=i<prefix.len() implies start<=(#[trigger] prefix[i]).start
            && prefix[i].start<prefix[i].stop<=stop by {
            assert(prefix[i]==rows[i]);
        }
        pruned_descendants_are_empty(prefix,start,stop,offset,end);
        assert(!ranges_intersect(last.start,last.stop,offset,end));
        reveal_with_fuel(Seq::<_>::filter,2);
        assert(rows.drop_last()==prefix);
    } else {
        reveal_with_fuel(Seq::<_>::filter,1);
    }
}

pub(crate) enum DescendantReadError<E,F> { Page(E), Descendants(F) }

/// Feed the page accepted by the production visibility check to the
/// descendant reader, or certify the empty contribution if pruned.
pub(crate) fn read_visible_descendants<T:Copy,P,E,F,R,V,Read>(
    reference:T,start:u64,stop:u64,offset:u64,end:u64,read:R,validate:V,descend:Read,
    Ghost(rows):Ghost<Seq<crate::hosted_volume_reclaim_region::ReadExtent>>,
) -> (out:Result<Vec<crate::hosted_volume_reclaim_region::ReadExtent>,DescendantReadError<E,F>>)
    where R:FnOnce(T)->Result<P,E>,V:FnOnce(&P,T)->Result<(),E>,
        Read:FnOnce(P)->Result<Vec<crate::hosted_volume_reclaim_region::ReadExtent>,F>,
    requires start<stop,
        forall|i:int| 0<=i<rows.len() ==> start<=(#[trigger] rows[i]).start
            && rows[i].start<rows[i].stop<=stop,
        crate::hosted_paged_checkpoint_wire::ranges_intersect(start,stop,offset,end)
            ==> read.requires((reference,)),
        forall|page:P| crate::hosted_paged_checkpoint_wire::ranges_intersect(start,stop,offset,end)
            && #[trigger] read.ensures((reference,),Ok(page)) ==> validate.requires((&page,reference)),
        forall|page:P| #[trigger] read.ensures((reference,),Ok(page))
            && #[trigger] validate.ensures((&page,reference),Ok(())) ==> descend.requires((page,)),
        forall|page:P,selected:Vec<crate::hosted_volume_reclaim_region::ReadExtent>|
            #[trigger] descend.ensures((page,),Ok(selected))
            && #[trigger] read.ensures((reference,),Ok(page))
            && validate.ensures((&page,reference),Ok(()))
            ==> selected@==visible_descendants(rows,offset,end),
    ensures out matches Ok(selected) ==> selected@==visible_descendants(rows,offset,end),
{
    let page=match crate::hosted_paged_checkpoint_wire::checked_visible_page(
        reference,start,stop,offset,end,read,validate,
    ) {
        Ok(page)=>page,
        Err(error)=>return Err(DescendantReadError::Page(error)),
    };
    match page {
        Some(page)=>{
            let out=descend(page);
            assert(descend.ensures((page,),out));
            match out {
                Ok(entries)=>Ok(entries),
                Err(error)=>Err(DescendantReadError::Descendants(error)),
            }
        },
        None=>{
            proof { pruned_descendants_are_empty(rows,start,stop,offset,end); }
            Ok(Vec::new())
        },
    }
}

/// Each adjacent pair represents an admitted parent-to-child summary.
pub(crate) open spec fn enclosed_path(path:Seq<(u8,u64,u64,u64)>) -> bool {
    &&& path.len()>0
    &&& forall|i:int| 0<=i<path.len()-1 ==> {
        let parent=#[trigger] path[i];
        let child=path[i+1];
        &&& child.0 as int+1==parent.0
        &&& parent.1<=child.1 && child.2<=parent.2
        &&& child.3<parent.3
    }
}

proof fn path_keeps_root_bounds(path:Seq<(u8,u64,u64,u64)>,index:int)
    requires enclosed_path(path),0<=index<path.len(),
    ensures path[0].1<=path[index].1 && path[index].2<=path[0].2,
    decreases index,
{
    if index>0 {
        path_keeps_root_bounds(path,index-1);
        assert(path[index-1].1<=path[index].1 && path[index].2<=path[index-1].2);
    }
}

/// Run the production child summary predicate along a decoded branch
/// path. Success supplies the transitive bounds of its terminal page.
fn validate_descendant_path(path:&[(u8,u64,u64,u64)]) -> (valid:bool)
    ensures
        valid ==> enclosed_path(path@),
        valid ==> path@[0].1<=path@.last().1 && path@.last().2<=path@[0].2,
{
    if path.is_empty() {return false;}
    let mut index=0usize;
    while index<path.len().saturating_sub(1)
        invariant index<path.len(),
            forall|i:int| 0<=i<index ==> {
                let parent=#[trigger] path@[i];
                let child=path@[i+1];
                &&& child.0 as int+1==parent.0
                &&& parent.1<=child.1 && child.2<=parent.2
                &&& child.3<parent.3
            },
        decreases path.len()-index,
    {
        if !crate::hosted_paged_checkpoint_wire::child_summary_matches(path[index],path[index+1]) {
            return false;
        }
        index=index.saturating_add(1);
    }
    proof {
        assert(enclosed_path(path@));
        path_keeps_root_bounds(path@,path.len() as int-1);
    }
    true
}

pub(crate) enum TerminalLeafError {
    Path,
    Frame,
    Row,
    Summary,
}

pub(crate) open spec fn enclosed_leaf(
    path:Seq<(u8,u64,u64,u64)>,page:Seq<u8>,
    entries:Seq<crate::hosted_volume_reclaim_region::ReadExtent>,
) -> bool {
    &&& enclosed_path(path)
    &&& entries.len()==path.last().3
    &&& forall|i:int| 0<=i<entries.len() ==> {
        let row=#[trigger] entries[i];
        &&& path[0].1<=row.start<row.stop<=path[0].2
        &&& row.start==vstd::bytes::spec_u64_from_le_bytes(
            page.subrange(crate::hosted_paged_checkpoint_wire::HEADER_BYTES as int+24*i,
                crate::hosted_paged_checkpoint_wire::HEADER_BYTES as int+24*i+8),
        )
        &&& row.stop==vstd::bytes::spec_u64_from_le_bytes(
            page.subrange(crate::hosted_paged_checkpoint_wire::HEADER_BYTES as int+24*i+8,
                crate::hosted_paged_checkpoint_wire::HEADER_BYTES as int+24*i+16),
        )
        &&& row.physical==vstd::bytes::spec_u64_from_le_bytes(
            page.subrange(crate::hosted_paged_checkpoint_wire::HEADER_BYTES as int+24*i+16,
                crate::hosted_paged_checkpoint_wire::HEADER_BYTES as int+24*i+24),
        )
    }
}

/// Decode the exact terminal leaf slots and bind their ranges to the
/// original ancestor bounds. The page bytes and decoded reference path
/// still come from the native validated reader.
pub(crate) fn decode_enclosed_terminal_leaf(
    path:&[(u8,u64,u64,u64)],page:&[u8],
) -> (out:Result<Vec<crate::hosted_volume_reclaim_region::ReadExtent>,TerminalLeafError>)
    ensures out matches Ok(entries) ==> enclosed_leaf(path@,page@,entries@),
{
    use crate::hosted_paged_checkpoint_wire::{
        HEADER_BYTES, decode_page_entries, page_frame, read_extent_fields,
    };
    use crate::hosted_volume_reclaim_region::ReadExtent;
    if !validate_descendant_path(path) {return Err(TerminalLeafError::Path);}
    let terminal=path[path.len()-1];
    let framed=page_frame(page);
    let (level,count,width,body)=match framed {
        Ok(frame)=>frame,
        Err(_)=>return Err(TerminalLeafError::Frame),
    };
    assert(framed==Ok((level,count,width,body)));
    assert(page_frame.ensures((page,),framed));
    if level!=0 || terminal.0!=0 || width!=24 || count as u64!=terminal.3
        || count.checked_mul(width)!=Some(body.len()) {
        return Err(TerminalLeafError::Summary);
    }
    let decode=|row:&[u8]| -> (result:Result<ReadExtent,TerminalLeafError>)
        ensures result matches Ok(entry) ==> row.len()==24 && entry.start<entry.stop
            && entry.start==vstd::bytes::spec_u64_from_le_bytes(row@.subrange(0,8))
            && entry.stop==vstd::bytes::spec_u64_from_le_bytes(row@.subrange(8,16))
            && entry.physical==vstd::bytes::spec_u64_from_le_bytes(row@.subrange(16,24))
    {
        let Some((start,stop,physical))=read_extent_fields(row) else {return Err(TerminalLeafError::Row);};
        if start>=stop {return Err(TerminalLeafError::Row);}
        Ok(ReadExtent {start,stop,physical})
    };
    assert(width==24);
    assert(body@.len()==count as int*width);
    assert(body.len() as int==body@.len());
    assert(count as int*width==width as int*count) by (nonlinear_arith)
        requires width==24;
    let decoded=decode_page_entries(body,width,count,decode);
    let entries=decoded?;
    assert(decode_page_entries.ensures((body,width,count,decode),Ok(entries)));
    let mut index=0usize;
    while index<entries.len()
        invariant index<=entries.len(),
            forall|i:int| 0<=i<index ==> terminal.1<=(#[trigger] entries@[i]).start
                && entries@[i].start<entries@[i].stop<=terminal.2,
        decreases entries.len()-index,
    {
        let entry=entries[index];
        if entry.start<terminal.1 || entry.stop>terminal.2 || entry.start>=entry.stop {
            return Err(TerminalLeafError::Summary);
        }
        index=index.saturating_add(1);
    }
    proof {
        let rows=choose|rows:Seq<&[u8]>| #[trigger] rows.len()==count
            && forall|j:int| 0<=j<count ==> #[trigger] decode.ensures((rows[j],),Ok(entries@[j]))
                && rows[j]@==body@.subrange(j*width,(j+1)*width);
        assert forall|i:int| 0<=i<entries.len() implies {
            let row=#[trigger] entries@[i];
            &&& path@[0].1<=row.start<row.stop<=path@[0].2
            &&& row.start==vstd::bytes::spec_u64_from_le_bytes(page@.subrange(HEADER_BYTES as int+24*i,HEADER_BYTES as int+24*i+8))
            &&& row.stop==vstd::bytes::spec_u64_from_le_bytes(page@.subrange(HEADER_BYTES as int+24*i+8,HEADER_BYTES as int+24*i+16))
            &&& row.physical==vstd::bytes::spec_u64_from_le_bytes(page@.subrange(HEADER_BYTES as int+24*i+16,HEADER_BYTES as int+24*i+24))
        } by {
            assert(decode.ensures((rows[i],),Ok(entries@[i])));
            vstd::arithmetic::mul::lemma_mul_inequality(i+1,count as int,24);
            assert(24*i+24<=body.len());
            crate::storage_fields::subfield(page@,HEADER_BYTES as int,body@,24*i,24);
            let slot=rows[i]@;
            assert(slot.subrange(0,8) =~= page@.subrange(HEADER_BYTES as int+24*i,HEADER_BYTES as int+24*i+8));
            assert(slot.subrange(8,16) =~= page@.subrange(HEADER_BYTES as int+24*i+8,HEADER_BYTES as int+24*i+16));
            assert(slot.subrange(16,24) =~= page@.subrange(HEADER_BYTES as int+24*i+16,HEADER_BYTES as int+24*i+24));
        }
    }
    Ok(entries)
}

pub(crate) enum AuthenticatedLeafError<I,E> {
    InvalidEnvelope,
    Read(crate::hosted_volume_footer::ScanPayloadError<I,E>),
    Decode(TerminalLeafError),
}

/// Decode only the buffer authenticated by the selected index page's
/// checksum reader, from the same retained container and physical span.
pub(crate) fn read_authenticated_terminal_leaf<M,E,Verify>(
    media:&M,span:crate::hosted_volume_footer::PayloadSpan,
    operation:crate::hosted_volume_operation::Operation,name:&[u8],logical_offset:u64,
    path:&[(u8,u64,u64,u64)],verify:Verify,Ghost(target):Ghost<(int,Seq<u8>)>,
) -> (out:Result<Vec<crate::hosted_volume_reclaim_region::ReadExtent>,AuthenticatedLeafError<M::Error,E>>)
    where M:crate::positional_read::Media,Verify:FnOnce(&Vec<u8>)->Result<(),E>,
    requires media.target()==target,
        forall|buf:Vec<u8>| buf.len()==span.length ==> #[trigger] verify.requires((&buf,)),
    ensures out matches Ok(entries) ==> {
        &&& span.length==crate::hosted_paged_checkpoint_wire::PAGE_BYTES
        &&& exists|bytes:Vec<u8>| #[trigger] verify.ensures((&bytes,),Ok(()))
            && bytes@==media.image().subrange(span.offset as int,span.offset as int+span.length)
            && enclosed_leaf(path@,bytes@,entries@)
    },
{
    let page_length=crate::hosted_paged_checkpoint_wire::PAGE_BYTES as u64;
    if !crate::hosted_volume_operation::is_index_page_envelope(
        operation,name,logical_offset,span.length,page_length,
    ) {
        return Err(AuthenticatedLeafError::InvalidEnvelope);
    }
    let bytes=match crate::hosted_volume_footer::read_scan_payload(media,span,false,true,verify) {
        Ok(Some(bytes))=>bytes,
        Ok(None)=>return Err(AuthenticatedLeafError::InvalidEnvelope),
        Err(error)=>return Err(AuthenticatedLeafError::Read(error)),
    };
    let decoded=decode_enclosed_terminal_leaf(path,&bytes);
    match decoded {
        Ok(entries)=>{
            assert(verify.ensures((&bytes,),Ok(())));
            assert(enclosed_leaf(path@,bytes@,entries@));
            Ok(entries)
        },
        Err(error)=>Err(AuthenticatedLeafError::Decode(error)),
    }
}

pub(crate) enum ReferencedLeafError<I,E> {
    Identity,
    Header(crate::positional_read::Error<I>),
    Payload(AuthenticatedLeafError<I,E>),
}

/// Read the referenced header and its authenticated payload on one media view.
/// The checksum adapter receives the exact reference digest and admitted sequence.
pub(crate) fn read_referenced_terminal_leaf<M,E,V>(
    media:&M,location:(u64,u64),parent:(u64,u64),checksum:&[u8;32],name_limit:usize,
    path:&[(u8,u64,u64,u64)],verify:V,Ghost(target):Ghost<(int,Seq<u8>)>,
) -> (out:Result<Vec<crate::hosted_volume_reclaim_region::ReadExtent>,ReferencedLeafError<M::Error,E>>)
    where M:crate::positional_read::Media,
        V:FnOnce(u64,&[u8;32],&Vec<u8>)->Result<(),E>,
    requires media.target()==target,
        forall|bytes:Vec<u8>| bytes.len()==crate::hosted_paged_checkpoint_wire::PAGE_BYTES
            ==> #[trigger] verify.requires((location.1,checksum,&bytes)),
    ensures out matches Ok(entries) ==> {
        let start=location.0 as int;
        let header=media.image().subrange(start,start+75);
        let name_length=vstd::bytes::spec_u16_from_le_bytes(header.subrange(25,27)) as int;
        let payload_start=start+75+name_length;
        &&& 8<=start && 0<location.1<parent.1
        &&& header.take(8)==crate::hosted_volume_record::RECORD_MAGIC@
        &&& crate::hosted_volume_footer::record_word(header,16)==location.1
        &&& header[24]==crate::hosted_volume_operation::Operation::IndexPage as u8
        &&& crate::hosted_volume_footer::record_word(header,27)==0
        &&& checksum@==header.subrange(43,75)
        &&& name_length==crate::hosted_volume_operation::INDEX_PAGE_REGION_BYTES.len()
        &&& media.image().subrange(start+75,payload_start)
            ==crate::hosted_volume_operation::INDEX_PAGE_REGION_BYTES@
        &&& payload_start+crate::hosted_paged_checkpoint_wire::PAGE_BYTES<=parent.0
        &&& exists|bytes:Vec<u8>| #[trigger] verify.ensures((location.1,checksum,&bytes),Ok(()))
            && bytes@==media.image().subrange(payload_start,
                payload_start+crate::hosted_paged_checkpoint_wire::PAGE_BYTES)
            && enclosed_leaf(path@,bytes@,entries@)
    },
{
    use crate::hosted_paged_checkpoint_wire::{PAGE_BYTES, reference_precedes};
    use crate::hosted_volume_footer as footer;
    use crate::hosted_volume_operation::{INDEX_PAGE_REGION_BYTES, Operation, is_index_page_envelope};
    use crate::hosted_volume_record::RECORD_MAGIC;
    use crate::hosted_volume_region_key::identical_journal_bytes;
    let (offset,sequence)=location;
    let record_bytes=75+INDEX_PAGE_REGION_BYTES.len() as u64+PAGE_BYTES as u64;
    if offset<8 || sequence==0 || !reference_precedes(offset,sequence,record_bytes,parent.0,parent.1) {
        return Err(ReferencedLeafError::Identity);
    }
    let fixed=match footer::read_fixed_record(media,offset) {
        Ok(fixed)=>fixed,
        Err(error)=>return Err(ReferencedLeafError::Header(error)),
    };
    if !identical_journal_bytes(&fixed[..8],&RECORD_MAGIC) {
        return Err(ReferencedLeafError::Identity);
    }
    let Some((record,(observed,operation,logical_offset,digest)))=
        footer::decode_fixed_record(&fixed,offset,parent.0,name_limit)
    else {return Err(ReferencedLeafError::Identity);};
    if observed!=sequence || operation!=Operation::IndexPage as u8
        || !identical_journal_bytes(&digest,checksum) {
        return Err(ReferencedLeafError::Identity);
    }
    let name=match footer::read_record_name(media,&record) {
        Ok(name)=>name,
        Err(error)=>return Err(ReferencedLeafError::Header(error)),
    };
    let span=record.payload();
    if !is_index_page_envelope(Operation::IndexPage,&name,logical_offset,span.length,PAGE_BYTES as u64) {
        return Err(ReferencedLeafError::Identity);
    }
    let check=|bytes:&Vec<u8>| -> (result:Result<(),E>)
        requires bytes.len()==span.length, span.length==PAGE_BYTES
        ensures verify.ensures((sequence,checksum,bytes),result),
    {
        let result=verify(sequence,checksum,bytes);
        assert(verify.ensures((sequence,checksum,bytes),result));
        result
    };
    let result=read_authenticated_terminal_leaf(
        media,span,Operation::IndexPage,&name,logical_offset,path,check,Ghost(target),
    );
    match result {
        Ok(entries)=>{
            proof {
                let bytes=choose|bytes:Vec<u8>| #[trigger] check.ensures((&bytes,),Ok(()))
                    && bytes@==media.image().subrange(span.offset as int,span.offset as int+span.length)
                    && enclosed_leaf(path@,bytes@,entries@);
                assert(verify.ensures((sequence,checksum,&bytes),Ok(())));
            }
            Ok(entries)
        },
        Err(error)=>Err(ReferencedLeafError::Payload(error)),
    }
}

}
