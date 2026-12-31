//! Scan recovered journal frames directly from a certified volume extent.
use super::{ReclaimedInput,read_recovered_paged_and_overlay};
use crate::hosted_volume_reclaim_region::{ExtentInput,ReadExtent,RegionLayers,RegionWindowInput,overlay_byte_at,painted,painted_byte_matches_layers,read_layers,read_region_window};
use crate::hosted_volume_read_cursor::RegionInput;
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

/// Select the base/overlay view for a byte interval of one stable image.
trait RecoveredLayers {
    type Layers:RegionLayers<Error=()>;
    spec fn image(&self) -> Seq<u8>;
    fn window(&self,offset:u64,end:u64) -> (out:Result<Self::Layers,()>)
        requires offset<=end<=self.image().len(),
        ensures out matches Ok(layers) ==> forall|i:int| 0<=i<end as int-offset ==>
            (#[trigger] layers.overlay_byte(i)).unwrap_or(layers.base_byte(i).unwrap_or(0))==self.image()[offset as int+i];
}

struct LayeredRegion<L:RecoveredLayers> {
    layers:L,
    length:u64,
}

impl<L:RecoveredLayers> LayeredRegion<L> {
    #[verifier::type_invariant]
    spec fn valid(self) -> bool { self.length==self.layers.image().len() }
}

impl<L:RecoveredLayers> RegionWindowInput for LayeredRegion<L> {
    type Error=();
    closed spec fn image(&self) -> Seq<u8> { self.layers.image() }

    fn read_window(&self,offset:u64,end:u64,buffer:&mut [u8]) -> (out:Result<(),()>) {
        let layers=self.layers.window(offset,end)?;
        read_layers(&layers,buffer)?;
        assert(buffer@ =~= self.layers.image().subrange(offset as int,end as int)) by {
            assert forall|i:int| 0<=i<buffer.len() implies
                #[trigger] buffer@[i]==self.layers.image()[offset as int+i] by {
                assert(buffer@[i]==layers.overlay_byte(i).unwrap_or(layers.base_byte(i).unwrap_or(0)));
            }
        }
        Ok(())
    }
}

impl<L:RecoveredLayers> RegionInput for LayeredRegion<L> {
    type Error=();
    closed spec fn image(&self) -> Seq<u8> { self.layers.image() }

    fn read_at(&self,offset:u64,buffer:&mut [u8]) -> (out:Result<usize,()>) {
        proof { use_type_invariant(&*self); }
        read_region_window(self.length,offset,buffer,self)
    }
}

/// Bind each read to one physical image and the same recovered extent lists.
pub(crate) struct PagedJournal<'a,M:ExtentInput> {
    media:&'a M,
    base:&'a [ReadExtent],
    overlay:&'a [ReadExtent],
    length:u64,
    base_limit:u64,
}

impl<'a,M:ExtentInput> PagedJournal<'a,M> {
    spec fn rows_fit(self) -> bool {
        &&& forall|i:int| 0<=i<self.base.len() ==> (#[trigger] self.base@[i]).start<=self.base@[i].stop
            && self.base@[i].physical as int+self.base@[i].stop-self.base@[i].start<=self.media.image().len()
        &&& forall|i:int| 0<=i<self.overlay.len() ==> (#[trigger] self.overlay@[i]).start<=self.overlay@[i].stop
            && self.overlay@[i].physical as int+self.overlay@[i].stop-self.overlay@[i].start<=self.media.image().len()
    }

    #[verifier::type_invariant]
    spec fn valid(self) -> bool { self.rows_fit() }

    spec fn logical_byte(self,at:int) -> u8 {
        let image=self.media.image();
        let base=if at<self.base_limit {
            overlay_byte_at(image,self.base@,self.base.len() as nat,0,at)
        } else { 0 };
        overlay_byte_at(image,self.overlay@,self.overlay.len() as nat,base,at)
    }

    pub(crate) closed spec fn extent_len(self) -> u64 { self.length }

    pub(crate) closed spec fn logical(self) -> Seq<u8> {
        Seq::new(self.length as nat,|at:int| self.logical_byte(at))
    }
}

impl<M:ExtentInput> RegionWindowInput for PagedJournal<'_,M> {
    type Error=();
    closed spec fn image(&self) -> Seq<u8> { self.logical() }

    fn read_window(&self,offset:u64,end:u64,buffer:&mut [u8]) -> (out:Result<(),()>) {
        proof { use_type_invariant(self); }
        let base_end=if self.base_limit<end {self.base_limit} else {end};
        // An empty base interval leaves every byte at zero.
        let base_end=if base_end<offset {offset} else {base_end};
        let ghost zero=Seq::new(buffer.len() as nat,|_|0u8);
        read_recovered_paged_and_overlay(self.media,self.base,self.overlay,offset,end,base_end,buffer)
            .map_err(|_| ())?;
        let ghost image=self.media.image();
        let ghost base=painted(image,self.base@,self.base.len() as nat,zero,offset,base_end);
        assert(buffer@ =~= self.logical().subrange(offset as int,end as int)) by {
            assert forall|i:int| 0<=i<buffer.len() implies
                #[trigger] buffer@[i]==self.logical_byte(offset as int+i) by {
                if offset as int+i<base_end {
                    painted_byte_matches_layers(image,self.base@,self.base.len() as nat,zero,offset,base_end,i);
                } else {
                    unchanged_past_paint(image,self.base@,self.base.len() as nat,zero,offset,base_end,i);
                }
                painted_byte_matches_layers(image,self.overlay@,self.overlay.len() as nat,base,offset,end,i);
            }
        }
        Ok(())
    }
}

proof fn unchanged_past_paint(image:Seq<u8>,rows:Seq<ReadExtent>,count:nat,initial:Seq<u8>,
    offset:u64,end:u64,i:int)
    requires count<=rows.len(), offset<=end, 0<=i<initial.len(), end as int-offset<=i,
        forall|j:int| 0<=j<count ==> (#[trigger] rows[j]).start<=rows[j].stop
            && rows[j].physical as int+rows[j].stop-rows[j].start<=image.len(),
    ensures painted(image,rows,count,initial,offset,end).len()==initial.len(),
        painted(image,rows,count,initial,offset,end)[i]==initial[i],
    decreases count,
{
    if count>0 {
        reveal_with_fuel(painted,2);
        let previous=(count-1) as nat;
        unchanged_past_paint(image,rows,previous,initial,offset,end,i);
        let before=painted(image,rows,previous,initial,offset,end);
        let row=rows[previous as int];
        let first=if row.start>offset {row.start} else {offset};
        let last=if row.stop<end {row.stop} else {end};
        if first<last {
            let start=row.physical as int+first-row.start;
            assert(0<=start<=start+last-first<=image.len());
            assert(last as int-offset<=i);
            assert(before.skip(last as int-offset)[i-(last as int-offset)]==before[i]);
        }
    }
}

impl<M:ExtentInput> RegionInput for PagedJournal<'_,M> {
    type Error=();
    closed spec fn image(&self) -> Seq<u8> { self.logical() }

    fn read_at(&self,offset:u64,buffer:&mut [u8]) -> (out:Result<usize,()>) {
        read_region_window(self.length,offset,buffer,self)
    }
}

struct ReclaimedFrameReader<R:RegionInput<Error=()>> {
    input:R,
    length:u64,
    cursor:u64,
    target:Ghost<(int,Seq<u8>)>,
}

impl<R:RegionInput<Error=()>> ReclaimedFrameReader<R> {
    #[verifier::type_invariant]
    spec fn valid(self) -> bool { self.length==self.input.image().len() }

    fn exact(&mut self,buffer:&mut [u8]) -> (out:Result<(),()>)
        ensures
            final(self).input==old(self).input, final(self).target==old(self).target,
            final(buffer).len()==old(buffer).len(),
            out.is_ok() ==> final(self).cursor as int==old(self).cursor as int+old(buffer).len()
                && final(buffer)@==old(self).input.image().subrange(old(self).cursor as int,final(self).cursor as int),
    {
        let capacity=buffer.len();
        proof { use_type_invariant(&*self); }
        if self.cursor>self.length { return Err(()); }
        if capacity==0 {
            assert(buffer@ =~= self.input.image().subrange(self.cursor as int,self.cursor as int));
            return Ok(());
        }
        let count=crate::hosted_volume_read_cursor::read(&self.input,&mut self.cursor,buffer,|| ())?;
        if count!=capacity { return Err(()); }
        assert(buffer@.take(count as int) =~= buffer@);
        assert(buffer@ =~= old(self).input.image().subrange(old(self).cursor as int,self.cursor as int));
        Ok(())
    }
}

impl<R:RegionInput<Error=()>> crate::frame_repair::FrameReader for ReclaimedFrameReader<R> {
    type Error=();

    closed spec fn image(&self) -> Seq<u8> { self.input.image() }
    closed spec fn position(&self) -> int { self.cursor as int }
    closed spec fn target(&self) -> (int,Seq<u8>) { self.target@ }
    closed spec fn failed(&self,_at:int,_size:u64,_error:()) -> bool { true }

    fn header(&mut self) -> (out:Result<[u8;52],()>) {
        let mut bytes=[0u8;52];
        self.exact(&mut bytes)?;
        Ok(bytes)
    }

    fn payload(&mut self,size:u64) -> (out:Result<Vec<u8>,()>) {
        if size as u128>usize::MAX as u128 { return Err(()); }
        let mut bytes=vec![0u8;size as usize];
        self.exact(bytes.as_mut_slice())?;
        Ok(bytes)
    }
}

/// Reconstruct the root table by scanning bytes from the certified extent.
fn scan_reclaimed_root_history<M,P,D,C,H>(
    media:&M,physical:u64,length:u64,limit:u64,scheme:crate::root_wire::Scheme,
    decode:D,recode:C,hash:H,Ghost(copied):Ghost<Seq<u8>>,Ghost(target):Ghost<(int,Seq<u8>)>,
) -> (out:Result<BTreeMap<P,(crate::RootState,u64)>,crate::hosted_journal_scan::ScanError<P,()>>)
    where M:crate::hosted_volume_reclaim_region::ExtentInput,P:Ord,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        0<length, physical as int+length<=media.image().len(),
        copied==media.image().subrange(physical as int,physical as int+length),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
    ensures out matches Ok(history) ==>
        crate::hosted_journal_scan::recovered(history@,copied,length,limit,scheme,decode,recode,hash),
{
    let input=ReclaimedInput {media,physical,length,copied:Ghost(copied)};
    proof { input.cursor_image(); }
    let mut reader=ReclaimedFrameReader {input,length,cursor:0,target:Ghost(target)};
    crate::hosted_journal_scan::recover(&mut reader,length,limit,scheme,decode,recode,hash)
}

/// Reconstruct the history from a stable view of the selected region layers.
fn scan_layered_root_history<L,P,D,C,H>(
    layers:L,length:u64,limit:u64,scheme:crate::root_wire::Scheme,
    decode:D,recode:C,hash:H,Ghost(target):Ghost<(int,Seq<u8>)>,
) -> (out:Result<BTreeMap<P,(crate::RootState,u64)>,crate::hosted_journal_scan::ScanError<P,()>>)
    where L:RecoveredLayers,P:Ord,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        length==layers.image().len(),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
    ensures out matches Ok(history) ==>
        crate::hosted_journal_scan::recovered(history@,layers.image(),length,limit,scheme,decode,recode,hash),
{
    let input=LayeredRegion {layers,length};
    let mut reader=ReclaimedFrameReader {input,length,cursor:0,target:Ghost(target)};
    crate::hosted_journal_scan::recover(&mut reader,length,limit,scheme,decode,recode,hash)
}

/// Reconstruct journal history from physical base and overlay extents.
fn scan_paged_root_history<M,P,D,C,H>(
    journal:&PagedJournal<'_,M>,limit:u64,scheme:crate::root_wire::Scheme,
    decode:D,recode:C,hash:H,Ghost(target):Ghost<(int,Seq<u8>)>,
) -> (out:Result<BTreeMap<P,(crate::RootState,u64)>,crate::hosted_journal_scan::ScanError<P,()>>)
    where M:ExtentInput,P:Ord,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
    ensures out matches Ok(history) ==>
        vstd::std_specs::btree::btree_map_inv(&history)
        && crate::hosted_journal_scan::recovered(history@,journal.logical(),journal.length,limit,scheme,decode,recode,hash),
{
    let length=journal.length;
    proof { use_type_invariant(journal); }
    let input=PagedJournal {
        media:journal.media,base:journal.base,overlay:journal.overlay,
        length,base_limit:journal.base_limit,
    };
    let mut reader=ReclaimedFrameReader {input,length,cursor:0,target:Ghost(target)};
    crate::hosted_journal_scan::recover(&mut reader,length,limit,scheme,decode,recode,hash)
}

/// Recover only the journal selected from the borrowed volume namespace.
fn scan_named_paged_journal<'a,M,P,D,C,H>(
    regions:&'a BTreeMap<crate::hosted_volume_region_key::VolumeRegion,PagedJournal<'a,M>>,
    key:&crate::hosted_volume_region_key::VolumeRegion,limit:u64,scheme:crate::root_wire::Scheme,
    decode:D,recode:C,hash:H,Ghost(container):Ghost<int>,Ghost(region):Ghost<Seq<u8>>,
) -> (out:Result<BTreeMap<P,(crate::RootState,u64)>,()>)
    where M:ExtentInput,P:Ord,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires vstd::std_specs::btree::btree_map_inv(regions),
        vstd::laws_cmp::obeys_cmp::<crate::hosted_volume_region_key::VolumeRegion>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::hosted_volume_region_key::VolumeRegion>(),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
    ensures out matches Ok(history) ==> regions@.contains_key(*key) && {
        let selected=regions@[*key];
        vstd::std_specs::btree::btree_map_inv(&history) && crate::hosted_journal_scan::recovered(
            history@,selected.logical(),selected.extent_len(),limit,scheme,decode,recode,hash,
        )
    },
{
    let read=|selected:&'a PagedJournal<'a,M>| -> (result:Result<BTreeMap<P,(crate::RootState,u64)>,()>)
        ensures result matches Ok(history) ==> vstd::std_specs::btree::btree_map_inv(&history)
            && crate::hosted_journal_scan::recovered(
            history@,selected.logical(),selected.extent_len(),limit,scheme,decode,recode,hash,
        ),
    {
        scan_paged_root_history(selected,limit,scheme,decode,recode,hash,Ghost((container,region)))
            .map_err(|_| ())
    };
    let out=crate::hosted_volume_reclaim_region::with_read_region(regions,key,read,|| ());
    if let Ok(history)=&out {
        let ghost selected=choose|selected:&'a PagedJournal<'a,M>| *selected==regions@[*key]
            && #[trigger] read.ensures((selected,),Ok(*history));
        assert(read.ensures((selected,),Ok(*history)));
    }
    out
}

/// Hand only the scanned history of the selected System root to startup.
pub(crate) fn observe_named_paged_journal<'a,M,P,T,D,C,H,Observe>(
    regions:&'a BTreeMap<crate::hosted_volume_region_key::VolumeRegion,PagedJournal<'a,M>>,
    key:&crate::hosted_volume_region_key::VolumeRegion,limit:u64,scheme:crate::root_wire::Scheme,
    decode:D,recode:C,hash:H,system:P,expected:crate::RootState,observe:Observe,
    Ghost(container):Ghost<int>,Ghost(region):Ghost<Seq<u8>>,
) -> (out:Result<(T,Ghost<BTreeMap<P,(crate::RootState,u64)>>),()>)
    where M:ExtentInput,P:Ord,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Observe:FnOnce(BTreeMap<P,(crate::RootState,u64)>)->Result<T,()>,
    requires vstd::std_specs::btree::btree_map_inv(regions),
        vstd::laws_cmp::obeys_cmp::<crate::hosted_volume_region_key::VolumeRegion>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::hosted_volume_region_key::VolumeRegion>(),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|history:BTreeMap<P,(crate::RootState,u64)>|
            vstd::std_specs::btree::btree_map_inv(&history) && history@.contains_key(system)
                && history@[system].0==expected ==> #[trigger] observe.requires((history,)),
    ensures out matches Ok((value,history)) ==> regions@.contains_key(*key) && {
        let selected=regions@[*key];
        &&& (history@)@.contains_key(system) && (history@)@[system].0==expected
        &&& observe.ensures((history@,),Ok(value))
        &&& crate::hosted_journal_scan::recovered(
            (history@)@,selected.logical(),selected.extent_len(),limit,scheme,decode,recode,hash,
        )
    },
{
    let history=scan_named_paged_journal(regions,key,limit,scheme,decode,recode,hash,
        Ghost(container),Ghost(region),
    )?;
    let Some(root)=crate::root_transition::published(&history,&system) else { return Err(()); };
    if !root.0.same(expected) { return Err(()); }
    let ghost scanned=history;
    let value=observe(history)?;
    Ok((value,Ghost(scanned)))
}

}
