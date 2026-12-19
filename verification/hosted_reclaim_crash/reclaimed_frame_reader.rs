//! Scan recovered journal frames directly from a certified volume extent.
use super::ReclaimedInput;
use crate::hosted_volume_reclaim_region::{RegionLayers,RegionWindowInput,read_layers,read_region_window};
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

}
