//! Decode and measure one stored root before releasing its replay descriptor.
use super::{
    decoded_root::WalRootTransition, measured_record::DataKind, measurement::Overflow,
    root_history, scan_progress::ScanProgress,
};
#[cfg(verus_keep_ghost)]
use super::{
    measurement,
    record_wire::{HEADER_LEN, WalRecordKind},
    scan_progress::submitted,
};
use vstd::prelude::*;

verus! {

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WalRootDescriptor {
    offset: u64,
    transition: WalRootTransition,
}

pub(super) enum RootError<E> { Decode(E), Order, Count(Overflow) }

impl WalRootDescriptor {
    pub(super) closed spec fn record(&self) -> (u64,WalRootTransition) {
        (self.offset,self.transition)
    }

    pub(super) fn offset(&self) -> (out:u64) ensures out==self.record().0 {self.offset}
    pub(super) fn transition(&self) -> (out:&WalRootTransition) ensures *out==self.record().1 {&self.transition}

    /// Bind replay to the owner, roots and position retained at measurement.
    pub(super) fn bind<P:Ord,D:FnOnce(&[u8])->Option<P>,C:FnOnce(&P)->Vec<u8>>(
        &self,decode:D,recode:C) -> (out:Option<root_history::BoundJournal<'_,P>>)
        requires forall|n:&[u8]| n@==self.record().1.fields().0 ==> #[trigger] decode.requires((n,)),
            forall|n:&[u8],p:P| n@==self.record().1.fields().0 && #[trigger] decode.ensures((n,),Some(p)) ==> recode.requires((&p,)),
        ensures match out {
            Some(b)=>{
                let (p,n,e,r,at)=b.binding();
                &&& at==self.record().0 && (n,e,r)==self.record().1.fields()
                &&& exists|bytes:&[u8]| bytes@==n && #[trigger] super::journal_transition::named(bytes,p,decode,recode)
            },
            None=>super::journal_transition::invalid_name(self.record().1.fields().0,decode,recode),
        },
    { self.transition.bind(self.offset,decode,recode) }

    /// Determine whether the exact owner transition is already represented
    /// by the captured canonical journal.
    pub(super) fn classify_replay<'a,P:Ord,E,D,C,H>(
        &'a self,decode:D,recode:C,historical:H,invalid:impl FnOnce(u64)->E,
    ) -> (out:Result<(root_history::BoundJournal<'a,P>,bool),E>)
        where D:FnOnce(&[u8])->Option<P>,C:FnOnce(&P)->Vec<u8>,
            H:FnOnce(&root_history::BoundJournal<'a,P>)->Result<bool,E>,
        requires
            forall|n:&[u8]| n@==self.record().1.fields().0 ==> #[trigger] decode.requires((n,)),
            forall|n:&[u8],p:P| n@==self.record().1.fields().0 && #[trigger] decode.ensures((n,),Some(p))
                ==> recode.requires((&p,)),
            forall|bound:&root_history::BoundJournal<'a,P>| #[trigger] historical.requires((bound,)),
            invalid.requires((self.record().0,)),
        ensures out matches Ok((bound,superseded)) ==> {
            let (p,n,e,r,at)=bound.binding();
            &&& at==self.record().0
            &&& (n,e,r)==self.record().1.fields()
            &&& exists|bytes:&[u8]| bytes@==n && #[trigger] super::journal_transition::named(bytes,p,decode,recode)
            &&& historical.ensures((&bound,),Ok(superseded))
        },
    {
        let bound=match self.bind(decode,recode) {
            Some(bound)=>bound,
            None=>return Err(invalid(self.offset())),
        };
        let superseded=historical(&bound)?;
        Ok((bound,superseded))
    }

    pub(super) fn admit<E,T,D,F>(progress:&mut ScanProgress,offset:u64,body:&[u8],previous:Option<&[u8]>,decode:D,update:F)
        -> (out:Result<(Self,T),RootError<E>>)
        where D:FnOnce(&[u8],u64)->Result<WalRootTransition,E>, F:FnOnce(&[u8],&[u8])->T,
        requires decode.requires((body,offset)), forall|h:&[u8],p:&[u8]| #[trigger] update.requires((h,p)),
        ensures ({
            let (begin,before)=old(progress).state();
            let (pos,after)=final(progress).state();
            let fits=before.logical<u64::MAX && before.roots<u64::MAX &&
                before.bytes as int+HEADER_LEN+body.len()<=u64::MAX;
            &&& match out {
                Ok((d,value))=>{
                    let (at,t)=d.record();
                    &&& at==offset && decode.ensures((body,offset),Ok(t))
                    &&& match previous {None=>true,Some(p)=>crate::byte_order::below(p@,t.fields().0)}
                    &&& begin==pos && before.sequence==after.sequence && before.objects==after.objects
                    &&& after.logical as int==before.logical as int+1 && after.roots as int==before.roots as int+1
                    &&& after.bytes as int==before.bytes as int+HEADER_LEN+body.len()
                    &&& submitted(update,measurement::digest_header(WalRecordKind::Root,0,before.sequence,before.logical,body.len() as u64),body,value)
                },
                Err(error)=>{
                    &&& old(progress).state()==final(progress).state()
                    &&& match error {
                        RootError::Decode(e)=>decode.ensures((body,offset),Err(e)),
                        RootError::Order=>exists|t:WalRootTransition| #[trigger] decode.ensures((body,offset),Ok(t)) &&
                            (previous matches Some(p) && !crate::byte_order::below(p@,t.fields().0)),
                        RootError::Count(_)=>!fits && exists|t:WalRootTransition| #[trigger] decode.ensures((body,offset),Ok(t)) &&
                            match previous {None=>true,Some(p)=>crate::byte_order::below(p@,t.fields().0)},
                    }
                },
            }
        }),
    {
        let transition=match decode(body,offset) { Ok(t)=>t,Err(e)=>return Err(RootError::Decode(e)) };
        if !root_history::follows(previous,transition.principal()) {return Err(RootError::Order);}
        let value=match progress.append(DataKind::Root,body,update) { Ok(v)=>v,Err(e)=>return Err(RootError::Count(e)) };
        Ok((Self {offset,transition},value))
    }
}

}
