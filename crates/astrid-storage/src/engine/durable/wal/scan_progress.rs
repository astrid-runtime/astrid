//! Counters and Begin position used by the scanner from the first record to Commit.
use super::{
    commit_wire::Counts,
    measured_record::{DataKind, Measured},
    measurement::Overflow,
    transaction::Origin,
};
#[cfg(verus_keep_ghost)]
use super::{
    measurement,
    record_wire::{HEADER_LEN, WalRecordKind},
};
use vstd::prelude::*;

verus! {

pub(super) open spec fn submitted<T,F:FnOnce(&[u8],&[u8])->T>(update:F,header:Seq<u8>,body:&[u8],value:T) -> bool {
    exists|h:&[u8]| h@==header && #[trigger] update.ensures((h,body),value)
}

pub(super) struct ScanProgress {
    begin: u64,
    counts: Counts,
}

impl ScanProgress {
    pub(super) closed spec fn state(&self) -> (u64,Counts) { (self.begin,self.counts) }

    pub(super) fn counts(&self) -> (out:Counts) ensures out==self.state().1 { self.counts }

    pub(super) fn origin(&self) -> (out:Origin)
        ensures out.offset==self.state().0 && out.sequence==self.state().1.sequence,
    { Origin {offset:self.begin,sequence:self.counts.sequence} }

    pub(super) fn start<T,F:FnOnce(&[u8],&[u8])->T>(at:u64,sequence:u64,body:&[u8],update:F)
        -> (out:Result<(Self,T),Overflow>)
        requires forall|h:&[u8],p:&[u8]| #[trigger] update.requires((h,p)),
        ensures out.is_ok()==(HEADER_LEN as int+body.len()<=u64::MAX),
            out matches Ok((s,t)) ==> {
                &&& s.state()==(at,Counts {sequence,logical:1,objects:0,roots:0,bytes:(HEADER_LEN as int+body.len()) as u64})
                &&& submitted(update,measurement::digest_header(WalRecordKind::Begin,0,sequence,0,body.len() as u64),body,t)
            },
    {
        let record=Measured::begin(sequence,body)?;
        let ghost (k,f,o,c,b)=record.parts();
        let (counts,value)=record.observe(update);
        proof {
            let h=choose|h:&[u8]| h@==measurement::digest_header(k,f,c.sequence,o,b.len() as u64)
                && #[trigger] update.ensures((h,b),value);
            assert(update.ensures((h,body),value));
        }
        assert(counts==Counts {sequence,logical:1,objects:0,roots:0,bytes:(HEADER_LEN as int+body.len()) as u64});
        assert(submitted(update,measurement::digest_header(WalRecordKind::Begin,0,sequence,0,body.len() as u64),body,value));
        Ok((Self {begin:at,counts},value))
    }

    pub(super) fn append<T,F:FnOnce(&[u8],&[u8])->T>(&mut self,kind:DataKind,body:&[u8],update:F)
        -> (out:Result<T,Overflow>)
        requires forall|h:&[u8],p:&[u8]| #[trigger] update.requires((h,p)),
        ensures ({
            let (at,before)=old(self).state();
            let (next,after)=final(self).state();
            let (tag,flags)=match kind {DataKind::Object(f)=>(WalRecordKind::Object,f.flag()),DataKind::Root=>(WalRecordKind::Root,0u8)};
            &&& at==next
            &&& out.is_ok()==(before.logical<u64::MAX && before.bytes as int+HEADER_LEN+body.len()<=u64::MAX &&
                (if kind is Object {before.objects<u64::MAX} else {before.roots<u64::MAX}))
            &&& match out {
                Err(_)=>after==before,
                Ok(t)=>{
                    &&& after.sequence==before.sequence && after.logical as int==before.logical as int+1
                    &&& after.objects as int==before.objects as int+(if kind is Object {1int} else {0int})
                    &&& after.roots as int==before.roots as int+(if kind is Root {1int} else {0int})
                    &&& after.bytes as int==before.bytes as int+HEADER_LEN+body.len()
                    &&& submitted(update,measurement::digest_header(tag,flags,before.sequence,before.logical,body.len() as u64),body,t)
                },
            }
        }),
    {
        let record=Measured::append(self.counts,kind,body)?;
        let ghost (k,f,o,c,b)=record.parts();
        let (counts,value)=record.observe(update);
        proof {
            let h=choose|h:&[u8]| h@==measurement::digest_header(k,f,c.sequence,o,b.len() as u64)
                && #[trigger] update.ensures((h,b),value);
            assert(update.ensures((h,body),value));
        }
        let ghost (tag,flags)=match kind {DataKind::Object(f)=>(WalRecordKind::Object,f.flag()),DataKind::Root=>(WalRecordKind::Root,0u8)};
        assert(submitted(update,measurement::digest_header(tag,flags,self.counts.sequence,self.counts.logical,body.len() as u64),body,value));
        self.counts=counts;
        Ok(value)
    }
}

}
