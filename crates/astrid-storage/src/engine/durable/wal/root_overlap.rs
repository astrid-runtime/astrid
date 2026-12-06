//! Classify a decoded WAL root and search only the captured journal on the historical branch.
use super::super::folded_scan::{self, Reader};
use super::{BoundJournal, OverlapCheck, RootState, root_wire};
#[cfg(verus_keep_ghost)]
use super::{btree_map_inv, journal_transition, obeys_cmp, obeys_cmp_concrete_eq};
use std::collections::{BTreeMap, BTreeSet};
use vstd::prelude::*;

verus! {

pub(in super::super) enum ReplayError<E> { Encoding, Media(E), Conflict(Option<RootState>) }

impl<P:Ord+Clone> BoundJournal<'_,P> {
    pub(in super::super) fn historical<R:Reader>(&self,history:&BTreeMap<P,(RootState,u64)>,
        caught:&mut BTreeSet<P>,reader:&mut R,cursor:&mut u64,end:u64,scheme:root_wire::Scheme)
        -> (out:Result<bool,ReplayError<R::Error>>)
        requires *old(cursor)<=end,btree_map_inv(history),vstd::std_specs::btree::btree_set_inv(old(caught)),
            obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),vstd::pervasive::obeys_clone_eq::<P>(),
        ensures final(reader).frames()==old(reader).frames(), *old(cursor)<=*final(cursor)<=end,
            vstd::std_specs::btree::btree_set_inv(final(caught)), ({
                let (owner,name,expected,replacement,_)=self.binding();
                let actual=if history@.contains_key(owner) {Some(history@[owner].0)} else {None};
                let current=actual==expected || actual==Some(replacement);
                let eligible=!current && !old(caught)@.contains(owner) &&
                    (actual matches Some(r) && r.generation.value()>replacement.generation.value());
                let needle=journal_transition::wire(name,scheme,expected,replacement);
                let frames=old(reader).frames();
                &&& final(caught)@==(if current {old(caught)@.insert(owner)} else {old(caught)@})
                &&& current==(out matches Ok(false))
                &&& (!eligible || out matches Err(ReplayError::Encoding)) ==> *final(cursor)==*old(cursor)
                &&& match out {
                    Ok(false)=>true,
                    Ok(true)=>eligible && exists|path:Seq<u64>,at:u64| #[trigger] folded_scan::skipped(frames,path,*old(cursor),at,needle)
                        && *old(cursor)<=at && frames.contains_key(at) && frames[at]==needle
                        && *final(cursor)==at as int+super::super::arena_frame::WIDTH+needle.len(),
                    Err(ReplayError::Encoding)=>eligible && name.len()>=u64::MAX,
                    Err(ReplayError::Conflict(seen))=>seen==actual && !current &&
                        (eligible ==> *final(cursor)==end && exists|path:Seq<u64>| #[trigger] folded_scan::skipped(frames,path,*old(cursor),end,needle)),
                    Err(ReplayError::Media(_))=>eligible && exists|path:Seq<u64>| #[trigger] folded_scan::skipped(frames,path,*old(cursor),*final(cursor),needle),
                }
            }),
    {
        match self.overlap(history,caught,scheme).ok_or(ReplayError::Encoding)? {
            OverlapCheck::Current=>Ok(false),
            OverlapCheck::Conflict(actual)=>Err(ReplayError::Conflict(actual)),
            OverlapCheck::Historical(bytes,actual)=>{
                let ghost frames=reader.frames();
                let ghost start=*cursor;
                match folded_scan::find(reader,cursor,end,bytes.as_slice()) {
                    Ok(true)=>Ok(true),
                    Ok(false)=>Err(ReplayError::Conflict(actual)),
                    Err(e)=>{
                        assert(exists|path:Seq<u64>| #[trigger] folded_scan::skipped(frames,path,start,*cursor,bytes@));
                        Err(ReplayError::Media(e))
                    },
                }
            },
        }
    }
}

}
