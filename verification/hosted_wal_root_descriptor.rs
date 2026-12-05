//! The same canonical WAL root bytes feed the digest and the owner's journal.
use crate::{RootState, decoded_root::{InvalidRoot, WalRootTransition}, journal_transition,
    root_wire::Scheme, wal_root_descriptor::WalRootDescriptor, wal_root_history::Decision,
    wal_measurement, wal_record_wire::WalRecordKind, wal_scan_progress::ScanProgress};
use std::collections::BTreeMap;
use vstd::{prelude::*,std_specs::btree::btree_map_inv};

verus! {

enum Outcome { Rejected, Unresolved, Decided(Decision<RootState,Vec<u8>>,Vec<u8>) }

fn measure_and_replay(progress:&mut ScanProgress,history:&mut BTreeMap<u64,(RootState,u64)>,
    offset:u64,body:&[u8],scheme:Scheme,name:&[u8],previous:Option<&[u8]>,prior:Option<RootState>,
    next:RootState,owner:Option<u64>,encoded:Vec<u8>) -> (out:Outcome)
    requires btree_map_inv(old(history)),
    ensures btree_map_inv(final(history)), ({
        let (start,before)=old(progress).state();
        let (at,after)=final(progress).state();
        let successor=match prior {None=>0int,Some(p)=>p.generation.value() as int+1};
        let canonical=body@==journal_transition::wire(name@,scheme,prior,next);
        let ordered=match previous {None=>true,Some(p)=>crate::byte_order::below(p@,name@)};
        let accepted=next.generation.value()==successor && name.len()<u64::MAX && canonical && ordered &&
            before.logical<u64::MAX && before.roots<u64::MAX && before.bytes as int+20+body.len()<=u64::MAX;
        let resolved=owner.is_some() && encoded@==name@;
        let actual=match owner {Some(p) if old(history)@.contains_key(p)=>Some(old(history)@[p].0), _=>None};
        &&& (out is Rejected)==!accepted && (out is Unresolved)==(accepted && !resolved)
        &&& (out is Decided)==(accepted && resolved)
        &&& (out matches Outcome::Decided(Decision::Applied(_),_))==(accepted && resolved && actual==prior && actual!=Some(next))
        &&& at==start && before.sequence==after.sequence && before.objects==after.objects
        &&& if accepted {
            after.roots as int==before.roots as int+1 && after.logical as int==before.logical as int+1 &&
            after.bytes as int==before.bytes as int+20+body.len()
        } else {after==before}
        &&& out matches Outcome::Decided(_,digest_input) ==> digest_input@==
            wal_measurement::digest_header(WalRecordKind::Root,0,before.sequence,before.logical,body.len() as u64)+body@
        &&& match out {
            Outcome::Decided(Decision::Applied(bytes),_)=>bytes@==body@ &&
                final(history)@==old(history)@.insert(owner.unwrap(),(next,offset)),
            _=>final(history)@==old(history)@,
        }
    }),
{
    let parse=|stored:&[u8],_:u64| -> (r:Result<WalRootTransition,InvalidRoot>)
        ensures r.is_ok()==(next.generation.value()==(match prior {None=>0int,Some(p)=>p.generation.value() as int+1})
            && name.len()<u64::MAX && stored@==journal_transition::wire(name@,scheme,prior,next)),
            r matches Ok(t) ==> t.fields()==(name@,prior,next),
    {WalRootTransition::checked(stored,scheme,name,prior,next)};
    let update=|header:&[u8],payload:&[u8]| -> (bytes:Vec<u8>) ensures bytes@==header@+payload@ {
        let mut bytes=Vec::new();
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(payload);
        assert(bytes@ =~= header@+payload@);
        bytes
    };
    let (descriptor,digest_input)=match WalRootDescriptor::admit(progress,offset,body,previous,parse,update) {
        Ok(r)=>r,Err(_)=>return Outcome::Rejected,
    };
    proof {
        let before=old(progress).state().1;
        let h=choose|h:&[u8]| h@==wal_measurement::digest_header(WalRecordKind::Root,0,before.sequence,before.logical,body.len() as u64) &&
            #[trigger] update.ensures((h,body),digest_input);
        assert(update.ensures((h,body),digest_input));
    }
    let decode=|_:&[u8]| -> (p:Option<u64>) ensures p==owner {owner};
    let recode=|_:&u64| -> (n:Vec<u8>) ensures n@==encoded@ {encoded};
    let Some(bound)=descriptor.bind(decode,recode) else {return Outcome::Unresolved};
    let decision=match bound.fold(history,scheme) {Some(d)=>d,None=>{assert(false);unreachable!()}};
    Outcome::Decided(decision,digest_input)
}

}
