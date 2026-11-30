//! Replay a decoded WAL root into its owner's history and journal payload.
use std::collections::BTreeMap;
use vstd::{prelude::*, std_specs::btree::btree_map_inv};
use crate::{RootState, decoded_root::{InvalidRoot, WalRootTransition}, journal_transition, root_wire::Scheme, wal_root_history::Decision};

verus! {

pub(super) enum Replay {
    Invalid(InvalidRoot),
    UnknownPrincipal,
    Decided(Decision<RootState,Vec<u8>>),
}

pub(super) fn resolve_and_fold(history:&mut BTreeMap<u64,(RootState,u64)>,body:&[u8],scheme:Scheme,
    name:&[u8],expected:Option<RootState>,replacement:RootState,offset:u64,
    decoded:Option<u64>,encoded:Vec<u8>) -> (out:Replay)
    requires btree_map_inv(old(history)),
    ensures btree_map_inv(final(history)), ({
        let next=match expected {None=>0int,Some(r)=>r.generation.value() as int+1};
        let valid=replacement.generation.value()==next;
        let fits=name.len()<u64::MAX;
        let canonical=body@==journal_transition::wire(name@,scheme,expected,replacement);
        let accepted=valid && fits && canonical;
        let resolved=decoded.is_some() && encoded@==name@;
        &&& (out matches Replay::Invalid(InvalidRoot::Generation)) == !valid
        &&& (out matches Replay::Invalid(InvalidRoot::Encoding)) == (valid && !fits)
        &&& (out matches Replay::Invalid(InvalidRoot::Noncanonical)) == (valid && fits && !canonical)
        &&& (out is UnknownPrincipal) == (accepted && !resolved)
        &&& (out is Decided) == (accepted && resolved)
        &&& match out {
            Replay::Decided(d) => {
                let p=decoded.unwrap();
                let actual=if old(history)@.contains_key(p) {Some(old(history)@[p].0)} else {None};
                match d {
                    Decision::Applied(bytes)=>actual==expected && actual!=Some(replacement) && bytes@==body@ &&
                        final(history)@==old(history)@.insert(p,(replacement,offset)),
                    Decision::AlreadyPublished=>actual==Some(replacement) && final(history)@==old(history)@,
                    Decision::Conflict(observed)=>actual!=Some(replacement) && actual!=expected &&
                        observed==actual && final(history)@==old(history)@,
                }
            },
            _=>final(history)@==old(history)@,
        }
    }),
{
    let t=match WalRootTransition::checked(body,scheme,name,expected,replacement) {
        Ok(t)=>t, Err(e)=>return Replay::Invalid(e),
    };
    let decode=|b:&[u8]| -> (p:Option<u64>)
        requires b@==name@, ensures p==decoded, {decoded};
    let recode=|_:&u64| -> (b:Vec<u8>) ensures b@==encoded@, {encoded};
    let Some(bound)=t.bind(offset,decode,recode) else {return Replay::UnknownPrincipal};
    match bound.fold(history,scheme) {
        Some(d)=>Replay::Decided(d),
        None=>{ assert(false); unreachable!() },
    }
}

}
