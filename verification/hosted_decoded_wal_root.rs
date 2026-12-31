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

/// Replay the canonical journal record for a conditional mount replacement.
/// The file observation is evidence from publication; native replay does not reopen the mount.
fn replay_conditional_mount_replacement(
    history: &mut BTreeMap<u64,(RootState,u64)>, owner: u64,
    held: crate::ObjectId, observed: Option<crate::ObjectId>,
    body: &[u8], scheme: Scheme, name: &[u8], encoded: Vec<u8>,
    prior: RootState, replacement: RootState, offset: u64,
) -> (out: Option<Replay>)
    requires btree_map_inv(old(history)), name.len() < u64::MAX, encoded@ == name@,
        body@ == journal_transition::wire(name@,scheme,Some(prior),replacement),
        replacement.generation.value() as int == prior.generation.value() as int + 1,
    ensures btree_map_inv(final(history)),
        ({
            let original = old(history)@;
            let actual = if original.contains_key(owner) {Some(original[owner].0)} else {None};
            match out {
                None => observed != Some(held) && final(history)@ == original,
                Some(Replay::Decided(Decision::Applied(bytes))) =>
                    observed == Some(held) && actual == Some(prior) && bytes@ == body@
                    && final(history)@ == original.insert(owner,(replacement,offset)),
                Some(Replay::Decided(Decision::AlreadyPublished)) =>
                    observed == Some(held) && actual == Some(replacement)
                    && final(history)@ == original,
                Some(Replay::Decided(Decision::Conflict(root))) =>
                    observed == Some(held) && root == actual
                    && actual != Some(prior) && actual != Some(replacement)
                    && final(history)@ == original,
                _ => false,
            }
        }),
{
    if !RootState::matches_entry(Some(held), observed) {
        return None;
    }
    Some(resolve_and_fold(history,body,scheme,name,Some(prior),replacement,offset,Some(owner),encoded))
}

/// Bind the file lookup to the same predecessor used by the journal consumer.
/// Cache and decode adapters must both provide the catalog belonging to their root.
fn predecessor_mount_file<C,E,L,D,F>(
    owner: &u64, prior: RootState, path: &[u8], cache: L, decode: D, file: F,
    catalogs: Ghost<spec_fn(u64,RootState)->C>,
) -> (out: Result<Option<crate::ObjectId>,E>)
    where L: FnOnce(&u64,crate::ObjectId)->Option<(Option<RootState>,C)>,
          D: FnOnce(&u64,Option<RootState>)->Result<C,E>,
          F: FnOnce(C,&[u8])->Result<Option<crate::ObjectId>,E>,
    requires cache.requires((owner,prior.commit)), decode.requires((owner,Some(prior))),
        forall|r:RootState,c:C|
            #[trigger] cache.ensures((owner,prior.commit),Some((Some(r),c)))
            ==> c == (catalogs@)(*owner,r),
        forall|c:C| #[trigger] decode.ensures((owner,Some(prior)),Ok(c))
            ==> c == (catalogs@)(*owner,prior),
        file.requires(((catalogs@)(*owner,prior),path)),
    ensures out matches Ok(_) ==> file.ensures(((catalogs@)(*owner,prior),path),out),
        out matches Err(error) ==> decode.ensures((owner,Some(prior)),Err(error))
            || file.ensures(((catalogs@)(*owner,prior),path),out),
{
    let catalog = crate::header_cache::read(owner,Some(prior),cache,decode)?;
    file(catalog,path)
}

/// Show the history effect using the observation produced by the exact
/// predecessor lookup, even if the live or recovered history has since moved.
fn replay_mount_from_predecessor_lookup<C,E,L,D,F>(
    history: &mut BTreeMap<u64,(RootState,u64)>, owner: &u64,
    prior: RootState, path: &[u8], held: crate::ObjectId, cache: L, decode: D, file: F,
    catalogs: Ghost<spec_fn(u64,RootState)->C>,
    body: &[u8], scheme: Scheme, name: &[u8], encoded: Vec<u8>,
    replacement: RootState, offset: u64,
) -> (out: Result<Option<Replay>,E>)
    where L: FnOnce(&u64,crate::ObjectId)->Option<(Option<RootState>,C)>,
          D: FnOnce(&u64,Option<RootState>)->Result<C,E>,
          F: FnOnce(C,&[u8])->Result<Option<crate::ObjectId>,E>,
    requires btree_map_inv(old(history)), name.len() < u64::MAX, encoded@ == name@,
        body@ == journal_transition::wire(name@,scheme,Some(prior),replacement),
        replacement.generation.value() as int == prior.generation.value() as int + 1,
        cache.requires((owner,prior.commit)), decode.requires((owner,Some(prior))),
        forall|r:RootState,c:C|
            #[trigger] cache.ensures((owner,prior.commit),Some((Some(r),c)))
            ==> c == (catalogs@)(*owner,r),
        forall|c:C| #[trigger] decode.ensures((owner,Some(prior)),Ok(c))
            ==> c == (catalogs@)(*owner,prior),
        file.requires(((catalogs@)(*owner,prior),path)),
    ensures btree_map_inv(final(history)),
        match out {
            Ok(Some(Replay::Decided(Decision::Applied(bytes)))) =>
                file.ensures(((catalogs@)(*owner,prior),path),Ok(Some(held)))
                && old(history)@.contains_key(*owner) && old(history)@[*owner].0 == prior
                && bytes@ == body@
                && final(history)@ == old(history)@.insert(*owner,(replacement,offset)),
            _ => final(history)@ == old(history)@,
        },
{
    let observed = predecessor_mount_file(owner,prior,path,cache,decode,file,catalogs)?;
    Ok(replay_conditional_mount_replacement(
        history,*owner,held,observed,body,scheme,name,encoded,prior,replacement,offset,
    ))
}

}
