//! Check a recovered owner's current root and retain the exact entry for publication.
use std::collections::{BTreeMap, BTreeSet};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

use super::{
    RootState, journal_history, journal_transition,
    root_transition::{self, Replay, Version},
    root_wire,
};
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::btree::btree_map_inv,
};

#[path = "root_batch.rs"]
pub(super) mod batch;
pub(super) use batch::{BatchError, fold_batch};

#[path = "root_overlap.rs"]
mod historical;
pub(super) use historical::ReplayError;

#[path = "root_preparation.rs"]
pub(super) mod preparation;

#[path = "root_publication.rs"]
pub(super) mod publication;

verus! {

/// Every subsequent root in a WAL transaction must have a strictly larger canonical name.
pub(super) fn follows(previous:Option<&[u8]>,name:&[u8]) -> (accepted:bool)
    ensures accepted==match previous {None=>true,Some(before)=>crate::byte_order::below(before@,name@)},
{
    match previous {None=>true,Some(before)=>crate::byte_order::bytewise_less(before,name)}
}

pub(super) enum Decision<R,J> {
    AlreadyPublished,
    Conflict(Option<R>),
    Applied(J),
}

pub(super) fn lookup<P:Ord,R:Copy>(history:&BTreeMap<P,(R,u64)>,owner:&P) -> (actual:Option<R>)
    requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), btree_map_inv(history),
    ensures actual == if history@.contains_key(*owner) {Some(history@[*owner].0)} else {None},
{
    history.get(owner).map(|entry:&(R,u64)| -> (r:R) ensures r == entry.0 { entry.0 })
}

/// Journal encoding can fail. Change the history only after it succeeds for
/// the owner and versions selected by this replay decision.
pub(super) fn fold<P:Ord,R:Copy,F,J,E,W>(history:&mut BTreeMap<P,(R,u64)>,owner:P,
    expected:Option<R>,replacement:R,offset:u64,convert:F,encode:W) -> (out:Result<Decision<R,J>,E>)
    where F:Fn(R)->Version,W:FnOnce(&P,Option<R>,R)->Result<J,E>,
    requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), btree_map_inv(old(history)),
        forall|r:R| #[trigger] convert.requires((r,)),
        forall|r:R,v:Version| #[trigger] convert.ensures((r,),v) ==> v == version(convert,r),
        encode.requires((&owner,expected,replacement)),
    ensures ({
        let original = old(history)@;
        let observed = if original.contains_key(owner) {Some(original[owner].0)} else {None};
        let actual = optional_version(convert,observed);
        let prior = optional_version(convert,expected);
        let next = version(convert,replacement);
        let already = root_transition::matches_root(actual,Some(next));
        let applicable = !already && root_transition::matches_root(actual,prior);
        &&& btree_map_inv(final(history))
        &&& final(history)@ == if out matches Ok(Decision::Applied(_)) {
            original.insert(owner,(replacement,offset))
        } else { original }
        &&& convert.ensures((replacement,),next)
        &&& (observed matches Some(r) ==> convert.ensures((r,),version(convert,r)))
        &&& (expected matches Some(r) ==> convert.ensures((r,),version(convert,r)))
        &&& match out {
            Ok(Decision::AlreadyPublished) => already,
            Ok(Decision::Conflict(r)) => r == observed && !already && !applicable,
            Ok(Decision::Applied(j)) => applicable && encode.ensures((&owner,expected,replacement),Ok(j)),
            Err(e) => applicable && encode.ensures((&owner,expected,replacement),Err(e)),
        }
    }),
{
    let observed = lookup(history,&owner);
    let actual = observed.map(|r:R| -> (v:Version) ensures convert.ensures((r,),v) { convert(r) });
    let prior = expected.map(|r:R| -> (v:Version) ensures convert.ensures((r,),v) { convert(r) });
    let next = convert(replacement);
    match root_transition::replay(actual,prior,next) {
        Replay::AlreadyPublished => Ok(Decision::AlreadyPublished),
        Replay::Conflict => Ok(Decision::Conflict(observed)),
        Replay::Apply => {
            let journal = encode(&owner,expected,replacement)?;
            history.insert(owner,(replacement,offset));
            Ok(Decision::Applied(journal))
        },
    }
}

/// A historical lookup carries the exact bytes authorized by the decoded
/// binding. Missing evidence reports the same root observed during preflight.
pub(super) enum OverlapCheck {
    Current,
    Historical(Vec<u8>,Option<RootState>),
    Conflict(Option<RootState>),
}

/// Keep the decoded owner and canonical name together across closure validation.
pub(super) struct BoundJournal<'a,P> {
    owner:P,
    name:&'a [u8],
    expected:Option<RootState>,
    replacement:RootState,
    offset:u64,
}

type ReplayValidation<B,E> = Result<(BTreeSet<super::ObjectId>,Option<B>),super::closure_walk::Failure<super::ObjectId,E>>;

impl<'a,P:Ord> BoundJournal<'a,P> {
    pub(super) closed spec fn binding(&self) -> (P,Seq<u8>,Option<RootState>,RootState,u64) {
        (self.owner,self.name@,self.expected,self.replacement,self.offset)
    }

    pub(super) fn bind<D:FnOnce(&[u8])->Option<P>,E:FnOnce(&P)->Vec<u8>>(name:&'a [u8],
        expected:Option<RootState>,replacement:RootState,offset:u64,decode:D,recode:E) -> (out:Option<Self>)
        requires decode.requires((name,)),forall|p:P| #[trigger] decode.ensures((name,),Some(p)) ==> recode.requires((&p,)),
        ensures match out {
            Some(bound)=>{
                let (p,n,e,r,at)=bound.binding();
                &&& (n,e,r,at)==(name@,expected,replacement,offset)
                &&& decode.ensures((name,),Some(p))
                &&& exists|v:Vec<u8>| #[trigger] recode.ensures((&p,),v) && v@==name@
            },
            None=>decode.ensures((name,),None) || exists|p:P,v:Vec<u8>| #[trigger] decode.ensures((name,),Some(p))
                && #[trigger] recode.ensures((&p,),v) && v@!=name@,
        },
    {
        let owner=journal_history::principal(name,decode,recode)?;
        let ghost canonical=choose|v:Vec<u8>| #[trigger] recode.ensures((&owner,),v) && v@==name@;
        let bound=Self{owner,name,expected,replacement,offset};
        assert(recode.ensures((&bound.binding().0,),canonical));
        Some(bound)
    }

    pub(super) fn owner(&self) -> (p:&P) ensures *p==self.binding().0 {&self.owner}

    pub(super) fn expected(&self) -> (r:Option<RootState>) ensures r==self.binding().2 {self.expected}

    pub(super) fn overlap(&self,history:&BTreeMap<P,(RootState,u64)>,caught:&mut BTreeSet<P>,
        scheme:root_wire::Scheme) -> (out:Option<OverlapCheck>) where P:Clone,
        requires btree_map_inv(history),vstd::std_specs::btree::btree_set_inv(old(caught)),
            obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),vstd::pervasive::obeys_clone_eq::<P>(),
        ensures vstd::std_specs::btree::btree_set_inv(final(caught)), ({
            let (owner,name,expected,replacement,_) = self.binding();
            let actual = if history@.contains_key(owner) {Some(history@[owner].0)} else {None};
            let current = actual==Some(replacement) || actual==expected;
            let eligible = !current && !old(caught)@.contains(owner) &&
                (actual matches Some(r) && r.generation.value()>replacement.generation.value());
            &&& final(caught)@ == (if current {old(caught)@.insert(owner)} else {old(caught)@})
            &&& match out {
                Some(OverlapCheck::Current) => current,
                Some(OverlapCheck::Historical(bytes,observed)) => eligible && observed==actual &&
                    bytes@ == journal_transition::wire(name,scheme,expected,replacement),
                Some(OverlapCheck::Conflict(observed)) => !current && !eligible && observed==actual,
                None => eligible && name.len()>=u64::MAX,
            }
        }),
    {
        let actual=lookup(history,self.owner());
        let a=actual.map(root_transition::version);
        let e=self.expected.map(root_transition::version);
        let r=root_transition::version(self.replacement);
        proof {
            if let Some(head)=actual {
                if root_transition::matches_root(a,Some(r)) {
                    head.generation.same_value(self.replacement.generation);
                    super::ObjectId::same_digest(head.commit,self.replacement.commit);
                }
                if let Some(prior)=self.expected {
                    if root_transition::matches_root(a,e) {
                        head.generation.same_value(prior.generation);
                        super::ObjectId::same_digest(head.commit,prior.commit);
                    }
                }
            }
        }
        match root_transition::classify_overlap(caught,&self.owner,a,e,r) {
            root_transition::Overlap::Current => Some(OverlapCheck::Current),
            root_transition::Overlap::Conflict => Some(OverlapCheck::Conflict(actual)),
            root_transition::Overlap::HistoricalCandidate => {
                let bytes=journal_transition::encode(self.name,scheme,self.expected,self.replacement)?;
                Some(OverlapCheck::Historical(bytes,actual))
            },
        }
    }

    /// A historical root still requires its full owning closure to validate.
    /// Only a current transition can proceed to journal publication.
    pub(super) fn validate_replay<S:super::closure_walk::Source<super::ObjectId>>(self,
        source:&mut S,known:&BTreeSet<super::ObjectId>,superseded:bool)
        -> (out:ReplayValidation<Self,S::Error>)
        requires old(source).valid(), obeys_cmp::<super::ObjectId>(), obeys_cmp_concrete_eq::<super::ObjectId>(),
            vstd::std_specs::btree::btree_set_inv(known),
        ensures final(source).valid(),final(source).edges()==old(source).edges(),
            final(source).view_identity()==old(source).view_identity(),
            out matches Err(error) ==> super::closure_walk::rejected(*old(source),known@,self.binding().3.commit,error),
            out matches Ok((seen,publish)) ==> {
                let graph=old(source).edges();
                let id=self.binding().3.commit;
                &&& vstd::std_specs::btree::btree_set_inv(&seen)
                &&& (old(source).tracks_expansion() ==>
                    final(source).expanded() == old(source).expanded().union(seen@.difference(known@)))
                &&& publish==(if superseded {None} else {Some(self)})
                &&& old(source).commit(id)
                &&& super::closure_walk::closed(id,known@,graph,seen@)
                &&& forall|nodes:Set<super::ObjectId>| #[trigger] super::closure_walk::closed(id,known@,graph,nodes)
                    ==> seen@.subset_of(nodes)
                &&& super::closure_walk::certified(graph,known@) ==> super::closure_walk::certified(graph,known@.union(seen@))
            },
    {
        let seen=super::closure_walk::walk(source,known,self.replacement.commit)?;
        Ok((seen,if superseded {None} else {Some(self)}))
    }

    /// Retain validated objects even for historical roots. Only current roots
    /// join the ordered publication queue, and failed validation changes neither.
    pub(super) fn stage_replay<S:super::closure_walk::Source<super::ObjectId>>(
        self,source:&mut S,known:&mut BTreeSet<super::ObjectId>,
        superseded:bool,queue:&mut Vec<Self>,
    ) -> (out:Result<(),super::closure_walk::Failure<super::ObjectId,S::Error>>)
        requires old(source).valid(),obeys_cmp::<super::ObjectId>(),obeys_cmp_concrete_eq::<super::ObjectId>(),
            vstd::std_specs::btree::btree_set_inv(old(known)),
        ensures vstd::std_specs::btree::btree_set_inv(final(known)),final(source).edges()==old(source).edges(),final(source).valid(),
            match out {
                Err(error)=>final(known)@==old(known)@ && final(queue)@==old(queue)@ &&
                    super::closure_walk::rejected(*old(source),old(known)@,self.binding().3.commit,error),
                Ok(())=>{
                    let graph=old(source).edges();
                    let id=self.binding().3.commit;
                    &&& old(source).commit(id)
                    &&& final(queue)@==if superseded {old(queue)@} else {old(queue)@.push(self)}
                    &&& exists|visited:Set<super::ObjectId>| #[trigger] super::closure_walk::closed(id,old(known)@,graph,visited)
                        && final(known)@==old(known)@.union(visited) &&
                        forall|nodes:Set<super::ObjectId>| #[trigger] super::closure_walk::closed(id,old(known)@,graph,nodes)
                            ==> visited.subset_of(nodes)
                    &&& super::closure_walk::certified(graph,old(known)@) ==> super::closure_walk::certified(graph,final(known)@)
                },
            },
    {
        let (seen,publish)=self.validate_replay(source,known,superseded)?;
        let mut iter=seen.iter();
        let ghost all=iter.remaining();
        let ghost mut n=0int;
        loop
            invariant obeys_cmp::<super::ObjectId>(),obeys_cmp_concrete_eq::<super::ObjectId>(),
                0<=n<=seen.len(),all.len()==seen.len(),all.unref().to_set()==seen@,iter.remaining()==all.skip(n),
                vstd::std_specs::btree::btree_set_inv(known),
                known@==old(known)@.union(all.unref().take(n).to_set()),
            ensures vstd::std_specs::btree::btree_set_inv(known),known@==old(known)@.union(seen@),
            decreases seen.len()-n,
        {
            let Some(id)=iter.next() else {
                assert(n==all.len());
                assert(all.unref().take(n) =~= all.unref());
                assert(known@==old(known)@.union(seen@));
                break;
            };
            let ghost prior=known@;
            known.insert(*id);
            proof {
                assert(known@==prior.insert(*id));
                all.unref().take(n).lemma_push_to_set_commute(*id);
                assert(all.unref().take(n+1) =~= all.unref().take(n).push(*id));
                assert(all.unref().take(n+1).to_set() =~= all.unref().take(n).to_set().insert(*id));
                n=n+1;
                assert(iter.remaining() =~= all.skip(n));
            };
        }
        assert(known@ =~= old(known)@.union(seen@));
        if let Some(root)=publish {queue.push(root);}
        Ok(())
    }

    pub(super) fn fold(self,history:&mut BTreeMap<P,(RootState,u64)>,scheme:root_wire::Scheme)
        -> (out:Option<Decision<RootState,Vec<u8>>>)
        requires obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),btree_map_inv(old(history)),
        ensures btree_map_inv(final(history)), ({
            let (key,name,expected,replacement,offset)=self.binding();
            let prior=old(history)@;
            let actual=if prior.contains_key(key) {Some(prior[key].0)} else {None};
            let already=actual==Some(replacement);
            let applicable=!already && actual==expected;
            &&& out.is_none()==(applicable && name.len()>=u64::MAX)
            &&& final(history)@==if out matches Some(Decision::Applied(_)) {prior.insert(key,(replacement,offset))} else {prior}
            &&& match out {
                Some(Decision::AlreadyPublished)=>already,
                Some(Decision::Conflict(r))=>!already && !applicable && r==actual,
                Some(Decision::Applied(bytes))=>applicable && bytes@==journal_transition::wire(name,scheme,expected,replacement),
                None=>true,
            }
        }),
    {
        let owner=self.owner;
        let name=self.name;
        let expected=self.expected;
        let replacement=self.replacement;
        let offset=self.offset;
        let ghost actual=if history@.contains_key(owner) {Some(history@[owner].0)} else {None};
        let convert=|r:RootState| -> (v:Version) ensures root_transition::represents(v,r), {root_transition::version(r)};
        let encoder=|_:&P,e:Option<RootState>,r:RootState| -> (out:Result<Vec<u8>,()>)
            ensures out.is_ok()==(name.len()<u64::MAX),out matches Ok(b) ==> b@==journal_transition::wire(name@,scheme,e,r),
        {journal_transition::encode(name,scheme,e,r).ok_or(())};
        proof {
            assert forall|r:RootState,v:Version| #[trigger] convert.ensures((r,),v) implies v==version(convert,r) by {
                let w=version(convert,r);
                assert(convert.ensures((r,),w));
                assert(v.commit =~= w.commit);
            }
        }
        let result=fold(history,owner,expected,replacement,offset,convert,encoder).ok();
        proof {
            if let Some(a)=actual {
                let av=version(convert,a);
                let rv=version(convert,replacement);
                if root_transition::matches_root(Some(av),Some(rv)) {
                    a.generation.same_value(replacement.generation);
                    super::ObjectId::same_digest(a.commit,replacement.commit);
                }
                if let Some(e)=expected {
                    if root_transition::matches_root(Some(av),Some(version(convert,e))) {
                        a.generation.same_value(e.generation);
                        super::ObjectId::same_digest(a.commit,e.commit);
                    }
                }
            }
        }
        result
    }
}

pub(super) open spec fn version<R,F:Fn(R)->Version>(f:F,r:R) -> Version {
    choose|v:Version| f.ensures((r,),v)
}

pub(super) open spec fn optional_version<R,F:Fn(R)->Version>(f:F,r:Option<R>) -> Option<Version> {
    match r {Some(r) => Some(version(f,r)),None => None}
}

}
