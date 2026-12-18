//! Apply the queued root transitions in submission order before appending their journal records.
use super::{BoundJournal, Decision, RootState, root_wire};
#[cfg(verus_keep_ghost)]
use super::{btree_map_inv, journal_transition, obeys_cmp, obeys_cmp_concrete_eq};
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {

pub(in super::super) enum BatchError {
    Encoding,
    Conflict { expected:Option<RootState>,actual:Option<RootState> },
}

#[cfg(verus_keep_ghost)]
pub(in super::super) ghost struct Prefix<P> {
    pub history:Map<P,(RootState,u64)>,
    pub journals:Seq<Seq<u8>>,
    pub error:Option<BatchError>,
}

/// The first rejected transition freezes the prefix. Later descriptors can
/// neither update the history nor contribute bytes to this batch.
pub(in super::super) open spec fn prefix<P:Ord>(initial:Map<P,(RootState,u64)>,
    rows:Seq<BoundJournal<'_,P>>,n:nat,scheme:root_wire::Scheme) -> Prefix<P>
    decreases n,
{
    if n==0 {Prefix{history:initial,journals:Seq::empty(),error:None}} else {
        let previous=prefix(initial,rows,(n-1) as nat,scheme);
        let (owner,name,expected,replacement,offset)=rows[n-1].binding();
        let actual=if previous.history.contains_key(owner) {Some(previous.history[owner].0)} else {None};
        if previous.error.is_some() || actual==Some(replacement) {previous}
        else if actual!=expected {Prefix{error:Some(BatchError::Conflict{expected,actual}),..previous}}
        else if name.len()>=u64::MAX {Prefix{error:Some(BatchError::Encoding),..previous}}
        else {Prefix{history:previous.history.insert(owner,(replacement,offset)),
            journals:previous.journals.push(journal_transition::wire(name,scheme,expected,replacement)),error:None}}
    }
}

/// The selected owner keeps its acknowledged watermark across the
/// successfully folded WAL prefix if each accepted replacement preserves it.
pub(in super::super) proof fn preserves_owner_watermark<P:Ord>(
    initial:Map<P,(RootState,u64)>, rows:Seq<BoundJournal<'_,P>>, n:nat,
    scheme:root_wire::Scheme, owner:P, values:Map<RootState,Seq<u8>>,
    namespace:u64, minimum:u64,
)
    requires
        n<=rows.len(),
        initial.contains_key(owner),values.contains_key(initial[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[initial[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum,
        forall|i:int| 0<=i<n && (#[trigger] rows[i].binding()).0==owner ==>
            values.contains_key(rows[i].binding().3)
            && (crate::mount_watermark_codec::decoded_mount_watermark(values[rows[i].binding().3])
                matches Some((ns,sequence)) && ns==namespace && sequence>=minimum),
    ensures ({
        let final_history=prefix(initial,rows,n,scheme).history;
        &&& final_history.contains_key(owner)
        &&& values.contains_key(final_history[owner].0)
        &&& crate::mount_watermark_codec::decoded_mount_watermark(values[final_history[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum
    }),
    decreases n,
{
    if n>0 {
        let prior=(n-1) as nat;
        preserves_owner_watermark(initial,rows,prior,scheme,owner,values,namespace,minimum);
        let before=prefix(initial,rows,prior,scheme);
        let after=prefix(initial,rows,n,scheme);
        let (changed,_,_,replacement,_)=rows[prior as int].binding();
        if before.history[owner]!=after.history[owner] {
            assert(changed==owner);
            assert(after.history[owner].0==replacement);
            assert(values.contains_key(replacement));
        }
    }
}

proof fn frozen<P:Ord>(initial:Map<P,(RootState,u64)>,rows:Seq<BoundJournal<'_,P>>,
    failed:nat,end:nat,scheme:root_wire::Scheme)
    requires failed<=end<=rows.len(),prefix(initial,rows,failed,scheme).error.is_some(),
    ensures prefix(initial,rows,failed,scheme)==prefix(initial,rows,end,scheme),
    decreases end-failed,
{
    if end>failed {frozen(initial,rows,failed,(end-1) as nat,scheme);}
}

pub(in super::super) fn fold_batch<P:Ord>(history:&mut BTreeMap<P,(RootState,u64)>,
    rows:Vec<BoundJournal<'_,P>>,scheme:root_wire::Scheme) -> (out:Result<Vec<Vec<u8>>,BatchError>)
    requires obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),btree_map_inv(old(history)),
    ensures btree_map_inv(final(history)), ({
        let end=prefix(old(history)@,rows@,rows.len() as nat,scheme);
        &&& final(history)@==end.history
        &&& match out {
            Ok(journals)=>end.error.is_none() && journals@.map_values(|v:Vec<u8>| v@)==end.journals,
            Err(error)=>end.error==Some(error),
        }
    }),
{
    let mut journals=Vec::new();
    let mut iter=rows.into_iter();
    let ghost mut i:nat=0;
    loop
        invariant i<=rows.len(),iter.remaining()==rows@.skip(i as int),
            btree_map_inv(history),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
            history@==prefix(old(history)@,rows@,i,scheme).history,
            journals@.map_values(|v:Vec<u8>| v@)==prefix(old(history)@,rows@,i,scheme).journals,
            prefix(old(history)@,rows@,i,scheme).error.is_none(),
        decreases rows.len()-i,
    {
        let Some(root)=iter.next() else {assert(i==rows.len());return Ok(journals);};
        assert(root==rows@[i as int]);
        let expected=root.expected();
        let decision=root.fold(history,scheme);
        let result=match decision {
            None=>Err(BatchError::Encoding),
            Some(Decision::Conflict(actual))=>Err(BatchError::Conflict{expected,actual}),
            Some(Decision::AlreadyPublished)=>Ok(()),
            Some(Decision::Applied(bytes))=>{journals.push(bytes);Ok(())},
        };
        proof {
            i=i+1;
            assert(iter.remaining() =~= rows@.skip(i as int));
        }
        if let Err(error)=result {
            proof {
                assert(prefix(old(history)@,rows@,i,scheme).error==Some(error));
                frozen(old(history)@,rows@,i,rows.len() as nat,scheme);
            }
            return Err(error);
        }
    }
}

}
