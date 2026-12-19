//! Concrete checkpoint leaf witness for marker recovery.
use super::*;

verus! {

/// Instantiate the page evidence for an actual decoded leaf and recover its
/// marker with the full walker, merger and store replay.
fn checkpoint_marker_decision(target:Id,kind:Marker) -> (out:Result<Admission,RecoveryError<()>>)
    requires vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        obeys_key_model::<Id>(),obeys_concrete_eq::<Id>(),
    ensures out matches Ok(decision) && !(decision is Allowed) && (kind is Revoked ==> decision is Revoked),
{
    let ns = kind.namespace().as_bytes();
    let text = marker_key::encode(&target);
    let address = crate::encoding::composite(ns,&text);
    let end = crate::encoding::prefix_end(ns,&[]);
    let read = |_:Page<u64,()>| -> (r:Result<Contents<u64,(),()>,()>)
        ensures r matches Ok(Contents::Leaf(rows)) && rows.len() == 1 && rows@[0].key@ == address@,
    {
        let key = crate::encoding::composite(ns,&text);
        Ok(Contents::Leaf(vec![crate::checkpoint_leaf::Entry {key,value:()}]))
    };
    let empty = |_:Page<u64,()>| -> (r:Result<Contents<u64,(),()>,()>)
        ensures r matches Ok(Contents::Leaf(rows)) && rows.len() == 0, {Ok(Contents::Leaf(Vec::new()))};
    let legacy = |_:&[u8]| -> (r:Result<Id,()>) ensures r == Ok(target), {Ok(target)};
    proof {
        let h = |_:Page<u64,()>| true;
        let start = ns@ + seq![0u8];
        assert(crate::encoding::matches_prefix(address@,start));
        assert(crate::encoding::range_contains(start,end@,address@));
        assert forall|p:Page<u64,()>,rows:Vec<crate::checkpoint_leaf::Entry<()>>| #[trigger] read.ensures((p,),Ok(Contents::Leaf(rows))) implies
            checkpoint::contains(rows@,rows@.len(),address@,start,end@) by {
            assert(rows@[0].key@ == address@);
        }
        assert(page_membership(read,h,ns@,text@));
        assert(marker_visible(Some(1u64),h,None,address@));
        assert(marker_in_snapshot(kind,target,Some(1u64),read,None));
    }
    match kind {
        Marker::Revoked => reopen_from_pages(Some(1u64),None,read,empty,None,None,target,true,legacy),
        Marker::Consumed => reopen_from_pages(None,Some(1u64),empty,read,None,None,target,true,legacy),
    }
}

}
