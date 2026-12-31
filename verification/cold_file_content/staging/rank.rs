//! Extend a finite owning-edge rank through an actual fresh immutable insertion.
use super::*;
verus! {
#[verifier::opaque]
pub(crate) open spec fn ranked_records(records:Map<ObjectId,crate::ObjectRecord>,rank:Map<ObjectId,nat>,bound:nat) -> bool {
    &&& records.dom()==rank.dom()
    &&& forall|id:ObjectId| rank.contains_key(id) ==> #[trigger] rank[id]<bound
    &&& crate::closure_walk::ranked(records.map_values(|row:crate::ObjectRecord|
        crate::closure_walk::children(row.contents().3)),Set::empty(),rank)
}

/// Put a freshly staged parent above all previously constructed owning children.
#[verifier::spinoff_prover]
pub(crate) proof fn insert(before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    id:ObjectId,row:crate::ObjectRecord,rank:Map<ObjectId,nat>,bound:nat) -> (next:Map<ObjectId,nat>)
    requires ranked_records(before,rank,bound),!before.contains_key(id),after==before.insert(id,row),
        crate::closure_walk::children(row.contents().3).subset_of(before.dom()),
    ensures ranked_records(after,next,bound+1),next==rank.insert(id,bound),
{
    reveal(ranked_records);
    let next=rank.insert(id,bound);
    let graph=after.map_values(|r:crate::ObjectRecord|crate::closure_walk::children(r.contents().3));
    assert forall|parent:ObjectId,child:ObjectId| next.contains_key(parent)
        && #[trigger] graph[parent].contains(child) implies next.contains_key(child) && next[child]<next[parent] by {
        if parent==id {
            assert(before.contains_key(child));
            assert(child!=id && rank.contains_key(child));
            assert(rank[child]<bound);
        } else {
            assert(before.contains_key(parent));
            assert(after[parent]==before[parent]);
            assert(rank.contains_key(parent));
            let old_graph=before.map_values(|r:crate::ObjectRecord|crate::closure_walk::children(r.contents().3));
            assert(old_graph[parent]==graph[parent]);
            assert(old_graph[parent].contains(child));
            assert(crate::closure_walk::ranked(old_graph,Set::empty(),rank));
            assert(rank.contains_key(child) && rank[child]<rank[parent]);
            assert(child!=id);
        }
    }
    next
}
}
