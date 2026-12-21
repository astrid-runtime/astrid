//! Select and remove a physical cache victim before releasing its memberships.

use super::{ObjectId, resident::CachedObject};
use std::collections::{BTreeMap, BTreeSet};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    set::lemma_set_remove_len,
    std_specs::btree::{btree_map_inv, btree_set_inv},
};

verus! {

/// Every resident has exactly one recency row at its own tick.
pub(super) open spec fn indexed<M>(
    objects:Map<ObjectId,CachedObject<M>>,recency:Set<(u64,ObjectId)>,
) -> bool {
    &&& forall|row:(u64,ObjectId)| #[trigger] recency.contains(row) ==>
        objects.contains_key(row.1) && objects[row.1].last_access == row.0
    &&& forall|id:ObjectId| #[trigger] objects.contains_key(id) ==>
        recency.contains((objects[id].last_access,id))
}

pub(super) fn install_vacant<M>(
    objects:&mut BTreeMap<ObjectId,CachedObject<M>>,
    recency:&mut BTreeSet<(u64,ObjectId)>,
    id:ObjectId,entry:CachedObject<M>,
)
    requires btree_map_inv(old(objects)),btree_set_inv(old(recency)),indexed(old(objects)@,old(recency)@),
        !old(objects)@.contains_key(id),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures btree_map_inv(final(objects)),btree_set_inv(final(recency)),indexed(final(objects)@,final(recency)@),
        final(objects)@ == old(objects)@.insert(id,entry),
        final(recency)@ == old(recency)@.insert((entry.last_access,id)),
{
    let tick = entry.last_access;
    super::resident::install(objects,id,entry.record,entry.weight,tick,entry.principals);
    recency.insert((tick,id));
    assert forall|key:(u64,ObjectId)| #[trigger] final(recency)@.contains(key) implies
        final(objects)@.contains_key(key.1) && final(objects)@[key.1].last_access == key.0 by {
        if key != (tick,id) {
            assert(old(recency)@.contains(key));
            assert(key.1 != id);
        }
    }
    assert forall|key:ObjectId| #[trigger] final(objects)@.contains_key(key) implies
        final(recency)@.contains((final(objects)@[key].last_access,key)) by {
        if key != id {
            assert(old(objects)@.contains_key(key));
        }
    };
}

pub(super) fn take_victim<M>(
    objects:&mut BTreeMap<ObjectId,CachedObject<M>>,
    recency:&mut BTreeSet<(u64,ObjectId)>,
) -> (out:Option<(ObjectId,CachedObject<M>)>)
    requires btree_map_inv(old(objects)),btree_set_inv(old(recency)),indexed(old(objects)@,old(recency)@),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures btree_map_inv(final(objects)),btree_set_inv(final(recency)),indexed(final(objects)@,final(recency)@),
        match out {
            Some((id,row)) => old(objects)@.get(id) == Some(row)
                && final(objects)@ == old(objects)@.remove(id)
                && final(recency)@ == old(recency)@.remove((row.last_access,id))
                && final(recency)@.len() + 1 == old(recency)@.len(),
            None => old(recency)@.is_empty() && old(objects)@.dom().is_empty() && final(recency)@ == old(recency)@
                && final(objects)@ == old(objects)@,
        },
{
    let Some(id) = super::resident::unprotected_victim(recency,None) else {
        assert(old(recency)@ =~= Set::<(u64,ObjectId)>::empty());
        assert forall|key:ObjectId| !#[trigger] old(objects)@.contains_key(key) by {
            if old(objects)@.contains_key(key) {
                assert(old(recency)@.contains((old(objects)@[key].last_access,key)));
            }
        }
        assert(old(objects)@.dom() =~= Set::<ObjectId>::empty());
        return None;
    };
    proof {
        let tick = choose|tick:u64| #[trigger] old(recency)@.contains((tick,id));
        assert(old(recency)@.contains((old(objects)@[id].last_access,id)));
    }
    let row = super::resident::remove_with_recency(objects,recency,id)?;
    proof {
        lemma_set_remove_len(old(recency)@,(row.last_access,id));
        assert forall|key:(u64,ObjectId)| #[trigger] final(recency)@.contains(key) implies
            final(objects)@.contains_key(key.1) && final(objects)@[key.1].last_access == key.0 by {
            assert(old(recency)@.contains(key));
            assert(key.1 != id);
        }
        assert forall|key:ObjectId| #[trigger] final(objects)@.contains_key(key) implies
            final(recency)@.contains((final(objects)@[key].last_access,key)) by {
            assert(old(objects)@.contains_key(key));
            assert(key != id);
        }
    }
    Some((id,row))
}

}
