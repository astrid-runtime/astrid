//! Select and remove a physical cache victim before releasing its memberships.

use super::{
    ObjectId, ObjectRecord,
    resident::{CachedObject, Partition},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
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
    id:ObjectId,entry:CachedObject<M>,record_bytes:u64,
) -> (out:u64)
    requires btree_map_inv(old(objects)),btree_set_inv(old(recency)),indexed(old(objects)@,old(recency)@),
        !old(objects)@.contains_key(id),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures btree_map_inv(final(objects)),btree_set_inv(final(recency)),indexed(final(objects)@,final(recency)@),
        final(objects)@ == old(objects)@.insert(id,entry),
        final(recency)@ == old(recency)@.insert((entry.last_access,id)),
        out == super::resident::saturating_bytes(record_bytes as int+entry.weight as int),
{
    let tick = entry.last_access;
    let weight = entry.weight;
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
    record_bytes.saturating_add(weight)
}

/// A hit rewrites only the resident's recency row and preserves the index.
pub(super) fn visit_indexed<P:Ord,M,V,F>(
    owner:&P,id:ObjectId,partitions:&mut BTreeMap<Arc<P>,Partition<V>>,
    objects:&mut BTreeMap<ObjectId,CachedObject<M>>,clock:&mut u64,
    recency:&mut BTreeSet<(u64,ObjectId)>,check:F,
) -> (out:Option<Arc<ObjectRecord>>)
    where F:FnOnce(&M),
    requires btree_map_inv(old(partitions)),btree_map_inv(old(objects)),btree_set_inv(old(recency)),
        indexed(old(objects)@,old(recency)@),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),obeys_cmp::<(u64,ObjectId)>(),
        obeys_cmp_concrete_eq::<(u64,ObjectId)>(),obeys_cmp::<Arc<P>>(),obeys_cmp::<&P>(),obeys_cmp_concrete_eq::<&P>(),
        obeys_cmp_concrete_eq::<P>(),vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<P>,P>(),
        forall|key:Arc<P>| #[trigger] old(partitions)@.contains_key(key) && *key == *owner ==>
            btree_map_inv(&old(partitions)@[key].entries) && btree_set_inv(&old(partitions)@[key].lru),
        old(objects)@.contains_key(id) && super::resident::member(old(partitions)@,*owner,id)
            ==> check.requires((&old(objects)@[id].principals,)),
    ensures btree_map_inv(final(partitions)),btree_map_inv(final(objects)),btree_set_inv(final(recency)),
        indexed(final(objects)@,final(recency)@),
        out == if old(objects)@.contains_key(id) && super::resident::member(old(partitions)@,*owner,id) {
            Some(old(objects)@[id].record)
        } else {None},
{
    let out = super::resident::visit(owner,id,partitions,objects,clock,recency,check);
    proof {
        if out.is_some() {
            let old_tick = old(objects)@[id].last_access;
            let tick = *clock;
            assert forall|row:(u64,ObjectId)| #[trigger] final(recency)@.contains(row) implies
                final(objects)@.contains_key(row.1) && final(objects)@[row.1].last_access == row.0 by {
                if row != (tick,id) {
                    assert(old(recency)@.contains(row));
                    assert(row.1 != id);
                }
            }
            assert forall|key:ObjectId| #[trigger] final(objects)@.contains_key(key) implies
                final(recency)@.contains((final(objects)@[key].last_access,key)) by {
                if key != id {
                    assert(old(objects)@.contains_key(key));
                    assert(old(recency)@.contains((old(objects)@[key].last_access,key)));
                    assert((old(objects)@[key].last_access,key) != (old_tick,id));
                }
            }
        }
    }
    out
}

/// Clear the physical rows and their recency index together.
pub(super) fn clear_indexed<M>(
    objects:&mut BTreeMap<ObjectId,CachedObject<M>>,
    recency:&mut BTreeSet<(u64,ObjectId)>,
)
    requires btree_map_inv(old(objects)),btree_set_inv(old(recency)),
    ensures btree_map_inv(final(objects)),btree_set_inv(final(recency)),
        final(objects)@.dom().is_empty(),final(recency)@.is_empty(),
        indexed(final(objects)@,final(recency)@),
{
    super::resident::clear(objects);
    recency.clear();
}

/// Debit the removed resident's record charge using the same saturation as budget reads.
pub(super) fn debit_record(before:u64,weight:u64) -> (out:u64)
    ensures out == super::resident::saturating_bytes(before as int-weight as int),
        out <= before,
{
    before.saturating_sub(weight)
}

pub(super) proof fn charge_does_not_grow(before:(u64,u64,u64),after:(u64,u64,u64))
    requires after.0 <= before.0,after.1 <= before.1,after.2 <= before.2,
    ensures super::resident::saturating_bytes(after.0 as int+after.1 as int+after.2 as int)
        <= super::resident::saturating_bytes(before.0 as int+before.1 as int+before.2 as int),
{
}

/// Remove a specific resident while preserving agreement for every survivor.
pub(super) fn remove_indexed<M>(
    objects:&mut BTreeMap<ObjectId,CachedObject<M>>,
    recency:&mut BTreeSet<(u64,ObjectId)>,id:ObjectId,
) -> (out:Option<CachedObject<M>>)
    requires btree_map_inv(old(objects)),btree_set_inv(old(recency)),indexed(old(objects)@,old(recency)@),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<(u64,ObjectId)>(),obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
    ensures btree_map_inv(final(objects)),btree_set_inv(final(recency)),indexed(final(objects)@,final(recency)@),
        out == old(objects)@.get(id),
        match out {
            Some(row) => final(objects)@ == old(objects)@.remove(id)
                && final(recency)@ == old(recency)@.remove((row.last_access,id))
                && final(recency)@.len() + 1 == old(recency)@.len(),
            None => final(objects)@ == old(objects)@ && final(recency)@ == old(recency)@,
        },
{
    let row = super::resident::remove_with_recency(objects,recency,id)?;
    proof {
        assert(old(recency)@.contains((row.last_access,id)));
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
    Some(row)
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
        assert(old(objects)@.contains_key(id));
    }
    let row = remove_indexed(objects,recency,id)?;
    Some((id,row))
}

}
