//! Resolve an object from the current transaction or its owner's engine reader.
use super::{ObjectId, ObjectRecord};
#[cfg(verus_keep_ghost)]
use crate::child_range;
#[cfg(not(verus_keep_ghost))]
use crate::content_dag::child_range;
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::btree::btree_map_inv,
};

verus! {
pub(super) fn shared(record:&ObjectRecord) -> (out:std::sync::Arc<ObjectRecord>)
    ensures out.same_contents(record),
{ std::sync::Arc::new(record.owned_record()) }

pub(super) enum Error<E> { Source(E), Missing(ObjectId) }

pub(super) fn load<P,T,E,C:FnOnce(&ObjectRecord)->T,L:FnOnce(&P,ObjectId)->Result<Option<T>,E>>(
    staged:&BTreeMap<ObjectId,ObjectRecord>,owner:&P,id:ObjectId,copy:C,engine:L) -> (out:Result<T,Error<E>>)
    requires btree_map_inv(staged),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        staged@.contains_key(id) ==> copy.requires((&staged@[id],)),engine.requires((owner,id)),
    ensures if staged@.contains_key(id) {
        out matches Ok(t) && copy.ensures((&staged@[id],),t)
    } else {
        match out {
            Ok(t) => engine.ensures((owner,id),Ok(Some(t))),
            Err(Error::Missing(k)) => k == id && engine.ensures((owner,id),Ok(None)),
            Err(Error::Source(e)) => engine.ensures((owner,id),Err(e)),
        }
    },
{
    if let Some(record) = staged.get(&id) {return Ok(copy(record));}
    match engine(owner,id) {
        Ok(Some(t)) => Ok(t),
        Ok(None) => Err(Error::Missing(id)),
        Err(e) => Err(Error::Source(e)),
    }
}

/// Use the same staging-first, owner-bound lookup at every requested position.
pub(super) fn load_shared_in_order<P,E,L>(
    staged:&BTreeMap<ObjectId,ObjectRecord>,owner:&P,ids:&[ObjectId],engine:L,
) -> (out:Result<Vec<Option<std::sync::Arc<ObjectRecord>>>,Error<E>>)
    where L:Fn(&P,ObjectId)->Result<Option<std::sync::Arc<ObjectRecord>>,E>+Copy,
    requires btree_map_inv(staged),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] engine.requires((owner,id)),
    ensures out matches Ok(rows) ==> rows.len() == ids.len()
        && forall|i:int| 0 <= i < ids.len() ==> ((#[trigger] rows@[i]) matches Some(record)
            && if staged@.contains_key(ids@[i]) { record.same_contents(&staged@[ids@[i]]) }
                else { engine.ensures((owner,ids@[i]),Ok(Some(record))) }),
{
    let read = |id:ObjectId| -> (out:Result<Option<std::sync::Arc<ObjectRecord>>,Error<E>>)
        ensures out matches Ok(row) ==> (row matches Some(record)
            && if staged@.contains_key(id) { record.same_contents(&staged@[id]) }
                else { engine.ensures((owner,id),Ok(Some(record))) }),
    { Ok(Some(load(staged,owner,id,shared,
        |p:&P,k:ObjectId| -> (row:Result<Option<std::sync::Arc<ObjectRecord>>,E>)
            requires engine.requires((p,k)),
            ensures engine.ensures((p,k),row),
        { engine(p,k) })?)) };
    let out = child_range::read_in_order(ids,read);
    proof {
        if let Ok(rows) = &out {
            assert forall|i:int| 0 <= i < ids.len() implies ((#[trigger] rows@[i]) matches Some(record)
                && if staged@.contains_key(ids@[i]) { record.same_contents(&staged@[ids@[i]]) }
                    else { engine.ensures((owner,ids@[i]),Ok(Some(record))) }) by {
                assert(read.ensures((ids@[i],),Ok(rows@[i])));
            }
        }
    }
    out
}

}
