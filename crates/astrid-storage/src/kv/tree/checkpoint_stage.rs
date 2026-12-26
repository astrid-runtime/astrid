//! Bind a transaction-local checkpoint page to its staged object and decoded handle.
use super::{
    ObjectFormatVersion, ObjectId, ObjectRecord, checkpoint_cache::Cache,
    checkpoint_descent::Loaded, checkpoint_record,
};
#[cfg(not(verus_keep_ghost))]
use crate::engine::transaction_records;
#[cfg(verus_keep_ghost)]
use crate::transaction_records;
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    laws_eq::obeys_concrete_eq,
    std_specs::btree::btree_map_inv,
};

verus! {

pub(super) enum Error<E> { Collision(ObjectId), Decode(ObjectId, checkpoint_record::ReadError<E>) }

/// Stage the record under the ID computed over those same contents,
/// then admit the original record under that ID.
pub(super) fn stage_page<P, E, Identify, Validate>(
    staged: &mut BTreeMap<ObjectId, ObjectRecord>, cache: &mut Cache<P>,
    record: &ObjectRecord, version: ObjectFormatVersion, identify: Identify, validate: Validate,
) -> (out: Result<Loaded, Error<E>>)
    where Identify: FnOnce(&ObjectRecord) -> ObjectId,
        Validate: Fn(ObjectId, &[u8]) -> Result<(), E> + Copy,
    requires btree_map_inv(old(staged)), old(cache).valid(),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_concrete_eq::<ObjectRecord>(),
        forall|r: &ObjectRecord| r.same_contents(record) ==> #[trigger] identify.requires((r,)),
        forall|id: ObjectId, key: &[u8]| #[trigger] validate.requires((id, key)),
    ensures btree_map_inv(final(staged)), final(cache).valid(), final(cache).owner() == old(cache).owner(),
        out matches Ok(handle) ==> final(staged)@.contains_key(handle.object)
            && final(staged)@[handle.object].same_contents(record)
            && identify.ensures((&final(staged)@[handle.object],), handle.object)
            && final(cache).contents().contains_key(handle.object)
            && super::checkpoint_cache::image(final(cache).contents()[handle.object])
                == super::checkpoint_cache::image(handle),
        out matches Err(Error::Collision(id)) ==> final(staged)@ == old(staged)@
            && final(cache).contents() == old(cache).contents()
            && old(staged)@.contains_key(id),
        out matches Err(Error::Decode(id, _)) ==> final(staged)@.contains_key(id)
            && final(staged)@[id].same_contents(record)
            && final(cache).contents() == old(cache).contents(),
{
    let copy = record.owned_record();
    let id = match transaction_records::stage(staged, copy, identify) {
        Ok(id) => id,
        Err(id) => return Err(Error::Collision(id)),
    };
    match cache.admit(id, record, version, |key| validate(id, key)) {
        Ok(handle) => Ok(handle),
        Err(error) => Err(Error::Decode(id, error)),
    }
}

}
