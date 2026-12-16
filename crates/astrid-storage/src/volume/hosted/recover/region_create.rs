//! Checked region updates during container replay.
use crate::storage_fields::{self, ReadError};
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

/// Reject a duplicate Create without changing the recovered region map.
pub(super) fn create_recovered_region<K:Ord,V>(
    regions:&mut BTreeMap<K,V>,name:K,empty:V,
) -> (created:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures created==!old(regions)@.contains_key(name),
        final(regions)@==if created { old(regions)@.insert(name,empty) } else {old(regions)@},
        vstd::std_specs::btree::btree_map_inv(final(regions)),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    if regions.contains_key(&name) { return false; }
    regions.insert(name,empty);
    true
}

/// A replayed Write extends a region to the checked end of its exact range.
pub(super) fn recovered_write_bounds(
    old_length:u64,offset:u64,width:u64,
) -> (bounds:Option<(u64,u64)>)
    ensures match bounds {
        Some((end,length))=>end as int==offset as int+width
            && length==if old_length>end {old_length} else {end},
        None=>offset as int+width>u64::MAX,
    },
{
    let end=offset.checked_add(width)?;
    Some((end,old_length.max(end)))
}

/// The update is given the decoded logical and physical offsets, checked
/// range end, and resulting logical length as a single operation.
pub(super) fn apply_recovered_write<E,F,O>(
    old_length:u64,start:u64,width:u64,physical:u64,overflow:O,install:F,
) -> (out:Result<(),E>)
    where F:FnOnce(u64,u64,u64,u64)->Result<(),E>, O:FnOnce()->E,
    requires overflow.requires(()), forall|end:u64,length:u64|
        end as int==start as int+width && length==if old_length>end {old_length} else {end}
        ==> #[trigger] install.requires((start,end,physical,length)),
    ensures if start as int+width>u64::MAX {out matches Err(error) && overflow.ensures((),error)} else {
        let end=(start as int+width) as u64;
        let length=if old_length>end {old_length} else {end};
        install.ensures((start,end,physical,length),out)
    },
{
    let (end,length)=recovered_write_bounds(old_length,start,width).ok_or_else(overflow)?;
    install(start,end,physical,length)
}

/// Lend only the region named in the decoded record.
pub(super) fn select_recovered_region<'a,K:Ord,V>(
    regions:&'a mut BTreeMap<K,V>,name:&K,
) -> (selected:Option<&'a mut V>)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures
        match selected {
            None => !old(regions)@.contains_key(*name) && final(regions)@==old(regions)@,
            Some(region) => old(regions)@.contains_key(*name)
                && *region==old(regions)@[*name]
                && final(regions)@==old(regions)@.insert(*name,*final(region)),
        },
        vstd::std_specs::btree::btree_map_inv(final(regions)),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    regions.get_mut(name)
}

/// A replayed Remove deletes exactly the recorded region and preserves every other region.
pub(super) fn remove_recovered_region<K:Ord,V>(
    regions:&mut BTreeMap<K,V>,name:&K,
) -> (removed:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures removed==old(regions)@.contains_key(*name),
        final(regions)@==old(regions)@.remove(*name),
        vstd::std_specs::btree::btree_map_inv(final(regions)),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    regions.remove(name).is_some()
}

/// Check that a decoded extent fits both its logical region and the backing
/// image before the snapshot decoder installs it.
pub(super) fn snapshot_extent_valid(
    start:u64,end:u64,previous_end:u64,length:u64,physical:u64,physical_limit:u64,
) -> (valid:bool)
    ensures valid == (previous_end<=start && start<end && end<=length
        && physical as int + (end as int - start) <= physical_limit),
{
    if start>=end || start<previous_end || end>length {
        return false;
    }
    match physical.checked_add(end.saturating_sub(start)) {
        Some(physical_end) => physical_end<=physical_limit,
        None => false,
    }
}

pub(super) enum SnapshotExtentError {
    Read(ReadError),
    Invalid,
}

/// Decode and validate one complete on-disk extent tuple.
#[expect(clippy::redundant_closure, reason = "Verus requires an explicit closure for enum constructors")]
pub(super) fn read_snapshot_extent(
    bytes:&[u8], cursor:&mut usize, previous_end:u64,length:u64,physical_limit:u64,
) -> (out:Result<(u64,u64,u64),SnapshotExtentError>)
    ensures ({
        let offset=*old(cursor) as int;
        let start=vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(offset,offset+8));
        let end=vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(offset+8,offset+16));
        let physical=vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(offset+16,offset+24));
        &&& out.is_ok() == (offset+24<=bytes.len()
            && previous_end<=start && start<end && end<=length
            && physical as int + (end as int-start)<=physical_limit)
        &&& out matches Ok(row) ==> row==(start,end,physical)
            && *final(cursor) as int==offset+24
    }),
{
    let start=u64::from_le_bytes(storage_fields::fixed::<8>(bytes,cursor)
        .map_err(|error| SnapshotExtentError::Read(error))?);
    let end=u64::from_le_bytes(storage_fields::fixed::<8>(bytes,cursor)
        .map_err(|error| SnapshotExtentError::Read(error))?);
    let physical=u64::from_le_bytes(storage_fields::fixed::<8>(bytes,cursor)
        .map_err(|error| SnapshotExtentError::Read(error))?);
    if !snapshot_extent_valid(start,end,previous_end,length,physical,physical_limit) {
        return Err(SnapshotExtentError::Invalid);
    }
    Ok((start,end,physical))
}

}
