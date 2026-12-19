//! Decode and apply the ordered moves in a recovered metadata payload.

#[cfg(not(verus_keep_ghost))]
use super::{metadata_wire, region_move};
#[cfg(all(verus_keep_ghost, not(target_family = "wasm")))]
use crate::hosted_volume_metadata_mutation::VolumeMetadataMutation;
#[cfg(verus_keep_ghost)]
use crate::hosted_volume_region_key::VolumeRegion;
#[cfg(not(verus_keep_ghost))]
use crate::volume::VolumeRegion;
#[cfg(verus_keep_ghost)]
use crate::{
    hosted_volume_metadata_wire as metadata_wire, hosted_volume_region_move as region_move,
};
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

pub(super) enum ReplayError {
    Decode(metadata_wire::TransactionReadError<metadata_wire::MetadataFieldError>),
    Apply(region_move::BatchError),
}

/// Use the full payload to recover the exact ordered namespace transitions.
pub(super) fn apply_payload<V>(
    regions:&mut BTreeMap<VolumeRegion,V>,bytes:&[u8],
) -> (out:Result<(),ReplayError>)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(regions)),
        out matches Err(ReplayError::Decode(_)) ==> final(regions)@==old(regions)@,
        out.is_ok() ==> exists|items:Vec<VolumeMetadataMutation>,ends:Seq<usize>,states:Seq<Map<VolumeRegion,V>>|
            #[trigger] metadata_wire::read_metadata.ensures((bytes,metadata_wire::MAX_METADATA_MUTATIONS),Ok(items))
            && #[trigger] metadata_wire::move_list(bytes@,items@,ends,&metadata_wire::decode_key,metadata_wire::construct_move)
            && ends.last()==bytes.len() && bytes.len()>=2
            && items.len()==vstd::bytes::spec_u16_from_le_bytes(bytes@.take(2))
            && #[trigger] region_move::batch_trace(items@,states,old(regions)@,region_move::metadata_move_step)
            && states.len()==items.len()+1 && states.last()==final(regions)@
            && region_move::metadata_trace(items@,states),
{
    let items=match metadata_wire::read_metadata(bytes,metadata_wire::MAX_METADATA_MUTATIONS) {
        Ok(items)=>items, Err(error)=>return Err(ReplayError::Decode(error)),
    };
    assert(metadata_wire::read_metadata.ensures((bytes,metadata_wire::MAX_METADATA_MUTATIONS),Ok(items)));
    match region_move::apply_metadata(regions,&items) {
        Ok(())=>Ok(()),
        Err(error)=>Err(ReplayError::Apply(error)),
    }
}

}
