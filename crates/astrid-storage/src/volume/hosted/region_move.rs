//! Namespace transition shared by standalone records and metadata transactions.
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

pub(super) enum MoveError { Destination, Source }

/// Move the source value exactly once after checking the destination policy.
pub(super) fn move_region<K:Ord,V>(
    regions:&mut BTreeMap<K,V>,source:&K,destination:K,replace:bool,
) -> (out:Result<(),MoveError>)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(regions)),
        match out {
            Ok(()) => old(regions)@.contains_key(*source)
                && old(regions)@.contains_key(destination)==replace
                && final(regions)@==old(regions)@.remove(*source)
                    .insert(destination,old(regions)@[*source]),
            Err(MoveError::Destination) => old(regions)@.contains_key(destination)!=replace
                && final(regions)@==old(regions)@,
            Err(MoveError::Source) => old(regions)@.contains_key(destination)==replace
                && !old(regions)@.contains_key(*source) && final(regions)@==old(regions)@,
        },
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    if regions.contains_key(&destination)!=replace {
        return Err(MoveError::Destination);
    }
    let Some(value)=regions.remove(source) else {
        assert(old(regions)@.remove(*source) =~= old(regions)@);
        return Err(MoveError::Source);
    };
    regions.insert(destination,value);
    Ok(())
}

}
