//! Checked creation of an empty region during container replay.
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

}
