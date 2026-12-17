//! Checked extent-map and region-field updates.
use super::{ReadExtent, RegionState, install_overlay, truncate_base, truncate_selected};
#[cfg(verus_keep_ghost)]
use super::{recovered_overlay, truncated_prefix};
use vstd::prelude::*;

verus! {

/// Apply the selected overwrite and its checked resulting length together.
pub(in super::super) fn install_recovered_overlay<Page>(
    state:&mut RegionState<Page>,selected:&[ReadExtent],write:ReadExtent,length:u64,
)
    requires vstd::std_specs::btree::btree_map_inv(&old(state).extents),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        write.start<write.stop,
        length==if old(state).length>write.stop {old(state).length} else {write.stop},
        forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<write.stop
            && write.start<selected@[i].stop,
    ensures vstd::std_specs::btree::btree_map_inv(&final(state).extents),
        recovered_overlay(*old(state),*final(state),selected@,write,length),
{
    install_overlay(&mut state.extents,selected,write);
    state.length=length;
}

pub(in super::super) open spec fn recovered_truncate<Page>(
    before:RegionState<Page>,after:RegionState<Page>,selected:Seq<ReadExtent>,length:u64,
) -> bool {
    &&& after.extents@==truncated_prefix(before.extents@,selected,selected.len() as nat,length)
    &&& after.root==before.root && after.length==length
    &&& after.base_limit==if before.base_limit<length {before.base_limit} else {length}
}

/// Update the selected extents and cap visibility at the new logical length.
pub(in super::super) fn install_truncate<Page>(
    state:&mut RegionState<Page>,selected:&[ReadExtent],length:u64,
)
    requires vstd::std_specs::btree::btree_map_inv(&old(state).extents),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<selected@[i].stop,
    ensures vstd::std_specs::btree::btree_map_inv(&final(state).extents),
        recovered_truncate(*old(state),*final(state),selected@,length),
{
    truncate_selected(&mut state.extents,selected,length);
    state.base_limit=truncate_base(state.base_limit,length);
    state.length=length;
}

}
