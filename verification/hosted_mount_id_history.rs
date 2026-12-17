//! Trace the retired-ID exclusion through mount reservations and publication.
use std::collections::HashMap;
use vstd::prelude::*;
use vstd::std_specs::hash::hash_map_inv;

verus! {

broadcast use vstd::std_specs::hash::group_hash_axioms;

// An issued ID is sampled outside this theorem. Native UUID freshness
// must supply the inequality with the retired ID at each reservation.
fn publish_mount_without_reviving_retired_id(
    live: &mut HashMap<u64, u64>, retired: u64, issued: u64,
    allocation: u64, pending: bool,
) -> (published: bool)
    requires
        hash_map_inv(old(live)),
        !old(live)@.contains_key(retired),
        issued != retired,
    ensures
        hash_map_inv(final(live)),
        !final(live)@.contains_key(retired),
        published == (!pending && !old(live)@.contains_key(issued)),
        final(live)@ == if published {
            old(live)@.insert(issued, allocation)
        } else { old(live)@ },
{
    let available = crate::mount_reservation::mount_id_available(
        &issued, pending,
        |key: &u64| -> (present: bool)
            requires *key == issued,
            ensures present == live@.contains_key(issued),
        { live.contains_key(key) },
    );
    if available {
        let _ = live.insert(issued, allocation);
    }
    available
}

// Repeated unrelated publications preserve the missing row that the
// recovered registry's sync lookup uses. Holds through skipped issues.
fn publish_mount_history_without_reviving_retired_id(
    live: &mut HashMap<u64, u64>, retired: u64, admissions: &[(u64, u64, bool)],
)
    requires
        hash_map_inv(old(live)),
        !old(live)@.contains_key(retired),
        forall|i: int| 0 <= i < admissions.len() ==> admissions@[i].0 != retired,
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
{
    let mut i = 0usize;
    while i < admissions.len()
        invariant
            i <= admissions.len(), hash_map_inv(live), !live@.contains_key(retired),
            forall|index: int| 0 <= index < admissions.len()
                ==> admissions@[index].0 != retired,
        decreases admissions.len() - i,
    {
        let (id, allocation, pending) = admissions[i];
        publish_mount_without_reviving_retired_id(live, retired, id, allocation, pending);
        i += 1;
    }
}

}
