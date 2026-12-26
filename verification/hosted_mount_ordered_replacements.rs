use super::*;

verus! {

// Consume only the strictly increasing prefix of observations after the
// initial reservation. A stale or repeated sequence does not reach publish.
pub(crate) fn publish_ordered_mount_replacements(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64, floor: u64,
    admissions: &[(u64, u128, u64, bool)],
) -> (out: (usize, u64))
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= floor,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out.0 <= admissions.len(),
        out.1 == if out.0 == 0 { floor } else { admissions@[out.0 as int - 1].0 },
        out.0 > 0 ==> out.1 > floor,
        out.0 < admissions.len() ==> admissions@[out.0 as int].0 <= out.1,
{
    let mut index = 0;
    let mut frontier = floor;
    while index < admissions.len()
        invariant index <= admissions.len(), hash_map_inv(live), !live@.contains_key(retired),
            retired_sequence <= floor <= frontier,
            (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
                == retired_sequence as u128,
            frontier == if index == 0 { floor } else { admissions@[index as int - 1].0 },
            index > 0 ==> frontier > floor,
            forall|i: int| 0 <= i < admissions.len() ==>
                ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                    | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
        decreases admissions.len() - index,
    {
        let (sequence, issued, allocation, pending) = admissions[index];
        if sequence <= frontier { return (index, frontier); }
        publish_after_recovering_mount_sequence(
            live, retired, retired_sequence, frontier, sequence, issued, allocation, pending,
        );
        frontier = sequence;
        index += 1;
    }
    (index, frontier)
}

}
