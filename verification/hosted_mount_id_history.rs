//! Trace the retired-ID exclusion through mount reservations and publication.
use std::collections::HashMap;
use vstd::prelude::*;
use vstd::std_specs::hash::hash_map_inv;

verus! {

broadcast use vstd::std_specs::hash::group_hash_axioms;

use crate::mount_watermark_codec::decoded_mount_watermark;

/// Publish only an ID backed by a successful full-row reservation. For the
/// old namespace, recovery bounds the retired sequence. A fresh namespace
/// excludes that ID independently of its starting sequence.
fn reserve_and_publish_after_recovery<E, Commit>(
    live: &mut HashMap<u128, u64>, retired: u128, retired_namespace: u64, retired_sequence: u64,
    namespace: u64, sequence: u64, allocation: u64, pending: bool,
    checked_registry: Result<(), E>, exhausted: E, commit: Commit,
) -> (out: Result<Option<u128>, E>)
    where Commit: FnOnce(Vec<u8>, Vec<u8>) -> Result<bool, E>,
    requires
        hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        namespace < (1u64 << 58),
        (retired >> 76) & 0xf == 8 && namespace == retired_namespace ==> retired_sequence <= sequence,
        (((retired >> 80) << 10) | ((retired >> 66) & 0x3ff)) == retired_namespace as u128,
        ((retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)) == retired_sequence as u128,
        forall|expected: Vec<u8>, replacement: Vec<u8>|
            decoded_mount_watermark(expected@) == Some((namespace, sequence))
            && decoded_mount_watermark(replacement@) == Some((namespace, (sequence + 1) as u64))
            ==> #[trigger] commit.requires((expected, replacement)),
    ensures
        hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        checked_registry matches Err(error) ==> out == Err(error),
        match out {
            Ok(Some(id)) => id != retired && final(live)@ == old(live)@.insert(id, allocation)
                && (exists|expected: Vec<u8>, replacement: Vec<u8>|
                    #[trigger] commit.ensures((expected, replacement), Ok(true))
                    && decoded_mount_watermark(expected@) == Some((namespace, sequence))
                    && decoded_mount_watermark(replacement@) == Some((namespace, (sequence + 1) as u64))),
            _ => final(live)@ == old(live)@,
        },
{
    checked_registry?;
    let reserved = crate::hosted_mount_generation::reserve_from_native_watermark_rows(
        namespace, sequence, exhausted, commit,
    )?;
    let Some(issued) = reserved else { return Ok(None); };
    assert(issued != retired) by {
        if issued == retired {
            assert(namespace == retired_namespace);
            assert(retired_sequence <= sequence);
            assert(retired_sequence as u128 == (sequence + 1) as u128);
        }
    }
    if publish_mount_without_reviving_retired_id(live, retired, issued, allocation, pending) {
        Ok(Some(issued))
    } else {
        Ok(None)
    }
}

// ID issuance supplies inequality with the retired full-width UUID.
fn publish_mount_without_reviving_retired_id(
    live: &mut HashMap<u128, u64>, retired: u128, issued: u128,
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
        |key: &u128| -> (present: bool)
            requires *key == issued,
            ensures present == live@.contains_key(issued),
        { live.contains_key(key) },
    );
    if available {
        let _ = live.insert(issued, allocation);
    }
    available
}

// Each successful post-restart reservation is beyond the recovered watermark.
// Publication can skip a candidate without reviving a retired identifier.
pub(super) fn publish_mount_history_without_reviving_retired_id(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)],
)
    requires
        hash_map_inv(old(live)),
        !old(live)@.contains_key(retired),
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
{
    let mut i = 0usize;
    while i < admissions.len()
        invariant
            i <= admissions.len(), hash_map_inv(live), !live@.contains_key(retired),
            retired_sequence <= recovered,
            (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
                == retired_sequence as u128,
            forall|index: int| 0 <= index < admissions.len() ==>
                recovered < admissions@[index].0
                && ((admissions@[index].1 & 0x3fff_ffff_ffff_ffff)
                    | (((admissions@[index].1 >> 64) & 3) << 62)) == admissions@[index].0 as u128,
        decreases admissions.len() - i,
    {
        let (next, issued, allocation, pending) = admissions[i];
        publish_after_recovering_mount_sequence(
            live, retired, retired_sequence, recovered, next, issued, allocation, pending,
        );
        i += 1;
    }
}

// A recovered allocator advances past the retired sequence on every
// successful issue. Keep the full UUID when intersecting with the live map.
fn publish_after_recovering_mount_sequence(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64,
    recovered: u64, next: u64, issued: u128, allocation: u64, pending: bool,
) -> (published: bool)
    requires
        hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= recovered, recovered < next,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
        (issued & 0x3fff_ffff_ffff_ffff) | (((issued >> 64) & 3) << 62)
            == next as u128,
    ensures
        hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        published ==> issued != retired && final(live)@.contains_key(issued),
{
    assert(issued != retired);
    publish_mount_without_reviving_retired_id(live, retired, issued, allocation, pending)
}

}
