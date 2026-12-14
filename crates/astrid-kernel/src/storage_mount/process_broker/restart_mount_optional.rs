//! Check the shared propagation evidence in Linux mountinfo optional fields.
#[cfg(not(verus_keep_ghost))]
use super::restart_identity::record_bytes_equal;
#[cfg(verus_keep_ghost)]
use super::restart_mount_number::decimal;
use super::restart_mount_number::parse_mount_number;
#[cfg(verus_keep_ghost)]
use crate::process_restart_identity::record_bytes_equal;
use vstd::prelude::*;

verus! {

pub(super) closed spec fn shared_prefix_at(bytes: Seq<u8>, lo: int, hi: int) -> bool {
    0 <= lo <= hi <= bytes.len() && lo + 7 <= hi
        && bytes.subrange(lo, lo + 7) == seq![115u8,104u8,97u8,114u8,101u8,100u8,58u8]
}

/// Classify only the exact optional field selected by the caller.
pub(super) fn shared_field(bytes: &[u8], lo: usize, hi: usize) -> (out: Option<bool>)
    requires lo <= hi <= bytes.len(),
    ensures match out {
        Some(shared) => lo < hi
            && shared == shared_prefix_at(bytes@, lo as int, hi as int)
            && (shared ==> match decimal(bytes@.subrange(lo as int + 7, hi as int)) {
                Some(value) => 0 < value <= u64::MAX,
                None => false,
            }),
        None => lo == hi || (
            shared_prefix_at(bytes@, lo as int, hi as int)
            && match decimal(bytes@.subrange(lo as int + 7, hi as int)) {
                Some(value) => value == 0 || value > u64::MAX,
                None => true,
            }
        ),
    },
{
    reveal(shared_prefix_at);
    if lo == hi {
        return None;
    }
    if hi.saturating_sub(lo) < 7 {
        return Some(false);
    }
    let start = lo.saturating_add(7);
    // The preceding length check makes these offsets interior to the field.
    let prefix = [
        bytes[lo],
        bytes[lo.saturating_add(1)],
        bytes[lo.saturating_add(2)],
        bytes[lo.saturating_add(3)],
        bytes[lo.saturating_add(4)],
        bytes[lo.saturating_add(5)],
        bytes[lo.saturating_add(6)],
    ];
    assert(prefix@ =~= bytes@.subrange(lo as int, start as int));
    let expected = [b's', b'h', b'a', b'r', b'e', b'd', b':'];
    assert(expected@ =~= seq![115u8,104u8,97u8,114u8,101u8,100u8,58u8]);
    if !record_bytes_equal(&prefix, &expected) {
        return Some(false);
    }
    if parse_mount_number(bytes, start, hi).is_some() {
        Some(true)
    } else {
        None
    }
}

}
