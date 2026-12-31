#![allow(
    clippy::byte_char_slices,
    reason = "retain the explicit Verus byte-array proof terms"
)]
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

pub(super) open spec fn field_at(bytes: Seq<u8>, lo: int, hi: int) -> bool {
    &&& 0 <= lo <= hi <= bytes.len()
    &&& lo == 0 || bytes[lo - 1] == b' '
    &&& hi == bytes.len() || bytes[hi] == b' '
    &&& forall|i: int| lo <= i < hi ==> #[trigger] bytes[i] != b' '
}

pub(super) open spec fn valid_field(bytes: Seq<u8>, lo: int, hi: int) -> bool {
    lo < hi && (shared_prefix_at(bytes, lo, hi) ==> match decimal(bytes.subrange(lo + 7, hi)) {
        Some(group) => 0 < group <= u64::MAX,
        None => false,
    })
}

pub(super) open spec fn shared_fields(bytes: Seq<u8>, lo: int, hi: int) -> bool {
    field_at(bytes, lo, hi) && shared_prefix_at(bytes, lo, hi)
}

pub(super) open spec fn optional_evidence(bytes: Seq<u8>, shared: bool) -> bool {
    &&& forall|lo: int, hi: int| #[trigger] field_at(bytes, lo, hi) ==> valid_field(bytes, lo, hi)
    &&& shared == (exists|lo: int, hi: int| #[trigger] shared_fields(bytes, lo, hi))
    &&& forall|lo: int, hi: int, other_lo: int, other_hi: int|
        #[trigger] shared_fields(bytes, lo, hi) && #[trigger] shared_fields(bytes, other_lo, other_hi)
            ==> lo == other_lo && hi == other_hi
}

pub(super) open spec fn invalid_optional_evidence(bytes: Seq<u8>) -> bool {
    ||| exists|lo: int, hi: int| #[trigger] field_at(bytes, lo, hi) && !valid_field(bytes, lo, hi)
    ||| exists|lo: int, hi: int, other_lo: int, other_hi: int|
        #[trigger] shared_fields(bytes, lo, hi) && #[trigger] shared_fields(bytes, other_lo, other_hi)
            && lo != other_lo
}

/// Visit every space-delimited field and accept at most one shared group.
pub(super) fn scan_optional_fields(bytes: &[u8]) -> (out: Option<bool>)
    ensures match out {
        Some(shared) => optional_evidence(bytes@, shared),
        None => invalid_optional_evidence(bytes@),
    },
{
    let mut start = 0usize;
    let mut shared = false;
    let ghost mut hit: (int, int) = (0, 0);
    loop
        invariant
            start <= bytes.len(),
            start == 0 || bytes@[start as int - 1] == b' ',
            shared ==> shared_fields(bytes@, hit.0, hit.1) && hit.1 < start,
            forall|lo: int, hi: int| #[trigger] field_at(bytes@, lo, hi) && hi < start
                ==> valid_field(bytes@, lo, hi),
            forall|lo: int, hi: int| #[trigger] shared_fields(bytes@, lo, hi) && hi < start
                ==> shared && (lo, hi) == hit,
        decreases (bytes.len() - start) as int,
    {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b' '
            invariant start <= end <= bytes.len(),
                forall|i: int| start <= i < end ==> #[trigger] bytes@[i] != b' ',
            decreases (bytes.len() - end) as int,
        {
            end = end.saturating_add(1);
        }
        assert(field_at(bytes@, start as int, end as int));
        let Some(is_shared) = shared_field(bytes, start, end) else {
            assert(!valid_field(bytes@, start as int, end as int));
            return None;
        };
        proof {
            assert(valid_field(bytes@, start as int, end as int));
            assert(is_shared == shared_fields(bytes@, start as int, end as int));
        }
        let ghost prior = hit;
        let ghost was_shared = shared;
        if is_shared {
            if shared {
                assert(prior.0 < start);
                return None;
            }
            shared = true;
        }
        proof {
            if is_shared {
                hit = (start as int, end as int);
            }
            assert forall|lo: int, hi: int| #[trigger] field_at(bytes@, lo, hi) && hi <= end
                implies valid_field(bytes@, lo, hi) by {
                if hi >= start {
                    same_field(bytes@, start as int, end as int, lo, hi);
                }
            }
            assert forall|lo: int, hi: int| #[trigger] shared_fields(bytes@, lo, hi) && hi <= end
                implies shared && (lo, hi) == hit by {
                if hi >= start {
                    same_field(bytes@, start as int, end as int, lo, hi);
                    assert(is_shared);
                } else {
                    assert(was_shared && (lo, hi) == prior);
                    assert(!is_shared);
                }
            }
        }
        if end == bytes.len() {
            proof {
                assert(shared ==> shared_fields(bytes@, hit.0, hit.1));
                assert(!shared ==> !(exists|lo: int, hi: int| #[trigger] shared_fields(bytes@, lo, hi)));
                assert(optional_evidence(bytes@, shared));
            }
            return Some(shared);
        }
        start = end.saturating_add(1);
    }
}

proof fn same_field(bytes: Seq<u8>, start: int, end: int, lo: int, hi: int)
    requires field_at(bytes, start, end), field_at(bytes, lo, hi), start <= hi <= end,
    ensures lo == start && hi == end,
{
    if lo < start {
        assert(bytes[start - 1] == b' ');
        assert(bytes[start - 1] != b' ');
    }
    if start < lo {
        assert(bytes[lo - 1] == b' ');
        assert(bytes[lo - 1] != b' ');
    }
    if hi < end {
        assert(bytes[hi] == b' ');
        assert(bytes[hi] != b' ');
    }
}

}
