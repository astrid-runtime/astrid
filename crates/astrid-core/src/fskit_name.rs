//! Fixed-width Base64 indices for an `FSKit` callback UUID.
use vstd::prelude::*;

verus! {

pub(crate) open spec fn uuid_index(id: u128, index: int) -> u8 {
    if index == 21 {
        ((id & 3) << 4) as u8
    } else {
        ((id >> (122 - 6 * index) as u32) & 0x3f) as u8
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "the verified index is below 64 and each shift is bounded"
)]
pub(crate) fn fskit_uuid_index(id: u128, index: usize) -> (out: u8)
    requires index < 22,
    ensures out == uuid_index(id, index as int), out < 64,
{
    if index == 21 {
        let out = ((id & 3) << 4) as u8;
        assert(out < 64) by (bit_vector)
            requires out == (((id & 3) << 4) as u8);
        out
    } else {
        let shift = 122 - 6 * index;
        let out = ((id >> shift) & 0x3f) as u8;
        assert(out < 64) by (bit_vector)
            requires out == (((id >> shift) & 0x3f) as u8);
        out
    }
}

// Each alphabet range is disjoint and preserves the index within it.
#[allow(clippy::arithmetic_side_effects, reason = "the verifier bounds each alphabet range")]
pub(crate) fn fskit_url_safe_symbol(index: u8) -> (symbol: u8)
    requires index < 64,
    ensures
        index < 26 ==> symbol == 65 + index,
        26 <= index < 52 ==> symbol == 97 + (index - 26),
        52 <= index < 62 ==> symbol == 48 + (index - 52),
        index == 62 ==> symbol == 45,
        index == 63 ==> symbol == 95,
{
    if index < 26 { b'A' + index }
    else if index < 52 { b'a' + (index - 26) }
    else if index < 62 { b'0' + (index - 52) }
    else if index == 62 { b'-' }
    else { b'_' }
}

}
