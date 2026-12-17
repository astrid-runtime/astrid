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
pub(crate) open spec fn url_safe_symbol(index: u8) -> u8 {
    if index < 26 { (65 + index as int) as u8 }
    else if index < 52 { (97 + (index as int - 26)) as u8 }
    else if index < 62 { (48 + (index as int - 52)) as u8 }
    else if index == 62 { 45 }
    else { 95 }
}

#[allow(clippy::arithmetic_side_effects, reason = "the verifier bounds each alphabet range")]
pub(crate) fn fskit_url_safe_symbol(index: u8) -> (symbol: u8)
    requires index < 64,
    ensures symbol == url_safe_symbol(index), symbol < 128,
{
    if index < 26 { b'A' + index }
    else if index < 52 { b'a' + (index - 26) }
    else if index < 62 { b'0' + (index - 52) }
    else if index == 62 { b'-' }
    else { b'_' }
}

// A fixed-width UUID always emits 22 ASCII symbols without padding.
pub(crate) fn fskit_uuid_filename_bytes(id: u128) -> (out: Vec<u8>)
    ensures out@.len() == 22,
        forall|i: int| 0 <= i < 22 ==> #[trigger] out@[i] == url_safe_symbol(uuid_index(id, i)),
{
    let mut bytes = Vec::with_capacity(22);
    let mut index = 0;
    #[allow(clippy::arithmetic_side_effects, reason = "the verifier bounds the loop to 22 symbols")]
    while index < 22
        invariant
            0 <= index <= 22,
            bytes@.len() == index,
            forall|i: int| 0 <= i < index ==> #[trigger] bytes@[i] == url_safe_symbol(uuid_index(id, i)),
        decreases 22 - index,
    {
        bytes.push(fskit_url_safe_symbol(fskit_uuid_index(id, index)));
        index += 1;
    }
    bytes
}

}
