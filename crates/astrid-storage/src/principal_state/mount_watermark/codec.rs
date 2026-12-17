//! Checked wire format shared by native mount recovery and Verus.
use vstd::prelude::*;

verus! {
// The persisted record has two big-endian 64-bit fields. Use the same
// byte order for the decoder contract and the committed-row relation.
spec fn watermark_u64_be(bytes: Seq<u8>) -> u64
    recommends bytes.len() == 8,
{
    vstd::bytes::spec_u64_from_le_bytes(Seq::new(8, |i: int| bytes[7 - i]))
}

pub(crate) closed spec fn decoded_mount_watermark(bytes: Seq<u8>) -> Option<(u64, u64)> {
    if bytes.len() != 16 {
        None
    } else {
        let namespace = watermark_u64_be(bytes.subrange(0, 8));
        if namespace >= (1u64 << 58) {
            None
        } else {
            Some((namespace, watermark_u64_be(bytes.subrange(8, 16))))
        }
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    reason = "Verus checks that i < 8 at both arithmetic operations"
)]
fn read_watermark_u64_be(bytes: &[u8]) -> (value: u64)
    requires bytes.len() == 8,
    ensures value == watermark_u64_be(bytes@),
{
    let mut reversed = Vec::new();
    let mut i = 0usize;
    while i < 8
        invariant
            bytes.len() == 8,
            i <= 8,
            reversed.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] reversed@[j] == bytes@[7 - j],
        decreases 8 - i,
    {
        reversed.push(bytes[7 - i]);
        i += 1;
    }
    assert(reversed@ =~= Seq::new(8, |j: int| bytes@[7 - j]));
    vstd::bytes::u64_from_le_bytes(reversed.as_slice())
}

pub(crate) fn read_mount_watermark_bytes(bytes: &[u8]) -> (out: Option<(u64, u64)>)
    ensures out == decoded_mount_watermark(bytes@),
{
    if bytes.len() != 16 {
        return None;
    }
    let namespace = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 0, 8));
    if namespace >= (1u64 << 58) {
        return None;
    }
    let sequence = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 8, 16));
    Some((namespace, sequence))
}

}
