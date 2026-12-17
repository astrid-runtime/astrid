//! Checked transition and wire encoding for a durable mount sequence.
use vstd::prelude::*;

verus! {

// UUID version 8 distinguishes this sequence from previously issued v4 IDs.
// Put the two highest sequence bits above the RFC variant field.
fn mount_sequence_uuid(sequence: u64) -> (encoded: u128)
    ensures
        (encoded >> 76) & 0xf == 8,
        (encoded >> 62) & 3 == 2,
        (encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128,
{
    let low = (sequence & 0x3fff_ffff_ffff_ffff) as u128;
    let high = (sequence >> 62) as u128;
    let encoded = (8u128 << 76) | (high << 64) | (2u128 << 62) | low;
    assert(
        ((encoded >> 76) & 0xf == 8)
        && ((encoded >> 62) & 3 == 2)
        && ((encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128)
    ) by (bit_vector) requires
        low == (sequence & 0x3fff_ffff_ffff_ffffu64) as u128,
        high == (sequence >> 62) as u128,
        encoded == ((8u128 << 76) | (high << 64) | (2u128 << 62) | low),
    ;
    encoded
}

// A native adapter must provide a durable compare-and-swap on the same
// system key. A mismatch or failed or ambiguous write releases no ID.
fn reserve_mount_sequence<E, Commit>(
    watermark: u64, exhausted: E, commit: Commit,
) -> (out: Result<Option<(u64, u128)>, E>)
    where Commit: FnOnce(u64, u64) -> Result<bool, E>,
    requires watermark < u64::MAX ==> commit.requires((watermark, (watermark + 1) as u64)),
    ensures
        watermark == u64::MAX ==> out == Err(exhausted),
        out matches Ok(Some((next, wire))) ==> {
            &&& next as int == watermark as int + 1
            &&& commit.ensures((watermark, next), Ok(true))
            &&& (wire >> 76) & 0xf == 8
            &&& (wire & 0x3fff_ffff_ffff_ffff) | (((wire >> 64) & 3) << 62) == next as u128
        },
        out == Ok(None) ==> watermark < u64::MAX
            && commit.ensures((watermark, (watermark + 1) as u64), Ok(false)),
{
    let next = watermark.checked_add(1).ok_or(exhausted)?;
    if !commit(watermark, next)? { return Ok(None); }
    Ok(Some((next, mount_sequence_uuid(next))))
}

// If recovery retains at least the last committed watermark, both the
// old acknowledged UUID and any legacy UUID v4 differ from the new ID.
proof fn acknowledged_mount_id_cannot_recur(
    previous: u64, recovered: u64, next: u64, prior_wire: u128, new_wire: u128, legacy: u128,
)
    requires
        previous <= recovered, recovered < next,
        (prior_wire & 0x3fff_ffff_ffff_ffff) | (((prior_wire >> 64) & 3) << 62) == previous as u128,
        (new_wire & 0x3fff_ffff_ffff_ffff) | (((new_wire >> 64) & 3) << 62) == next as u128,
        (new_wire >> 76) & 0xf == 8,
        (legacy >> 76) & 0xf == 4,
    ensures prior_wire != new_wire, legacy != new_wire,
{
}

}
