//! Monotonic updates and the persisted representation read at startup.
use vstd::prelude::*;

verus! {
/// Monotonic update selected for an observed epoch.
pub enum Update {
    /// Preserve the already stored epoch.
    Keep(u64),
    /// Compare and replace the previously observed value.
    Compare(u64),
}

/// Select the monotonic update for the requested epoch.
#[must_use]
pub fn update(current: Option<u64>, requested: u64) -> (out: Update)
    ensures out == match current {
        Some(at) if at >= requested => Update::Keep(at),
        _ => Update::Compare(requested),
    },
{
    match current {
        Some(at) if at >= requested => Update::Keep(at),
        _ => Update::Compare(requested),
    }
}

/// Encode an epoch in the durable little-endian representation.
#[must_use]
pub fn encode(epoch: u64) -> (out: Vec<u8>)
    ensures out@ == vstd::bytes::spec_u64_to_le_bytes(epoch),
{
    vstd::bytes::u64_to_le_bytes(epoch)
}

/// Decode a canonical eight-byte epoch.
#[must_use]
pub fn decode(bytes: &[u8]) -> (out: Option<u64>)
    ensures out == if bytes.len() == 8 { Some(vstd::bytes::spec_u64_from_le_bytes(bytes@)) } else { None },
{
    if bytes.len() == 8 { Some(vstd::bytes::u64_from_le_bytes(bytes)) } else { None }
}
}
