//! Monotonic updates and the persisted representation read at startup.
use vstd::prelude::*;

verus! {
pub(crate) enum Update {
    Keep(u64),
    Compare(u64),
}

pub(crate) fn update(current: Option<u64>, requested: u64) -> (out: Update)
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

pub(crate) fn encode(epoch: u64) -> (out: Vec<u8>)
    ensures out@ == vstd::bytes::spec_u64_to_le_bytes(epoch),
{
    vstd::bytes::u64_to_le_bytes(epoch)
}

pub(crate) fn decode(bytes: &[u8]) -> (out: Option<u64>)
    ensures out == if bytes.len() == 8 { Some(vstd::bytes::spec_u64_from_le_bytes(bytes@)) } else { None },
{
    if bytes.len() == 8 { Some(vstd::bytes::u64_from_le_bytes(bytes)) } else { None }
}
}
