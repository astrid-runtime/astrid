//! Persisted totals used in checkpoint page headers and branch child pointers.
use crate::storage_fields::{ReadError, fixed};
use crate::storage_words::little_endian;
use vstd::prelude::*;

verus! {
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct NodeTotals {
    pub(super) entries: u64,
    pub(super) logical_bytes: u64,
    pub(super) quota_bytes: u64,
}


pub(super) enum TotalOverflow { Entries, LogicalBytes, QuotaBytes }

/// Only complete eight-byte fields advance the cursor.
pub(super) open spec fn failure(bytes:Seq<u8>,start:int,end:int,error:ReadError) -> bool {
    &&& start + 24 > bytes.len()
    &&& end == if start+8 > bytes.len() { start } else if start+16 > bytes.len() { start+8 } else { start+16 }
    &&& error == if end+8 > usize::MAX { ReadError::Overflow(8) } else { ReadError::Truncated }
}

impl NodeTotals {
    /// Add validated child accounting, reporting the first overflowing field.
    pub(super) fn checked_add(self, child:Self) -> (out:Result<Self,TotalOverflow>)
        ensures match out {
            Ok(sum) => sum.entries == self.entries as int + child.entries
                && sum.logical_bytes == self.logical_bytes as int + child.logical_bytes
                && sum.quota_bytes == self.quota_bytes as int + child.quota_bytes,
            Err(TotalOverflow::Entries) => self.entries as int + child.entries > u64::MAX,
            Err(TotalOverflow::LogicalBytes) => self.entries as int + child.entries <= u64::MAX
                && self.logical_bytes as int + child.logical_bytes > u64::MAX,
            Err(TotalOverflow::QuotaBytes) => self.entries as int + child.entries <= u64::MAX
                && self.logical_bytes as int + child.logical_bytes <= u64::MAX
                && self.quota_bytes as int + child.quota_bytes > u64::MAX,
        },
    {
        Ok(Self {
            entries: self.entries.checked_add(child.entries).ok_or(TotalOverflow::Entries)?,
            logical_bytes: self.logical_bytes.checked_add(child.logical_bytes).ok_or(TotalOverflow::LogicalBytes)?,
            quota_bytes: self.quota_bytes.checked_add(child.quota_bytes).ok_or(TotalOverflow::QuotaBytes)?,
        })
    }

    pub(super) open spec fn wire(self) -> Seq<u8> {
        vstd::bytes::spec_u64_to_le_bytes(self.entries) +
        vstd::bytes::spec_u64_to_le_bytes(self.logical_bytes) +
        vstd::bytes::spec_u64_to_le_bytes(self.quota_bytes)
    }

    pub(super) fn append(self, bytes: &mut Vec<u8>)
        ensures final(bytes)@ == old(bytes)@ + self.wire(),
    {
        bytes.extend_from_slice(&little_endian(self.entries));
        bytes.extend_from_slice(&little_endian(self.logical_bytes));
        bytes.extend_from_slice(&little_endian(self.quota_bytes));
        assert(bytes@ =~= old(bytes)@ + self.wire());
    }

    pub(super) fn read(bytes: &[u8], cursor: &mut usize) -> (out: Result<Self,ReadError>)
        ensures
            out.is_ok() == (*old(cursor) as int + 24 <= bytes.len()),
            out matches Err(e) ==> failure(bytes@,*old(cursor) as int,*final(cursor) as int,e),
            out matches Ok(t) ==> *final(cursor) as int == *old(cursor) as int + 24 &&
                crate::storage_fields::at(bytes@,*old(cursor) as int,t.wire()),
    {
        let ghost start = *cursor as int;
        proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
        let entries = fixed::<8>(bytes,cursor)?;
        let logical = fixed::<8>(bytes,cursor)?;
        let quota = fixed::<8>(bytes,cursor)?;
        let totals = Self {
            entries: u64::from_le_bytes(entries),
            logical_bytes: u64::from_le_bytes(logical),
            quota_bytes: u64::from_le_bytes(quota),
        };
        assert(bytes@.subrange(start,start+24) =~= entries@ + logical@ + quota@);
        Ok(totals)
    }
}
}
