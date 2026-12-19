//! Limits and selection checked by the directory snapshot worker.
use vstd::prelude::*;

verus! {

pub(super) const MAX_DEPTH: u32 = 64;
pub(super) const MAX_ENTRIES: u32 = 65_536;
pub(super) const MAX_BYTES: u64 = 512 * 1024 * 1024;

pub(super) struct Budget {
    entries: u32,
    bytes: u64,
}

impl Budget {
    pub(super) closed spec fn remaining_entries(&self) -> u32 {
        self.entries
    }

    pub(super) closed spec fn remaining_bytes(&self) -> u64 {
        self.bytes
    }

    pub(super) fn new() -> (out: Self)
        ensures out.remaining_entries() == MAX_ENTRIES, out.remaining_bytes() == MAX_BYTES,
    {
        Self { entries: MAX_ENTRIES, bytes: MAX_BYTES }
    }

    pub(super) fn take_entry(&mut self) -> (accepted: bool)
        ensures accepted == (old(self).remaining_entries() > 0),
            final(self).remaining_entries() == if accepted { (old(self).remaining_entries() - 1) as u32 } else { 0 },
            final(self).remaining_bytes() == old(self).remaining_bytes(),
    {
        if self.entries == 0 {
            return false;
        }
        self.entries = self.entries.saturating_sub(1);
        true
    }

    pub(super) fn take_bytes(&mut self, measured: u64) -> (limit: Option<u64>)
        requires old(self).remaining_bytes() <= MAX_BYTES,
        ensures
            final(self).remaining_bytes() <= MAX_BYTES,
            final(self).remaining_entries() == old(self).remaining_entries(),
            limit == if measured <= old(self).remaining_bytes() {
                Some((measured + 1) as u64)
            } else {
                None
            },
            final(self).remaining_bytes() == if limit.is_some() {
                (old(self).remaining_bytes() - measured) as u64
            } else {
                old(self).remaining_bytes()
            },
    {
        if measured > self.bytes {
            return None;
        }
        self.bytes = self.bytes.saturating_sub(measured);
        Some(measured.saturating_add(1))
    }
}

pub(super) fn accept_copy(measured: u64, copied: u64) -> (accepted: bool)
    ensures accepted == (measured == copied),
{
    measured == copied
}

}
