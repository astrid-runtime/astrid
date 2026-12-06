//! Select cross-owner authority for a mount effect.

use vstd::prelude::*;

verus! {

pub(super) struct MountGrants {
    pub(super) full: bool,
    pub(super) read: bool,
    pub(super) write: bool,
}

impl MountGrants {
    /// Write grants also permit status and read-only issue. Read grants
    /// alone cannot authorize a cross-owner sync or revoke.
    pub(super) fn allows_cross_owner(&self, writes: bool) -> (allowed: bool)
        ensures allowed == (self.full || self.write || (!writes && self.read)),
    {
        self.full || self.write || (!writes && self.read)
    }
}

}
