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

/// Bind the captured requester, requested mount and write authority for sync and revoke.
#[expect(clippy::option_option, reason = "distinguish non-mount admission from a mount without a UID")]
pub(super) fn mutation_inputs<U, K>(
    requester: Option<Option<U>>, mount_id: K, grants: &MountGrants,
) -> (out: Option<(Option<U>, K, bool)>)
    ensures out == match requester {
        Some(uid) => Some((uid, mount_id, grants.full || grants.write)),
        None => None,
    },
{
    let uid = requester?;
    Some((uid, mount_id, grants.allows_cross_owner(true)))
}

}
