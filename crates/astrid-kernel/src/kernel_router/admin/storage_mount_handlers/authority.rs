//! Select cross-owner authority for a mount effect.

use vstd::prelude::*;

verus! {

pub(super) struct MountGrants {
    pub(super) full: bool,
    pub(super) read: bool,
    pub(super) write: bool,
}

impl MountGrants {
    /// Collect mount grants from the same approved capability check.
    pub(super) fn from_capabilities<Has:Fn(&str)->bool>(has:Has) -> (out:Self)
        requires forall|name:&str| #[trigger] has.requires((name,)),
        ensures
            has.ensures(("storage:mount",),out.full),
            (exists|read:bool,system:bool|
                #![trigger has.ensures(("storage:mount:read",),read),has.ensures(("storage:mount:system:read",),system)]
                has.ensures(("storage:mount:read",),read) && has.ensures(("storage:mount:system:read",),system)
                && out.read==(read || system)),
            (exists|write:bool,system:bool|
                #![trigger has.ensures(("storage:mount:write",),write),has.ensures(("storage:mount:system:write",),system)]
                has.ensures(("storage:mount:write",),write) && has.ensures(("storage:mount:system:write",),system)
                && out.write==(write || system)),
    {
        let full=has("storage:mount");
        let read=has("storage:mount:read");
        let read_system=has("storage:mount:system:read");
        let write=has("storage:mount:write");
        let write_system=has("storage:mount:system:write");
        assert(has.ensures(("storage:mount:read",),read) && has.ensures(("storage:mount:system:read",),read_system));
        assert(has.ensures(("storage:mount:write",),write) && has.ensures(("storage:mount:system:write",),write_system));
        Self {full,read:read || read_system,write:write || write_system}
    }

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
