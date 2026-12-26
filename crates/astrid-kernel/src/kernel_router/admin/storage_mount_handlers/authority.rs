//! Select cross-owner authority for a mount effect.

#[cfg(verus_keep_ghost)]
use crate::mount_retirement::render_management_result;
#[cfg(not(verus_keep_ghost))]
use crate::storage_mount::render_management_result;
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

/// Derive grants from the exact authorization carried into mount dispatch.
pub(super) fn grants_for<A,Has>(approved:Option<&A>,has:Has) -> (out:MountGrants)
    where Has:Fn(&A,&str)->bool+Copy,
    requires forall|a:&A,name:&str| approved==Some(a) ==> #[trigger] has.requires((a,name)),
    ensures match approved {
        None => !out.full && !out.read && !out.write,
        Some(a) => {
            &&& has.ensures((a,"storage:mount"),out.full)
            &&& exists|read:bool,system:bool|
                #![trigger has.ensures((a,"storage:mount:read"),read),has.ensures((a,"storage:mount:system:read"),system)]
                has.ensures((a,"storage:mount:read"),read) && has.ensures((a,"storage:mount:system:read"),system)
                && out.read==(read || system)
            &&& exists|write:bool,system:bool|
                #![trigger has.ensures((a,"storage:mount:write"),write),has.ensures((a,"storage:mount:system:write"),system)]
                has.ensures((a,"storage:mount:write"),write) && has.ensures((a,"storage:mount:system:write"),system)
                && out.write==(write || system)
        },
    },
{
    let Some(a)=approved else { return MountGrants {full:false,read:false,write:false}; };
    let effective=|name:&str| -> (allowed:bool)
        requires has.requires((a,name)),
        ensures has.ensures((a,name),allowed),
    { has(a,name) };
    assert forall|name:&str| #[trigger] effective.requires((name,)) by {
        assert(has.requires((a,name)));
    };
    let out=MountGrants::from_capabilities(effective);
    assert(effective.ensures(("storage:mount",),out.full));
    let ghost (read,system_read)=choose|read:bool,system:bool| effective.ensures(("storage:mount:read",),read)
        && effective.ensures(("storage:mount:system:read",),system) && out.read==(read || system);
    let ghost (write,system_write)=choose|write:bool,system:bool| effective.ensures(("storage:mount:write",),write)
        && effective.ensures(("storage:mount:system:write",),system) && out.write==(write || system);
    assert(has.ensures((a,"storage:mount:read"),read) && has.ensures((a,"storage:mount:system:read"),system_read));
    assert(has.ensures((a,"storage:mount:write"),write) && has.ensures((a,"storage:mount:system:write"),system_write));
    out
}

/// Project both dispatch inputs from a single approved request.
#[expect(clippy::option_option, reason = "distinguish non-mount admission from a mount without a UID")]
pub(super) fn dispatch_authority<A,U,Project>(
    approved:Option<&A>,project:Project,
) -> (out:(MountGrants,Option<Option<U>>))
    where Project:FnOnce(&A)->(MountGrants,Option<Option<U>>),
    requires approved matches Some(a) ==> project.requires((a,)),
    ensures match approved {
        None => !out.0.full && !out.0.read && !out.0.write && out.1.is_none(),
        Some(a) => project.ensures((a,),out),
    },
{
    match approved {
        None => (MountGrants {full:false,read:false,write:false},None),
        Some(a) => project(a),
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

/// Start the selected mount mutation only with a captured requester.
#[expect(clippy::option_option, reason = "distinguish non-mount admission from a mount without a UID")]
pub(super) fn start_mutation<U, K, H, Start>(
    requester: Option<Option<U>>, mount_id: K, grants: &MountGrants, start: Start,
) -> (out: Option<H>)
    where Start: FnOnce(Option<U>, K, bool) -> H,
    requires requester matches Some(uid)
        ==> start.requires((uid, mount_id, grants.full || grants.write)),
    ensures match requester {
        Some(uid) => out matches Some(handle)
            && start.ensures((uid, mount_id, grants.full || grants.write), handle),
        None => out.is_none(),
    },
{
    let (uid, id, cross_owner) = mutation_inputs(requester, mount_id, grants)?;
    Some(start(uid, id, cross_owner))
}

/// Expose only the exact checked sync receipt in the response body.
pub(super) fn sync_response<K,E,R,Success,Refuse>(
    outcome:Result<K,E>,success:Success,refuse:Refuse,
) -> (out:R)
    where Success:FnOnce(K)->R,Refuse:FnOnce(E)->R,
    requires match outcome {
        Ok(id)=>success.requires((id,)),
        Err(error)=>refuse.requires((error,)),
    },
    ensures match outcome {
        Ok(id)=>success.ensures((id,),out),
        Err(error)=>refuse.ensures((error,),out),
    },
{
    render_management_result(outcome,success,refuse)
}


/// Project a successful retirement receipt to its exact acknowledged mount ID.
pub(super) fn revoke_response<R,K,E,Reply,Id,Success,Refuse>(
    outcome: Result<R,E>, id: Id, success: Success, refuse: Refuse,
) -> (out: Reply)
    where Id: FnOnce(R) -> K, Success: FnOnce(K) -> Reply, Refuse: FnOnce(E) -> Reply,
    requires outcome matches Ok(receipt) ==> id.requires((receipt,)),
        forall|receipt: R, selected: K| outcome == Ok(receipt)
            && #[trigger] id.ensures((receipt,),selected) ==> success.requires((selected,)),
        outcome matches Err(error) ==> refuse.requires((error,)),
    ensures match outcome {
        Ok(receipt) => exists|selected: K| #[trigger] id.ensures((receipt,),selected)
            && #[trigger] success.ensures((selected,),out),
        Err(error) => refuse.ensures((error,),out),
    },
{
    let render = |receipt: R| -> (out: Reply)
        requires outcome == Ok(receipt), id.requires((receipt,)),
        ensures exists|selected: K| #[trigger] id.ensures((receipt,),selected)
            && #[trigger] success.ensures((selected,),out),
    {
        let selected = id(receipt);
        let out = success(selected);
        proof {
            assert(id.ensures((receipt,),selected));
            assert(success.ensures((selected,),out));
        }
        out
    };
    render_management_result(outcome,render,refuse)
}

}
