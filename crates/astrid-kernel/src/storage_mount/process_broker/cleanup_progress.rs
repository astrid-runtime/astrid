//! Carry successful native observations through projection teardown in order.
use vstd::prelude::*;

verus! {

pub(super) struct StoppedProviders<R> { root: R }
pub(super) struct UnmountedProjection<R> { root: R }
pub(super) struct RevokedProjection<R> { root: R }

impl<R> StoppedProviders<R> {
    pub(super) closed spec fn root(&self) -> R { self.root }
}

impl<R> UnmountedProjection<R> {
    pub(super) closed spec fn root(&self) -> R { self.root }

    pub(super) fn subject(&self) -> (subject: &R)
        ensures *subject == self.root(),
    {
        &self.root
    }
}

impl<R> RevokedProjection<R> {
    pub(super) closed spec fn root(&self) -> R { self.root }
}

/// Couple the provider observation to the cache's cleanup fence.
pub(super) fn publication_state<E>(observed: Result<(), E>) -> (state: (bool, Result<(), E>))
    ensures state.0 == observed.is_err(), state.1 == observed,
{
    (observed.is_err(), observed)
}

/// Both mandatory providers and any issued Fleet provider must have stopped.
pub(super) fn stopped<R>(root: R, workspace: bool, owner: bool, shared: Option<bool>)
    -> (step: Option<StoppedProviders<R>>)
    ensures step.is_some() == (workspace && owner && shared != Some(false)),
        step matches Some(receipt) ==> receipt.root() == root,
{
    if workspace && owner && shared != Some(false) {
        Some(StoppedProviders { root })
    } else {
        None
    }
}

/// Accumulate detachment observations without discarding an earlier refusal.
#[derive(Clone, Copy)]
pub(super) struct DetachmentCheck { complete: bool }

impl DetachmentCheck {
    pub(super) closed spec fn all_confirmed(&self) -> bool { self.complete }

    pub(super) fn new() -> (check: Self)
        ensures check.all_confirmed(),
    {
        Self { complete: true }
    }

    pub(super) fn observe<E>(&mut self, outcome: &Result<(), E>)
        ensures final(self).all_confirmed() == (old(self).all_confirmed() && outcome.is_ok()),
    {
        self.complete &= outcome.is_ok();
    }
}

pub(super) fn unmounted<R>(
    previous: StoppedProviders<R>, observed: DetachmentCheck,
) -> (step: Option<UnmountedProjection<R>>)
    ensures step.is_some() == observed.all_confirmed(),
        step matches Some(receipt) ==> receipt.root() == previous.root(),
{
    if observed.complete { Some(UnmountedProjection { root: previous.root }) } else { None }
}

pub(super) fn revoked<R, E>(
    previous: UnmountedProjection<R>, observed: Result<(), E>,
) -> (step: Result<RevokedProjection<R>, E>)
    ensures match observed {
        Ok(()) => step matches Ok(receipt) && receipt.root() == previous.root(),
        Err(error) => step == Err(error),
    },
{
    observed?;
    Ok(RevokedProjection { root: previous.root })
}

pub(super) fn remove_root<R, E, Remove: FnOnce(R) -> Result<(), E>>(
    previous: RevokedProjection<R>, remove: Remove,
) -> (result: Result<(), E>)
    requires remove.requires((previous.root(),)),
    ensures remove.ensures((previous.root(),), result),
{
    remove(previous.root)
}

/// Record completion only after the captured root was removed.
pub(super) fn record_root_cleanup<E>(
    cleaned: &mut bool, removal: Result<(), E>,
) -> (result: Result<(), E>)
    ensures result == removal, *final(cleaned) == (*old(cleaned) || removal.is_ok()),
{
    *cleaned |= removal.is_ok();
    removal
}

/// An unmount command error can be benign only when a fresh probe sees absence.
pub(super) fn after_unmount_error<E>(still_mounted: bool, error: E) -> (result: Result<(),E>)
    ensures result == if still_mounted { Err(error) } else { Ok(()) },
{
    if still_mounted { Err(error) } else { Ok(()) }
}

/// Unlink only the mountpoint inspected as an active reparse point.
#[cfg(any(windows, verus_keep_ghost))]
pub(super) fn unlink_if_active<P: ?Sized, E, Inspect, Unlink>(
    mountpoint: &P, inspect: Inspect, unlink: Unlink,
) -> (result: Result<(), E>)
    where Inspect: FnOnce(&P) -> Result<bool, E>, Unlink: FnOnce(&P) -> Result<(), E>,
    requires inspect.requires((mountpoint,)),
        inspect.ensures((mountpoint,), Ok(true)) ==> unlink.requires((mountpoint,)),
    ensures (inspect.ensures((mountpoint,), Ok(false)) && result == Ok(()))
        || (result matches Err(error) && inspect.ensures((mountpoint,), Err(error)))
        || (inspect.ensures((mountpoint,), Ok(true)) && unlink.ensures((mountpoint,), result)),
{
    match inspect(mountpoint) {
        Ok(false) => Ok(()),
        Err(error) => Err(error),
        Ok(true) => unlink(mountpoint),
    }
}

pub(super) enum UnmountPoll { Complete, Expired, Pending }

pub(super) fn poll_unmount(still_mounted: bool, deadline_elapsed: bool) -> (next: UnmountPoll)
    ensures
        next is Complete <==> !still_mounted,
        next is Expired <==> still_mounted && deadline_elapsed,
        next is Pending <==> still_mounted && !deadline_elapsed,
{
    if !still_mounted { UnmountPoll::Complete }
    else if deadline_elapsed { UnmountPoll::Expired }
    else { UnmountPoll::Pending }
}

/// Classify a fresh inspection of the exact mountpoint being detached.
pub(super) fn inspect_unmount<P: ?Sized, E, Inspect, Deadline>(
    mountpoint: &P, inspect: Inspect, deadline_elapsed: Deadline,
) -> (result: Result<UnmountPoll, E>)
    where Inspect: FnOnce(&P) -> Result<bool, E>, Deadline: FnOnce() -> bool,
    requires inspect.requires((mountpoint,)),
        inspect.ensures((mountpoint,), Ok(true)) || inspect.ensures((mountpoint,), Ok(false))
            ==> deadline_elapsed.requires(()),
    ensures match result {
        Err(error) => inspect.ensures((mountpoint,), Err(error)),
        Ok(UnmountPoll::Complete) => inspect.ensures((mountpoint,), Ok(false)),
        Ok(UnmountPoll::Expired) => inspect.ensures((mountpoint,), Ok(true))
            && deadline_elapsed.ensures((), true),
        Ok(UnmountPoll::Pending) => inspect.ensures((mountpoint,), Ok(true))
            && deadline_elapsed.ensures((), false),
    },
{
    let mounted = inspect(mountpoint)?;
    Ok(poll_unmount(mounted, deadline_elapsed()))
}

#[cfg(verus_keep_ghost)]
fn cleanup_requires_each_native_observation(
    workspace: bool, owner: bool, shared: Option<bool>, mounts: bool, leases: bool, root: bool,
) -> (cleaned: bool)
    ensures cleaned == (workspace && owner && shared != Some(false) && mounts && leases && root),
{
    let Some(step) = stopped(&root, workspace, owner, shared) else { return false; };
    let mut detachment = DetachmentCheck::new();
    detachment.observe(&if mounts { Ok(()) } else { Err(()) });
    let Some(step) = unmounted(step, detachment) else { return false; };
    let Ok(step) = revoked(step, if leases { Ok(()) } else { Err(()) }) else { return false; };
    let removed = remove_root(step, |observed: &bool| -> (out: Result<(),()>)
        ensures out.is_ok() == *observed
    { if *observed { Ok(()) } else { Err(()) } });
    let mut cleaned = false;
    let _ = record_root_cleanup(&mut cleaned, removed);
    cleaned
}

#[cfg(verus_keep_ghost)]
fn cleanup_removes_the_exact_root(lease_stage: RevokedProjection<&u64>, root: u64)
    -> (result: Result<(),u64>)
    requires *lease_stage.root() == root,
    ensures result == Err(root),
{
    remove_root(lease_stage, |selected: &u64| -> (out: Result<(),u64>)
        ensures out == Err(*selected)
    { Err(*selected) })
}

}
