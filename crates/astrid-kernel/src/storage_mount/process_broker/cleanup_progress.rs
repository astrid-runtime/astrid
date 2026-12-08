//! Carry successful native observations through projection teardown in order.
use vstd::prelude::*;

verus! {

pub(super) struct StoppedProviders { _private: () }
pub(super) struct UnmountedProjection { _private: () }
pub(super) struct RevokedProjection { _private: () }

pub(super) fn stopped(observed: bool) -> (step: Option<StoppedProviders>)
    ensures step.is_some() == observed,
{
    if observed { Some(StoppedProviders { _private: () }) } else { None }
}

pub(super) fn unmounted(
    _previous: &StoppedProviders, observed: bool,
) -> (step: Option<UnmountedProjection>)
    ensures step.is_some() == observed,
{
    if observed { Some(UnmountedProjection { _private: () }) } else { None }
}

pub(super) fn revoked(
    _previous: &UnmountedProjection, observed: bool,
) -> (step: Option<RevokedProjection>)
    ensures step.is_some() == observed,
{
    if observed { Some(RevokedProjection { _private: () }) } else { None }
}

pub(super) fn complete(_previous: &RevokedProjection, root_removed: bool) -> (cleaned: bool)
    ensures cleaned == root_removed,
{
    root_removed
}

#[cfg(verus_keep_ghost)]
fn cleanup_requires_each_native_observation(
    providers: bool, mounts: bool, leases: bool, root: bool,
) -> (cleaned: bool)
    ensures cleaned == (providers && mounts && leases && root),
{
    let Some(step) = stopped(providers) else { return false; };
    let Some(step) = unmounted(&step, mounts) else { return false; };
    let Some(step) = revoked(&step, leases) else { return false; };
    complete(&step, root)
}

}
