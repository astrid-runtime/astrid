//! Admission for principal runtimes whose owner was reserved at load.

use astrid_core::PrincipalUid;

mod admission;

pub(super) use admission::{allows_caller, read_environment};

/// Resolve the same principal for the tracker and the hosted profile checks.
pub(super) fn select_principal(
    caller: Option<&astrid_core::PrincipalId>,
    owner: Option<&astrid_core::PrincipalId>,
) -> astrid_core::PrincipalId {
    admission::select_principal(caller, owner)
        .map_or_else(astrid_core::PrincipalId::default, Clone::clone)
}

pub(super) fn begin_tracked<T, P, G>(
    tracker: Option<&T>,
    principal: &P,
    begin: impl FnOnce(&T, &P) -> Option<G>,
) -> Option<Option<G>> {
    admission::begin_tracked(tracker, principal, begin)
}

pub(super) fn admitted_profile<C, P, T, E>(
    cache: Option<&C>,
    principal: &P,
    resolve: impl FnOnce(&C, &P) -> Result<T, E>,
    check: impl FnOnce(&T, &P) -> Result<(), E>,
) -> Result<Option<T>, E> {
    admission::admitted_profile(cache, principal, resolve, check)
}

/// Unstamped runtimes use invocation-scoped authority. A stamped runtime
/// requires an actual observation of its immutable owner.
pub(super) fn accepts(expected: Option<PrincipalUid>, observed: Option<PrincipalUid>) -> bool {
    admission::accepts(
        expected.map(|uid| *uid.as_bytes()),
        observed.map(|uid| *uid.as_bytes()),
    )
}

pub(super) fn environment_owner(
    has_caller: bool,
    caller_uid: Option<PrincipalUid>,
    expected: Option<PrincipalUid>,
    principal: &astrid_core::PrincipalId,
    lookup: impl FnOnce(&astrid_core::PrincipalId, Option<PrincipalUid>) -> Option<PrincipalUid>,
) -> Option<Option<PrincipalUid>> {
    admission::environment_owner(
        has_caller,
        caller_uid.map(|uid| *uid.as_bytes()),
        expected.map(|uid| *uid.as_bytes()),
        principal,
        |principal, expected| {
            lookup(principal, expected.map(PrincipalUid::from_bytes)).map(|uid| *uid.as_bytes())
        },
    )
    .map(|uid| uid.map(PrincipalUid::from_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamped_runtime_requires_its_own_registered_uid() {
        let owner = PrincipalUid::from_bytes([1; 32]);
        let peer = PrincipalUid::from_bytes([2; 32]);
        assert!(accepts(Some(owner), Some(owner)));
        assert!(!accepts(Some(owner), Some(peer)));
        assert!(!accepts(Some(owner), None));
        assert!(accepts(None, None));
        assert!(accepts(None, Some(peer)));
    }
}
