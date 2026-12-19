//! Owner check shared by hosted load, run-loop initialization and interception.
#[cfg(verus_keep_ghost)]
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;

verus! {

/// A callerless hook inherits its reserved owner when one was assigned.
pub(super) fn select_principal<'a, P>(
    caller: Option<&'a P>, owner: Option<&'a P>,
) -> (selected: Option<&'a P>)
    ensures selected == if caller.is_some() { caller } else { owner },
{
    match caller {
        Some(caller) => Some(caller),
        None => owner,
    }
}

/// Only a system runtime may accept a caller distinct from its reserved owner.
pub(crate) fn allows_caller<P:Eq>(system:bool, owner:Option<&P>, caller:&P) -> (allowed:bool)
    requires obeys_concrete_eq::<P>(),
    ensures allowed == (system || !(owner matches Some(p) && *p != *caller)),
{
    proof { reveal(obeys_concrete_eq); }
    system || match owner {
        Some(owner) => owner == caller,
        None => true,
    }
}

/// Admit the exact invoking principal through the supplied runtime tracker.
pub(super) fn begin_tracked<T, P, G, Begin: FnOnce(&T, &P) -> Option<G>>(
    tracker: Option<&T>, principal: &P, begin: Begin,
) -> (out: Option<Option<G>>)
    requires tracker matches Some(tracker) ==> begin.requires((tracker, principal)),
    ensures match tracker {
        None => out == Some(None),
        Some(tracker) => match out {
            Some(Some(guard)) => begin.ensures((tracker, principal), Some(guard)),
            Some(None) => false,
            None => begin.ensures((tracker, principal), None),
        },
    },
{
    match tracker {
        Some(tracker) => Some(Some(begin(tracker, principal)?)),
        None => Some(None),
    }
}

/// Resolve the selected principal's profile before checking its enabled state.
pub(super) fn admitted_profile<C, P, T, E, Resolve, Check>(
    cache: Option<&C>, principal: &P, resolve: Resolve, check: Check,
) -> (out: Result<Option<T>, E>)
    where Resolve: FnOnce(&C, &P) -> Result<T, E>, Check: FnOnce(&T, &P) -> Result<(), E>,
    requires
        cache matches Some(cache) ==> resolve.requires((cache, principal)),
        forall|selected: &C, profile: &T| cache == Some(selected) &&
            #[trigger] resolve.ensures((selected, principal), Ok(*profile))
                ==> check.requires((profile, principal)),
    ensures match cache {
        None => out == Ok(None),
        Some(cache) => match out {
            Ok(Some(profile)) => resolve.ensures((cache, principal), Ok(profile))
                && check.ensures((&profile, principal), Ok(())),
            Ok(None) => false,
            Err(error) => resolve.ensures((cache, principal), Err(error))
                || exists|profile: &T| #[trigger] resolve.ensures((cache, principal), Ok(*profile))
                    && #[trigger] check.ensures((profile, principal), Err(error)),
        },
    },
{
    let Some(cache) = cache else { return Ok(None); };
    let profile = resolve(cache, principal)?;
    assert(resolve.ensures((cache, principal), Ok(profile)));
    check(&profile, principal)?;
    Ok(Some(profile))
}

pub(super) fn accepts(expected: Option<[u8; 32]>, observed: Option<[u8; 32]>) -> (admitted: bool)
    ensures admitted == match expected {
        None => true,
        Some(owner) => observed matches Some(uid) && uid@ == owner@,
    },
{
    match (expected, observed) {
        (None, _) => true,
        (Some(owner), Some(uid)) => {
            if uid.as_slice() != owner.as_slice() { return false; }
            assert(uid@ =~= owner@);
            true
        },
        (Some(_), None) => false,
    }
}

/// Select a caller's installed binding or resolve the reserved owner for a
/// callerless hook. Return the admitted UID only if it matches a reserved UID.
pub(super) fn environment_owner<P, Lookup: FnOnce(&P, Option<[u8; 32]>) -> Option<[u8; 32]>>(
    has_caller: bool, caller_uid: Option<[u8; 32]>, expected: Option<[u8; 32]>,
    principal: &P, lookup: Lookup,
) -> (out: Option<Option<[u8; 32]>>)
    requires !has_caller ==> lookup.requires((principal, expected)),
    ensures
        has_caller ==> environment_selection(expected, caller_uid, out),
        !has_caller ==> exists|observed: Option<[u8; 32]>|
            #[trigger] lookup.ensures((principal, expected), observed)
                && environment_selection(expected, observed, out),
{
    let observed = if has_caller { caller_uid } else { lookup(principal, expected) };
    if accepts(expected, observed) { Some(observed) } else { None }
}

pub(super) open spec fn environment_selection(
    expected: Option<[u8; 32]>, observed: Option<[u8; 32]>,
    out: Option<Option<[u8; 32]>>,
) -> bool {
    out == if match expected {
        None => true,
        Some(owner) => observed matches Some(uid) && uid@ == owner@,
    } { Some(observed) } else { None }
}

/// Construct an environment read only for the admitted owner and capsule.
pub(crate) fn read_environment<'a, B, U, C: ?Sized, R, Read: FnOnce(B, U, &'a C) -> R>(
    binding: Option<U>, backend: B, capsule: &'a C, read: Read,
) -> (out: Option<R>)
    requires binding matches Some(uid) ==> read.requires((backend, uid, capsule)),
    ensures match (binding, out) {
        (Some(uid), Some(request)) => read.ensures((backend, uid, capsule), request),
        (None, None) => true,
        _ => false,
    },
{
    let uid = binding?;
    Some(read(backend, uid, capsule))
}

}
