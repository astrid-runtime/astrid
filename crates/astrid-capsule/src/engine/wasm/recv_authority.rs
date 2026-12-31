//! Choose which invocation authority can accompany a received record.
use vstd::prelude::*;

verus! {

pub(crate) enum RecvAuthority {
    Preserve,
    Restrict,
    FromPublisher,
}

/// A nested receive preserves its admitted interceptor authority. A native
/// hosted audit record carries attribution, so a run loop must drop any
/// prior publisher context before it observes the record.
pub(crate) fn select(
    interceptor: bool,
    hosted: bool,
    audit: bool,
) -> (selected: RecvAuthority)
    ensures
        (selected is Preserve) == interceptor,
        (selected is Restrict) == (!interceptor && hosted && audit),
        (selected is FromPublisher) == (!interceptor && (!hosted || !audit)),
{
    if interceptor {
        RecvAuthority::Preserve
    } else if hosted && audit {
        RecvAuthority::Restrict
    } else {
        RecvAuthority::FromPublisher
    }
}

/// Decide whether a publisher can install authority in the current runtime.
pub(crate) fn publisher_allowed(
    invalid_stamp: bool, system_runtime: bool, different_principal: bool,
    has_publisher: bool, wrong_owner_uid: bool,
) -> (allowed: bool)
    ensures allowed == (!invalid_stamp && (system_runtime || !different_principal)
        && (!has_publisher || !wrong_owner_uid)),
{
    !invalid_stamp && (system_runtime || !different_principal)
        && (!has_publisher || !wrong_owner_uid)
}

/// Query the directory only for the parsed publisher and retain its exact answer.
pub(crate) fn publisher_uid<A: Copy, U, Lookup>(
    publisher: Option<A>, lookup: Lookup,
) -> (uid: Option<U>)
    where Lookup: FnOnce(A) -> Option<U>,
    requires forall|alias: A| publisher == Some(alias) ==> lookup.requires((alias,)),
    ensures match publisher {
        None => uid.is_none(),
        Some(alias) => lookup.ensures((alias,), uid),
    },
{
    match publisher {
        None => None,
        Some(alias) => lookup(alias),
    }
}

}
