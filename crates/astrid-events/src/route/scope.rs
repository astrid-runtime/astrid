//! Principal admission at routed IPC matching and enqueue.

use vstd::prelude::*;

verus! {

pub(super) enum Scope<'a> {
    All,
    System,
    Principal(&'a [u8]),
    PrincipalOrSystem(&'a [u8]),
}

impl Scope<'_> {
    pub(super) fn accepts(&self, publisher: Option<&[u8]>) -> (admitted: bool)
        ensures admitted == match self {
            Scope::All => true,
            Scope::System => publisher.is_none(),
            Scope::Principal(owner) => publisher matches Some(p) && p@ == owner@,
            Scope::PrincipalOrSystem(owner) => publisher.is_none() || (publisher matches Some(p) && p@ == owner@),
        },
    {
        match (self, publisher) {
            (Scope::All, _) | (Scope::System | Scope::PrincipalOrSystem(_), None) => true,
            (Scope::Principal(owner) | Scope::PrincipalOrSystem(owner), Some(actual)) => {
                if *owner != actual { return false; }
                assert(owner@ =~= actual@);
                true
            },
            _ => false,
        }
    }
}

/// An owner-scoped subscription requires a present, identical host stamp.
pub(super) fn accepts_owner(required: Option<u128>, stamped: Option<u128>) -> (accepted: bool)
    ensures accepted == (required.is_none() || required == stamped),
{
    match (required, stamped) {
        (None, _) => true,
        (Some(expected), Some(actual)) => expected == actual,
        (Some(_), None) => false,
    }
}


/// A hosted audit record must come from the kernel and carry the owner's
/// exact UID unless the subscriber has firehose authority.
pub(super) fn accepts_audit(
    authenticated: bool,
    firehose: bool,
    owner: Option<&[u8; 32]>,
    actor: Option<&[u8; 32]>,
) -> (accepted: bool)
    ensures accepted == (authenticated && (firehose ||
        (owner matches Some(expected) && (actor matches Some(actual) && expected@ == actual@)))),
{
    if !authenticated { return false; }
    if firehose { return true; }
    match (owner, actor) {
        (Some(expected), Some(actual)) if expected.as_slice() == actual.as_slice() => {
            assert(expected@ =~= actual@);
            true
        },
        _ => false,
    }
}


/// Use a live firehose decision only for an authenticated foreign record.
pub(super) fn accepts_audit_with_live_scope<F>(
    authenticated: bool,
    owner: Option<&[u8; 32]>,
    actor: Option<&[u8; 32]>,
    firehose: F,
) -> (admitted: bool)
    where F: FnOnce() -> bool,
    requires firehose.requires(()),
    ensures
        !authenticated ==> !admitted,
        authenticated && (owner matches Some(expected) &&
            (actor matches Some(actual) && expected@ == actual@)) ==> admitted,
        authenticated && !(owner matches Some(expected) &&
            (actor matches Some(actual) && expected@ == actual@))
            ==> firehose.ensures((), admitted),
{
    if !authenticated { return false; }
    accepts_audit(true, false, owner, actor) || firehose()
}


/// Consume the exact pending enqueue at most once, even if a native policy
/// bridge attempts the commit callback more than once.
pub(super) fn take_audit_commit<T>(pending: &mut Option<T>) -> (selected: Option<T>)
    ensures selected == *old(pending), *final(pending) == None,
{
    pending.take()
}

}
