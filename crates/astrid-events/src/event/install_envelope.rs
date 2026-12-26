//! Exact host-only envelope matching for deferred install authority.

#[cfg(verus_keep_ghost)]
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;

verus! {

pub(super) struct Envelope<Route, Payload, Subject, Owner> {
    pub(super) route: Route,
    pub(super) payload: Payload,
    pub(super) subject: Subject,
    pub(super) owner: Owner,
}

pub(super) fn matches<R: Eq, P: Eq, S: Eq, O: Eq>(
    expected: &Envelope<R, P, S, O>,
    actual: &Envelope<R, P, S, O>,
) -> (same: bool)
    requires obeys_concrete_eq::<R>(), obeys_concrete_eq::<P>(),
        obeys_concrete_eq::<S>(), obeys_concrete_eq::<O>(),
    ensures same == (expected.route == actual.route && expected.payload == actual.payload
        && expected.subject == actual.subject && expected.owner == actual.owner),
{
    proof { reveal(obeys_concrete_eq); }
    expected.route == actual.route && expected.payload == actual.payload
        && expected.subject == actual.subject && expected.owner == actual.owner
}

}
