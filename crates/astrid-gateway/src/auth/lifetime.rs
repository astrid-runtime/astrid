//! Evaluate the authenticated bearer's clock and revocation observations.
use vstd::prelude::*;

verus! {
pub(super) struct Lifetime<'a, P> {
    pub(super) principal: &'a P,
    pub(super) device: Option<&'a str>,
    pub(super) issued: u64,
    pub(super) expires: u64,
}

/// Check the signed owner against the exact alias carried in the bearer.
pub(super) fn principal_is_live<P,U,F>(principal: &P, expected: Option<U>, bound: F) -> (allowed: bool)
    where F: FnOnce(&P,U)->bool,
    requires expected matches Some(uid) ==> bound.requires((principal,uid)),
    ensures match expected {
        Some(uid) => bound.ensures((principal,uid),allowed),
        None => allowed,
    },
{
    match expected {
        Some(uid) => bound(principal,uid),
        None => true,
    }
}

/// A signed registration must be checked with its own principal and key.
pub(super) fn registration_is_live<P,R,F>(
    principal: &P, fingerprint: Option<&str>, registration: Option<R>, active: F,
) -> (allowed: bool)
    where F: FnOnce(&P, &str, R) -> bool,
    requires fingerprint matches Some(key) && registration matches Some(id) ==> active.requires((principal,key,id)),
    ensures match (fingerprint, registration) {
        (Some(key), Some(id)) => active.ensures((principal,key,id), allowed),
        (_, None) => allowed,
        (None, Some(_)) => !allowed,
    },
{
    match (fingerprint, registration) {
        (Some(key), Some(id)) => active(principal,key,id),
        (_, None) => true,
        (None, Some(_)) => false,
    }
}

/// Select the original outgoing value while the caller holds the observed authority.
pub(super) fn release<T, F: FnOnce() -> T>(allowed: bool, handoff: F) -> (out: Option<T>)
    requires allowed ==> handoff.requires(()),
    ensures !allowed ==> out.is_none(),
        allowed ==> (out matches Some(value) && handoff.ensures((), value)),
{
    if allowed { Some(handoff()) } else { None }
}

/// Consume the response handoff only once, even through a repeated host callback.
pub(super) fn take_handoff<T>(handoff: &mut Option<T>) -> (out: Option<T>)
    ensures out == *old(handoff), final(handoff).is_none(),
{
    handoff.take()
}

impl<P> Lifetime<'_, P> {
    pub(super) fn live<F, D>(&self, now: u64, principal_fence: F, device_rejects: D) -> (allowed: bool)
        where F: FnOnce(&P) -> Option<u64>, D: FnOnce(&P, &str, u64) -> bool,
        requires principal_fence.requires((self.principal,)),
            self.device matches Some(key) ==> device_rejects.requires((self.principal, key, self.issued)),
        ensures now >= self.expires ==> !allowed,
            now < self.expires ==> exists|epoch: Option<u64>|
                #[trigger] principal_fence.ensures((self.principal,), epoch)
                && (if epoch matches Some(at) && self.issued <= at {
                    !allowed
                } else {
                    match self.device {
                        None => allowed,
                        Some(key) => device_rejects.ensures((self.principal, key, self.issued), !allowed),
                    }
                }),
    {
        if now >= self.expires { return false; }
        let epoch = principal_fence(self.principal);
        assert(principal_fence.ensures((self.principal,), epoch));
        match epoch {
            Some(at) if self.issued <= at => return false,
            _ => {},
        }
        match self.device {
            Some(key) => !device_rejects(self.principal, key, self.issued),
            None => true,
        }
    }
}
}
