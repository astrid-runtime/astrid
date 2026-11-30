//! Evaluate the authenticated bearer's clock and revocation observations.
use vstd::prelude::*;

verus! {
pub(super) struct Lifetime<'a, P> {
    pub(super) principal: &'a P,
    pub(super) device: Option<&'a str>,
    pub(super) issued: u64,
    pub(super) expires: u64,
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
