//! Evaluate the authenticated bearer's clock and revocation observations.
use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash},
};
use vstd::prelude::*;

use astrid_storage::gateway_fences::{self as device_fences, fences as principal_fences};
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::{builds_valid_hashers, hash_map_inv, obeys_key_model};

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

impl<'a, P: Eq + Hash> Lifetime<'a, P> {
    /// Evaluate both supplied fence maps for the original signed subject.
    pub(super) fn live_in_maps<S: BuildHasher, F: FnOnce(&'a P) -> &'a str>(
        &self, now: u64, principals: &HashMap<P, u64>, devices: &HashMap<String, u64, S>,
        spelling: F,
    ) -> (allowed: bool)
        requires hash_map_inv(principals), hash_map_inv(devices), obeys_key_model::<P>(),
            vstd::laws_eq::obeys_concrete_eq::<P>(), builds_valid_hashers::<S>(),
            spelling.requires((self.principal,)),
        ensures exists |owner: &'a str| #[trigger] spelling.ensures((self.principal,),owner)
            && allowed == (now < self.expires
                && !(principals@.contains_key(*self.principal) && self.issued <= principals@[*self.principal])
                && !(self.device matches Some(key) && device_fences::device_rejected(devices,owner@,key@,self.issued))),
    {
        let owner = spelling(self.principal);
        assert(spelling.ensures((self.principal,),owner));
        self.live(
            now,
            |principal: &P| -> (at: Option<u64>)
                ensures at == if principals@.contains_key(*principal) { Some(principals@[*principal]) } else { None },
            { principal_fences::lookup(principals,principal) },
            |_: &P, key: &str, issued: u64| -> (denied: bool)
                ensures denied == device_fences::device_rejected(devices,owner@,key@,issued),
            { device_fences::rejects_device_bearer(devices,owner,key,issued) },
        )
    }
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
