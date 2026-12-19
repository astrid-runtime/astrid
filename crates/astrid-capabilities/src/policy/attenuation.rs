//! Intersect principal authority with the authenticating device scope.

use vstd::prelude::*;

verus! {

/// Revocation takes precedence over direct and inherited grants.
pub(super) fn principal_allows<K:?Sized,Revoked,Direct,Inherited>(
    cap:&K,revoked:Revoked,direct:Direct,inherited:Inherited,
) -> (allowed:bool)
    where Revoked:FnOnce(&K)->bool,Direct:FnOnce(&K)->bool,Inherited:FnOnce(&K)->bool,
    requires revoked.requires((cap,)),
        revoked.ensures((cap,),false) ==> direct.requires((cap,)),
        revoked.ensures((cap,),false) && direct.ensures((cap,),false) ==> inherited.requires((cap,)),
    ensures if allowed {
        revoked.ensures((cap,),false)
            && (direct.ensures((cap,),true)
                || (direct.ensures((cap,),false) && inherited.ensures((cap,),true)))
    } else {
        revoked.ensures((cap,),true)
            || (revoked.ensures((cap,),false) && direct.ensures((cap,),false) && inherited.ensures((cap,),false))
    },
{
    if revoked(cap) { return false; }
    direct(cap) || inherited(cap)
}

/// Check an ordered pattern list without changing the requested capability.
#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the index bound")]
pub(super) fn any_match<T,K:?Sized,Match>(patterns:&[T],cap:&K,matches:Match) -> (out:bool)
    where Match:Fn(&T,&K)->bool,
    requires forall|entry:&T| #[trigger] matches.requires((entry,cap)),
        forall|i:int| 0<=i<patterns.len() && #[trigger] matches.ensures((&patterns@[i],cap),true)
            ==> !matches.ensures((&patterns@[i],cap),false),
    ensures if out {
        exists|i:int| 0<=i<patterns.len() && #[trigger] matches.ensures((&patterns@[i],cap),true)
    } else {
        forall|i:int| 0<=i<patterns.len() ==> #[trigger] matches.ensures((&patterns@[i],cap),false)
    },
{
    let mut i=0usize;
    while i<patterns.len()
        invariant i<=patterns.len(),
            forall|entry:&T| #[trigger] matches.requires((entry,cap)),
            forall|j:int| 0<=j<i ==> #[trigger] matches.ensures((&patterns@[j],cap),false),
        decreases patterns.len()-i,
    {
        if matches(&patterns[i],cap) {
            assert(exists|j:int| 0<=j<patterns.len() && #[trigger] matches.ensures((&patterns@[j],cap),true));
            return true;
        }
        i+=1;
    }
    false
}

/// A scoped device must explicitly allow the capability and must not deny it.
pub(super) fn device_allows<K:?Sized,Allow,Deny>(cap:&K,scoped:bool,allow:Allow,deny:Deny) -> (allowed:bool)
    where Allow:FnOnce(&K)->bool,Deny:FnOnce(&K)->bool,
    requires scoped ==> allow.requires((cap,)),
        scoped && allow.ensures((cap,),true) ==> deny.requires((cap,)),
    ensures !scoped ==> allowed,
        scoped && allowed ==> allow.ensures((cap,),true) && deny.ensures((cap,),false),
        scoped && !allowed ==> allow.ensures((cap,),false)
            || (allow.ensures((cap,),true) && deny.ensures((cap,),true)),
{
    !scoped || (allow(cap) && !deny(cap))
}

pub(super) fn intersect<K:?Sized,Principal,Device>(
    cap:&K,principal:Principal,device:Device,
) -> (allowed:bool)
    where Principal:FnOnce(&K)->bool,Device:FnOnce(&K)->bool,
    requires principal.requires((cap,)),
        principal.ensures((cap,),true) ==> device.requires((cap,)),
    ensures if allowed {
        principal.ensures((cap,),true) && device.ensures((cap,),true)
    } else {
        principal.ensures((cap,),false)
            || (principal.ensures((cap,),true) && device.ensures((cap,),false))
    },
{
    principal(cap) && device(cap)
}

}
