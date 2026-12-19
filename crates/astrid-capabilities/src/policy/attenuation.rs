//! Intersect principal authority with the authenticating device scope.

use vstd::prelude::*;

verus! {

/// Revocation takes precedence over direct and inherited grants.
pub(super) fn principal_allows<Revoked,Direct,Inherited>(
    cap:&str,revoked:Revoked,direct:Direct,inherited:Inherited,
) -> (allowed:bool)
    where Revoked:FnOnce(&str)->bool,Direct:FnOnce(&str)->bool,Inherited:FnOnce(&str)->bool,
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

/// A scoped device must explicitly allow the capability and must not deny it.
pub(super) fn device_allows<Allow,Deny>(cap:&str,scoped:bool,allow:Allow,deny:Deny) -> (allowed:bool)
    where Allow:FnOnce(&str)->bool,Deny:FnOnce(&str)->bool,
    requires scoped ==> allow.requires((cap,)),
        scoped && allow.ensures((cap,),true) ==> deny.requires((cap,)),
    ensures !scoped ==> allowed,
        scoped && allowed ==> allow.ensures((cap,),true) && deny.ensures((cap,),false),
        scoped && !allowed ==> allow.ensures((cap,),false)
            || (allow.ensures((cap,),true) && deny.ensures((cap,),true)),
{
    !scoped || (allow(cap) && !deny(cap))
}

pub(super) fn intersect<Principal,Device>(
    cap:&str,principal:Principal,device:Device,
) -> (allowed:bool)
    where Principal:FnOnce(&str)->bool,Device:FnOnce(&str)->bool,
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
