//! Intersect principal authority with the authenticating device scope.

use vstd::prelude::*;

verus! {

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
