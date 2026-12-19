//! Match a network allowance against the requested capsule, host and port.
use vstd::prelude::*;

verus! {

pub(super) fn network_matches<C:Copy,H:Copy,S:Copy>(
    grant:(C,H,Option<S>), request:(C,H,u16),
    same_capsule:impl FnOnce(C,C)->bool,
    same_host:impl FnOnce(H,H)->bool,
    contains_port:impl FnOnce(S,u16)->bool,
) -> (out:bool)
    requires same_capsule.requires((grant.0,request.0)), same_host.requires((grant.1,request.1)),
        grant.2 matches Some(ports) ==> contains_port.requires((ports,request.2)),
    ensures (!out && same_capsule.ensures((grant.0,request.0),false))
        || (same_capsule.ensures((grant.0,request.0),true) && (
            !out && same_host.ensures((grant.1,request.1),false)
            || same_host.ensures((grant.1,request.1),true) && match grant.2 {
                None => out,
                Some(ports) => contains_port.ensures((ports,request.2),out),
            })),
{
    if !same_capsule(grant.0,request.0) || !same_host(grant.1,request.1) {return false;}
    match grant.2 {
        None => true,
        Some(ports) => contains_port(ports,request.2),
    }
}

}
