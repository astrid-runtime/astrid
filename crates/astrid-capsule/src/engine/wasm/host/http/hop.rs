//! Bind construction of one HTTP request to the operation and URL admitted for that hop.
use vstd::prelude::*;

verus! {

/// Use the explicit operator observation or apply the block policy to this address.
pub(super) fn allow_address<I,Blocked>(bypass:bool, address:I, blocked:Blocked)
    -> (allowed:bool)
    where Blocked:FnOnce(I)->bool,
    requires !bypass ==> blocked.requires((address,)),
    ensures if bypass { allowed } else { blocked.ensures((address,),!allowed) },
{
    bypass || !blocked(address)
}

pub(super) struct Admitted<M,U> { method: M, url: U }

impl<M: Copy,U: Copy> Admitted<M,U> {
    pub(super) closed spec fn target(&self) -> (M,U) { (self.method,self.url) }

    /// Hand off the exact admitted hop and its selected audit exchange.
    pub(super) fn request<A,E,R,F:FnOnce(M,U,A)->R>(self, audit:Result<A,E>, build:F)
        -> (out:Result<R,E>)
        requires audit matches Ok(exchange) ==> build.requires((self.target().0,self.target().1,exchange)),
        ensures match audit {
            Ok(exchange) => out matches Ok(r) && build.ensures((self.target().0,self.target().1,exchange),r),
            Err(error) => out == Err(error),
        },
    {
        let exchange = audit?;
        Ok(build(self.method,self.url,exchange))
    }
}

pub(super) fn admit<M:Copy,U:Copy,G,E,F:FnOnce(M,U)->Result<G,E>>(
    method:M, url:U, check:F,
) -> (out:Result<(Admitted<M,U>,G),E>)
    requires check.requires((method,url)),
    ensures match out {
        Ok((hop,grant)) => hop.target() == (method,url) && check.ensures((method,url),Ok(grant)),
        Err(e) => check.ensures((method,url),Err(e)),
    },
{
    let grant = check(method,url)?;
    Ok((Admitted { method, url },grant))
}

/// Retain one exact address only when policy admits it, preserving the prefix.
pub(super) fn retain_address<A:Copy,Blocked:FnOnce(A)->bool>(
    selected:&mut Vec<A>, address:A, bypass:bool, blocked:Blocked,
) -> (retained:bool)
    requires !bypass ==> blocked.requires((address,)),
    ensures
        if bypass { retained } else { blocked.ensures((address,),!retained) },
        final(selected)@ == if retained { old(selected)@.push(address) } else { old(selected)@ },
{
    let permitted = allow_address(bypass,address,blocked);
    if permitted {
        selected.push(address);
    }
    permitted
}

/// Distinguish an empty lookup from a lookup whose candidates were all refused.
pub(super) enum DnsRefusal { Empty, Blocked }

pub(super) fn resolved_addresses<A>(addresses:Vec<A>, dropped:bool)
    -> (out:Result<Vec<A>,DnsRefusal>)
    ensures if addresses@.len() != 0 {
        out matches Ok(selected) && selected@ == addresses@
    } else if dropped {
        out == Err(DnsRefusal::Blocked)
    } else {
        out == Err(DnsRefusal::Empty)
    },
{
    if !addresses.is_empty() { Ok(addresses) }
    else if dropped { Err(DnsRefusal::Blocked) }
    else { Err(DnsRefusal::Empty) }
}

/// Allow an audited hop to proceed only with the entry ID supplied by its sink.
pub(super) fn require_audit_entry<I, E>(entry: Option<I>, unavailable: E)
    -> (out: Result<I, E>)
    ensures out == match entry { Some(id) => Ok(id), None => Err(unavailable) },
{
    match entry {
        Some(id) => Ok(id),
        None => Err(unavailable),
    }
}

}
