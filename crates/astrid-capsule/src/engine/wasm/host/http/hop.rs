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

    pub(super) fn request<R,F:FnOnce(M,U)->R>(self, build:F) -> (r:R)
        requires build.requires(self.target()),
        ensures build.ensures(self.target(),r),
    {
        build(self.method,self.url)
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
