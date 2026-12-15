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

pub(super) open spec fn folded(byte:u8) -> u8 {
    if 65 <= byte && byte <= 90 { (byte + 32) as u8 } else { byte }
}

fn fold(byte:u8) -> (out:u8)
    ensures out == folded(byte),
{
    if byte >= b'A' && byte - b'A' < 26 {
        byte + 32
    } else {
        byte
    }
}

pub(super) open spec fn same_dns_name(host:Seq<u8>, queried:Seq<u8>) -> bool {
    &&& host.len() == queried.len()
    &&& forall|i:int| 0 <= i < queried.len() ==>
        #[trigger] folded(host[i]) == folded(queried[i])
}

/// Only the resolver name matching the operator-approved host gets the exemption.
pub(super) fn dns_exemption(approved:Option<&[u8]>, queried:&[u8]) -> (out:bool)
    ensures
        approved.is_none() ==> !out,
        forall|host:&[u8]| approved == Some(host) ==> out == same_dns_name(host@,queried@),
{
    let Some(host) = approved else { return false; };
    if host.len() != queried.len() { return false; }
    let mut i = 0;
    while i < queried.len()
        invariant
            approved == Some(host),
            host@.len() == queried@.len(),
            0 <= i <= queried@.len(),
            forall|j:int| 0 <= j < i ==> #[trigger] folded(host@[j]) == folded(queried@[j]),
        decreases queried.len() - i,
    {
        if fold(host[i]) != fold(queried[i]) {
            proof {
                if same_dns_name(host@,queried@) {
                    assert(folded(host@[i as int]) == folded(queried@[i as int]));
                }
                assert(!same_dns_name(host@,queried@));
            }
            return false;
        }
        i += 1;
    }
    assert(same_dns_name(host@,queried@));
    true
}

/// Bind the exemption and the lookup to the same resolver name.
pub(super) fn begin_dns_lookup<N:Copy,R,Check:FnOnce(N)->bool,Lookup:FnOnce(N)->R>(
    name:N, check:Check, lookup:Lookup,
) -> (out:(R,bool))
    requires check.requires((name,)), lookup.requires((name,)),
    ensures lookup.ensures((name,),out.0), check.ensures((name,),out.1),
{
    let exempt = check(name);
    let pending = lookup(name);
    (pending,exempt)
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

/// Filter the observed answers with the exemption selected for that lookup.
pub(super) fn finish_dns_lookup<I,A,Filter:FnOnce(I,bool)->(Vec<A>,bool)>(
    observed:I, exempt:bool, filter:Filter,
) -> (out:Result<Vec<A>,DnsRefusal>)
    requires filter.requires((observed,exempt)),
    ensures exists|selected:Vec<A>, dropped:bool|
        #[trigger] filter.ensures((observed,exempt),(selected,dropped)) &&
        (if selected@.len() != 0 {
            out matches Ok(addresses) && addresses@ == selected@
        } else if dropped {
            out == Err(DnsRefusal::Blocked)
        } else {
            out == Err(DnsRefusal::Empty)
        }),
{
    let (selected,dropped) = filter(observed,exempt);
    assert(filter.ensures((observed,exempt),(selected,dropped)));
    resolved_addresses(selected,dropped)
}

/// Release headers only from a send that completed under live authority.
pub(super) fn send_outcome<R,E>(observed:Option<Option<Result<R,E>>>, closed:E)
    -> (out:Result<R,E>)
    ensures out == match observed {
        Some(Some(result)) => result,
        _ => Err(closed),
    },
{
    match observed {
        Some(Some(result)) => result,
        _ => Err(closed),
    }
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
