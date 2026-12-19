//! Route a local-egress decision to the grant store for the selected endpoint.
use super::consent_reply::{self, Decision};
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct GrantTarget<P,C,H> {
    pub(super) principal:P,
    pub(super) capsule:C,
    pub(super) host:H,
    pub(super) port:u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Store { Session, Profile }

pub(super) trait Writer<T: Copy> {
    type Error;
    spec fn attempts(&self) -> Seq<(Store, T)>;
    spec fn result(&self, store: Store, target: T, r: Result<(),Self::Error>) -> bool;

    fn install(&mut self, store: Store, target: T) -> (r: Result<(),Self::Error>)
        ensures
            final(self).attempts() == old(self).attempts().push((store,target)),
            old(self).result(store,target,r);
}

pub(super) open spec fn destination(decision: Decision, has_profile: bool) -> Option<Store> {
    match decision {
        Decision::Session => Some(Store::Session),
        Decision::Always => Some(if has_profile { Store::Profile } else { Store::Session }),
        _ => None,
    }
}

pub(super) fn apply<P,C,S,T:Copy, W:Writer<T>>(_authority:&consent_reply::ReplyAuthority<P,C,S>, bytes:&[u8], has_profile:bool, target:T, writer:&mut W)
    -> (out:Result<Decision,W::Error>)
    ensures ({
        let decision = consent_reply::scope(bytes@);
        match destination(decision,has_profile) {
            None => final(writer).attempts() == old(writer).attempts() && out == Ok(decision),
            Some(store) => final(writer).attempts() == old(writer).attempts().push((store,target))
                && match out {
                    Ok(d) => d == decision && old(writer).result(store,target,Ok(())),
                    Err(e) => old(writer).result(store,target,Err(e)),
                },
        }
    }),
{
    let decision = consent_reply::classify(bytes);
    match decision {
        Decision::Session => writer.install(Store::Session, target)?,
        Decision::Always if has_profile => writer.install(Store::Profile, target)?,
        Decision::Always => writer.install(Store::Session, target)?,
        _ => {},
    }
    Ok(decision)
}

/// One-shot consent with a profile requires the live paired-device check.
pub(super) fn check_once<P,E>(
    profile:Option<P>, check:impl FnOnce(P)->Result<(),E>,
) -> (out:Result<(),E>)
    requires profile matches Some(p) ==> check.requires((p,)),
    ensures match profile {
        None => out == Ok(()),
        Some(p) => check.ensures((p,),out),
    },
{
    let Some(profile) = profile else { return Ok(()); };
    let out = check(profile);
    assert(check.ensures((profile,),out));
    out
}

/// Look for the requested endpoint only in the bucket selected for its capsule.
pub(super) fn remembered<'a,P,E:'a,H:Copy,Q:Copy,K:Copy>(profile:&'a P, capsule:K, host:H, port:Q,
    bucket:impl FnOnce(&'a P,K)->Option<&'a E>,
    matches:impl FnOnce(&'a E,H,Q)->bool,
) -> (out:bool)
    requires bucket.requires((profile,capsule)),
        forall|entries:&'a E| #[trigger] bucket.ensures((profile,capsule),Some(entries))
            ==> matches.requires((entries,host,port)),
    ensures (bucket.ensures((profile,capsule),None) && !out)
        || exists|entries:&'a E| #[trigger] bucket.ensures((profile,capsule),Some(entries))
            && matches.ensures((entries,host,port),out),
{
    let Some(entries)=bucket(profile,capsule) else { return false; };
    let allowed=matches(entries,host,port);
    assert(matches.ensures((entries,host,port),allowed));
    allowed
}

/// A session lookup applies the exact endpoint to the selected principal's allowance store.
pub(super) fn session_lookup<P:Copy,C:Copy,H:Copy,A,R>(principal:P, endpoint:(C,H,u16),
    build:impl FnOnce(C,H,u16)->A,
    lookup:impl FnOnce(P,&A)->R,
) -> (out:R)
    requires build.requires((endpoint.0,endpoint.1,endpoint.2)),
        forall|action:A| #[trigger] build.ensures((endpoint.0,endpoint.1,endpoint.2),action)
            ==> lookup.requires((principal,&action)),
    ensures exists|action:A| #[trigger] build.ensures((endpoint.0,endpoint.1,endpoint.2),action)
        && lookup.ensures((principal,&action),out),
{
    let action=build(endpoint.0,endpoint.1,endpoint.2);
    let allowed=lookup(principal,&action);
    assert(lookup.ensures((principal,&action),allowed));
    allowed
}

}
