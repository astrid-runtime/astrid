//! Consume the local-egress transition for an arbitrary endpoint and existing grant history.
use crate::consent_reply::{self, Decision};
use crate::egress_reply::{self, Store, Writer};
use vstd::prelude::*;

verus! {

type Target<'a> = egress_reply::GrantTarget<&'a str,&'a str,&'a str>;

struct Grants<'a> {
    history:Vec<(Store,Target<'a>)>,
    profile_error:Option<u8>,
}

impl<'a> Writer<Target<'a>> for Grants<'a> {
    type Error = u8;
    closed spec fn attempts(&self) -> Seq<(Store,Target<'a>)> { self.history@ }
    closed spec fn result(&self,store:Store,_target:Target<'a>,r:Result<(),u8>) -> bool {
        r == match (store,self.profile_error) {
            (Store::Profile,Some(e)) => Err(e),
            _ => Ok(()),
        }
    }
    fn install(&mut self,store:Store,target:Target<'a>) -> Result<(),u8> {
        self.history.push((store,target));
        match (store,self.profile_error) {
            (Store::Profile,Some(e)) => Err(e),
            _ => Ok(()),
        }
    }
}

fn receipt<'a,P,C,S>(authority:&consent_reply::ReplyAuthority<P,C,S>,wire:&[u8],profile:bool,principal:&'a str,capsule:&'a str,host:&'a str,
    port:u16,grants:&mut Grants<'a>) -> (out:Result<Decision,u8>)
    ensures ({
        let d = consent_reply::scope(wire@);
        let target = Target {principal,capsule,host,port};
        let history = old(grants).history@;
        &&& final(grants).history@ == match d {
            Decision::Always if profile => history.push((Store::Profile,target)),
            Decision::Session | Decision::Always => history.push((Store::Session,target)),
            _ => history,
        }
        &&& out == match (d,profile,old(grants).profile_error) {
            (Decision::Always,true,Some(e)) => Err(e),
            _ => Ok(d),
        }
    }),
{
    egress_reply::apply(authority,wire,profile,Target {principal,capsule,host,port},grants)
}
/// A remembered grant matches only the selected capsule, host and port.
fn remembered_grant(stored:&(u64,u64,u16), capsule:u64, host:u64, port:u16) -> (out:bool)
    ensures out == (stored.0 == capsule && stored.1 == host && stored.2 == port),
{
    egress_reply::remembered(stored,capsule,host,port,
        |profile:&(u64,u64,u16), key:u64| -> (r:Option<&(u64,u64,u16)>)
            ensures r == if profile.0==key {Some(profile)} else {None},
        { if profile.0==key {Some(profile)} else {None} },
        |selected:&(u64,u64,u16), h:u64, p:u16| -> (r:bool)
            ensures r == (selected.1==h && selected.2==p),
        { selected.1==h && selected.2==p })
}

/// Even a wildcard port requires matching the selected literal host.
fn endpoint_rule(pattern:Option<(u64,(bool,Option<u16>))>,host:u64,port:u16)->(out:bool)
    ensures out == (pattern matches Some((name,(any,number))) && name==host && (any || number==Some(port))),
{
    crate::endpoint_match::matches(pattern,host,port,
        |pattern:u64, actual:u64| -> (r:bool) ensures r==(pattern==actual) { pattern==actual },
        |suffix:(bool,Option<u16>)| -> (r:bool) ensures r==suffix.0 { suffix.0 },
        |suffix:(bool,Option<u16>)| -> (r:Option<u16>) ensures r==suffix.1 { suffix.1 })
}

/// The restored capsule bucket must contain a rule that admits the same endpoint.
fn remembered_endpoint_rule(
    stored:&(u64,Option<(u64,(bool,Option<u16>))>), capsule:u64, host:u64, port:u16,
) -> (out:bool)
    ensures out == (stored.0 == capsule && (stored.1 matches Some((name,(any,number)))
        && name == host && (any || number == Some(port)))),
{
    egress_reply::remembered(stored,capsule,host,port,
        |profile:&(u64,Option<(u64,(bool,Option<u16>))>), key:u64|
            -> (r:Option<&Option<(u64,(bool,Option<u16>))>>)
            ensures r == if profile.0==key {Some(&profile.1)} else {None},
        { if profile.0==key {Some(&profile.1)} else {None} },
        |entry:&Option<(u64,(bool,Option<u16>))>, h:u64, p:u16| -> (r:bool)
            ensures r == (*entry matches Some((name,(any,number))) && name==h
                && (any || number==Some(p))),
        { endpoint_rule(*entry,h,p) })
}

}
