//! Consume the local-egress transition for an arbitrary endpoint and existing grant history.
use crate::consent_reply::{self, Decision};
use crate::egress_reply::{self, Store, Writer};
use vstd::prelude::*;

verus! {

type Target<'a> = egress_reply::GrantTarget<&'a str,&'a str,&'a str>;

struct Grants<'a> {
    history:Vec<(Store,Target<'a>)>,
    profile_error:Option<u8>,
    session_error:Option<u8>,
}

impl<'a> Writer<Target<'a>> for Grants<'a> {
    type Error = u8;
    closed spec fn attempts(&self) -> Seq<(Store,Target<'a>)> { self.history@ }
    closed spec fn result(&self,store:Store,_target:Target<'a>,r:Result<(),u8>) -> bool {
        r == match (store,self.profile_error,self.session_error) {
            (Store::Profile,Some(e),_) | (Store::Session,_,Some(e)) => Err(e),
            _ => Ok(()),
        }
    }
    fn install(&mut self,store:Store,target:Target<'a>) -> Result<(),u8> {
        self.history.push((store,target));
        match (store,self.profile_error,self.session_error) {
            (Store::Profile,Some(e),_) | (Store::Session,_,Some(e)) => Err(e),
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
        &&& out == match (d,profile,old(grants).profile_error,old(grants).session_error) {
            (Decision::Always,true,Some(e),_) => Err(e),
            (Decision::Session,_,_,Some(e)) | (Decision::Always,false,_,Some(e)) => Err(e),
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

/// Session allowance lookup uses the requested owner and all endpoint fields.
fn session_endpoint_lookup(principal:u64, endpoint:(u64,u64,u16), stored:(u64,(u64,u64,u16))) -> (out:bool)
    ensures out == (principal==stored.0 && endpoint==stored.1),
{
    egress_reply::session_lookup(principal,endpoint,
        |capsule:u64, host:u64, port:u16| -> (a:(u64,u64,u16))
            ensures a==(capsule,host,port),
        { (capsule,host,port) },
        |owner:u64, action:&(u64,u64,u16)| -> (r:bool)
            ensures r==(owner==stored.0 && *action==stored.1),
        { owner==stored.0 && action.0==stored.1.0 && action.1==stored.1.1 && action.2==stored.1.2 })
}

/// Network allowance rules keep capsule and host scope even for all-port grants.
fn network_allowance(grant:(u64,u64,Option<u16>),request:(u64,u64,u16))->(out:bool)
    ensures out == (grant.0==request.0 && grant.1==request.1 && (grant.2.is_none() || grant.2==Some(request.2))),
{
    crate::allowance_network_match::network_matches(grant,request,
        |left:u64,right:u64| -> (r:bool) ensures r==(left==right) {left==right},
        |left:u64,right:u64| -> (r:bool) ensures r==(left==right) {left==right},
        |allowed:u16,actual:u16| -> (r:bool) ensures r==(allowed==actual) {allowed==actual})
}

/// A selected owner's live allowance must cover the same capsule, host and port.
fn session_network_allowance(
    principal:u64, request:(u64,u64,u16), owner:u64,
    grant:(u64,u64,Option<u16>), available:bool,
) -> (out:bool)
    ensures out == (principal==owner && available && grant.0==request.0 && grant.1==request.1
        && (grant.2.is_none() || grant.2==Some(request.2))),
{
    egress_reply::session_lookup(principal,request,
        |capsule:u64, host:u64, port:u16| -> (a:(u64,u64,u16))
            ensures a==(capsule,host,port),
        { (capsule,host,port) },
        |selected:u64, action:&(u64,u64,u16)| -> (r:bool)
            ensures r == (selected==owner && available && grant.0==action.0 && grant.1==action.1
                && (grant.2.is_none() || grant.2==Some(action.2))),
        { selected==owner && available && network_allowance(grant,*action) })
}

/// A matched, unexpired session grant consumes exactly one finite use.
fn consume_session_endpoint(
    principal:u64, request:(u64,u64,u16,Option<u64>), owner:u64,
    grant:(u64,u64,Option<u16>,Option<u64>), expired:bool, remaining:&mut Option<u32>,
) -> (out:bool)
    ensures
        out == (principal==owner && !expired && *old(remaining)!=Some(0)
            && (grant.3.is_none() || grant.3==request.3) && grant.0==request.0 && grant.1==request.1 && (grant.2.is_none() || grant.2==Some(request.2))),
        *final(remaining) == if out {
            match *old(remaining) { None => None, Some(count) => Some((count - 1) as u32) }
        } else { *old(remaining) },
{
    if principal != owner || !eligible_session_entry(&grant,request,expired,*remaining) {
        return false;
    }
    crate::allowance_usage::consume(remaining);
    true
}

/// Eligibility of one selected session allowance before its remaining uses are changed.
fn eligible_session_entry(
    grant:&(u64,u64,Option<u16>,Option<u64>), request:(u64,u64,u16,Option<u64>),
    expired:bool, remaining:Option<u32>,
) -> (out:bool)
    ensures out == (!expired && remaining!=Some(0) && (grant.3.is_none() || grant.3==request.3)
        && grant.0==request.0 && grant.1==request.1 && (grant.2.is_none() || grant.2==Some(request.2))),
{
    crate::allowance_usage::admits(grant,expired,remaining,request,
        |entry:&(u64,u64,Option<u16>,Option<u64>), target:(u64,u64,u16,Option<u64>)| -> (r:bool)
            ensures r == (entry.3.is_none() || entry.3==target.3),
        { match entry.3 { None=>true, Some(scope)=>target.3==Some(scope) } },
        |entry:&(u64,u64,Option<u16>,Option<u64>), target:(u64,u64,u16,Option<u64>)| -> (r:bool)
            ensures r == (entry.0==target.0 && entry.1==target.1 && (entry.2.is_none() || entry.2==Some(target.2))),
        { network_allowance((entry.0,entry.1,entry.2),(target.0,target.1,target.2)) })
}

type SessionGrant = (u64,(u64,u64,u16));

/// A session grant can only be published for its own unfenced principal.
fn insert_guarded_session_endpoint(
    retired:Option<u64>, guard:u64, allowance:SessionGrant,
    write_fails:bool, fenced_error:u64, write_error:u64,
) -> (out:Result<(u64,SessionGrant),u64>)
    ensures out == if retired==Some(allowance.0) { Err(fenced_error) }
        else if write_fails { Err(write_error) } else { Ok((guard,allowance)) },
{
    crate::allowance_usage::insert_for_owner(&guard, allowance,
        |_:&u64, entry:&SessionGrant| -> (closed:bool)
            ensures closed==(retired==Some(entry.0)),
        { retired==Some(entry.0) },
        |_:&SessionGrant| -> (error:u64) ensures error==fenced_error,
        { fenced_error },
        |held:&u64, entry:SessionGrant| -> (result:Result<(u64,SessionGrant),u64>)
            ensures result==if write_fails { Err(write_error) } else { Ok((*held,entry)) },
        { if write_fails { Err(write_error) } else { Ok((*held,entry)) } },
    )
}

/// The profile's paired-device check must admit both stamps before the
/// session callback can report an installation result for the selected grant.
fn insert_under_profile_devices(
    current_devices:[bool;2], retired:Option<u64>, guard:u64, grant:SessionGrant,
    write_fails:bool,
) -> (out:Option<Result<(u64,SessionGrant),u64>>)
    ensures out == if current_devices[0] && current_devices[1] {
        Some(if retired==Some(grant.0) { Err(1) }
            else if write_fails { Err(2) } else { Ok((guard,grant)) })
    } else { None },
{
    crate::profile_command::on_current_profile(
        current_devices, [false,true],
        |profile:&[bool;2], responder:bool| -> (current:bool)
            ensures current == if responder { profile[1] } else { profile[0] },
        { if responder { profile[1] } else { profile[0] } },
        |_: [bool;2]| -> (result:Result<(u64,SessionGrant),u64>)
            ensures result == if retired==Some(grant.0) { Err(1) }
                else if write_fails { Err(2) } else { Ok((guard,grant)) },
        { insert_guarded_session_endpoint(retired,guard,grant,write_fails,1,2) },
    )
}

type SessionTarget = egress_reply::GrantTarget<u64,u64,u64>;

spec fn session_devices_current(devices:Option<[bool;2]>) -> bool {
    match devices {
        None => true,
        Some(current) => current[0] && current[1],
    }
}

struct GuardedGrants {
    history: Vec<(Store,SessionTarget)>,
    guard: u64,
    profile_devices: Option<[bool;2]>,
    retired: Option<u64>,
    write_fails: bool,
}

impl Writer<SessionTarget> for GuardedGrants {
    type Error = u64;

    closed spec fn attempts(&self) -> Seq<(Store,SessionTarget)> { self.history@ }

    closed spec fn result(&self,store:Store,target:SessionTarget,r:Result<(),u64>) -> bool {
        r == match store {
            Store::Profile => Ok(()),
            Store::Session if !session_devices_current(self.profile_devices) => Err(3),
            Store::Session if self.retired==Some(target.principal) => Err(1),
            Store::Session if self.write_fails => Err(2),
            Store::Session => Ok(()),
        }
    }

    fn install(&mut self,store:Store,target:SessionTarget) -> Result<(),u64> {
        self.history.push((store,target));
        match store {
            Store::Profile => Ok(()),
            Store::Session => {
                let grant = (target.principal,(target.capsule,target.host,target.port));
                match self.profile_devices {
                    Some(devices) => {
                        let Some(result) = insert_under_profile_devices(
                            devices,self.retired,self.guard,grant,self.write_fails,
                        ) else {
                            return Err(3);
                        };
                        result?;
                    },
                    None => {
                        insert_guarded_session_endpoint(self.retired,self.guard,grant,self.write_fails,1,2)?;
                    },
                }
                Ok(())
            },
        }
    }
}

/// A requested session grant must pass the retirement fence and succeed at
/// insertion before the reply can report that the operator's decision applied.
fn receipt_with_guarded_session<P,C,S>(
    authority:&consent_reply::ReplyAuthority<P,C,S>, wire:&[u8],
    target:SessionTarget, grants:&mut GuardedGrants,
) -> (out:Result<Decision,u64>)
    ensures ({
        let decision = consent_reply::scope(wire@);
        let store = egress_reply::destination(decision,old(grants).profile_devices.is_some());
        let history = old(grants).history@;
        &&& final(grants).history@ == match store {
            None => history,
            Some(s) => history.push((s,target)),
        }
        &&& out == match store {
            Some(Store::Session) if !session_devices_current(old(grants).profile_devices) => Err(3),
            Some(Store::Session) if old(grants).retired==Some(target.principal) => Err(1),
            Some(Store::Session) if old(grants).write_fails => Err(2),
            _ => Ok(decision),
        }
    }),
{
    egress_reply::apply(authority,wire,grants.profile_devices.is_some(),target,grants)
}

/// Audit delivery retains the exact prompt and reflects the selected writer
/// result, including a refused one-shot profile check. The first explicit
/// outcome consumes the audit slot.
fn audit_guarded_egress_reply<P,C,S>(
    authority:&consent_reply::ReplyAuthority<P,C,S>, wire:&[u8],
    target:SessionTarget, grants:&mut GuardedGrants, prompt:u64,
) -> (out:(Result<(u64,Decision),u64>,bool))
    ensures ({
        let decision = consent_reply::scope(wire@);
        let store = egress_reply::destination(decision,old(grants).profile_devices.is_some());
        let prior = old(grants).history@;
        &&& final(grants).history@ == match store {
            None => prior,
            Some(s) => prior.push((s,target)),
        }
        &&& out.0 == match store {
            None if decision == Decision::Once
                && !session_devices_current(old(grants).profile_devices) => Err(4),
            Some(Store::Session) if !session_devices_current(old(grants).profile_devices) => Err(3),
            Some(Store::Session) if old(grants).retired==Some(target.principal) => Err(1),
            Some(Store::Session) if old(grants).write_fails => Err(2),
            _ => Ok((prompt,decision)),
        }
        &&& !out.1
    }),
{
    let profile_devices = grants.profile_devices;
    let written = match receipt_with_guarded_session(authority,wire,target,grants) {
        Ok(Decision::Once) => match check_one_shot_profile(profile_devices,4) {
            Ok(()) => Ok(Decision::Once),
            Err(error) => Err(error),
        },
        result => result,
    };
    let mut recorded = false;
    let claimed = consent_reply::claim_decision(&mut recorded);
    assert(claimed);
    let audit = consent_reply::finish_write(written,
        |reply:Result<Decision,&u64>| -> (sent:(u64,Decision))
            ensures sent == (prompt,match reply { Ok(decision) => decision, Err(_) => Decision::Deny }),
        {
            let selected = match reply { Ok(decision) => decision, Err(_) => Decision::Deny };
            consent_reply::record_decision(true,Some(prompt),selected,
                |decision:Decision, receipt:u64| -> (out:(u64,Decision))
                    ensures out == (receipt,decision),
                { (receipt,decision) },
                |decision:Decision| -> (out:(u64,Decision))
                    ensures out == (0,decision),
                { (0,decision) },
            )
        },
    );
    let fallback = consent_reply::claim_decision(&mut recorded);
    (audit,fallback)
}

/// A profile-backed one-shot reply fails if either device is no longer
/// current. With no profile there is no native profile callback.
fn check_one_shot_profile(profile:Option<[bool;2]>, refusal:u64) -> (out:Result<(),u64>)
    ensures out == match profile {
        Some(current) if !current[0] || !current[1] => Err(refusal),
        _ => Ok(()),
    },
{
    egress_reply::check_once(profile,
        |current:[bool;2]| -> (checked:Result<(),u64>)
            ensures checked == if current[0] && current[1] { Ok(()) } else { Err(refusal) },
        {
            match crate::profile_command::on_current_profile(
                current,[false,true],
                |profile:&[bool;2], responder:bool| -> (ok:bool)
                    ensures ok == if responder { profile[1] } else { profile[0] },
                { if responder { profile[1] } else { profile[0] } },
                |_: [bool;2]| -> (out:()) ensures out == () { () },
            ) {
                Some(()) => Ok(()),
                None => Err(refusal),
            }
        },
    )
}

/// The guarded form refuses an unavailable or closed retirement observation.
fn guarded_session_egress(principal:u64, guard:Option<u64>, retired:Option<u64>,
    request:(u64,u64,u16), owner:u64, grant:(u64,u64,Option<u16>), available:bool,
) -> (out:Option<u64>)
    ensures out == if guard.is_some() && retired!=Some(principal) && principal==owner
        && available && grant.0==request.0 && grant.1==request.1
        && (grant.2.is_none() || grant.2==Some(request.2)) {guard} else {None},
{
    crate::allowance_usage::retirement_lookup(principal,guard,
        |_:&u64,selected:u64| -> (r:bool) ensures r==(retired==Some(selected)) {retired==Some(selected)},
        |selected:u64,held:&u64| -> (r:Option<u64>)
            ensures r == if selected==owner && available && grant.0==request.0 && grant.1==request.1
                && (grant.2.is_none() || grant.2==Some(request.2)) {Some(*held)} else {None},
        { if session_network_allowance(selected,request,owner,grant,available) {Some(*held)} else {None} })
}

/// A refused lookup leaves the finite-use count unchanged. An admitted
/// lookup returns the guard observation and the prior count for the same entry.
fn consume_guarded_session_endpoint(
    principal:u64, guard:Option<u64>, retired:Option<u64>,
    request:(u64,u64,u16,Option<u64>), owner:u64,
    grant:(u64,u64,Option<u16>,Option<u64>), expired:bool, remaining:Option<u32>,
) -> (out:(Option<(u64,Option<u32>)>,Option<u32>))
    ensures
        out == if guard.is_some() && retired!=Some(principal) && principal==owner
            && !expired && remaining!=Some(0)
            && (grant.3.is_none() || grant.3==request.3) && grant.0==request.0 && grant.1==request.1
            && (grant.2.is_none() || grant.2==Some(request.2)) {
                (Some((guard.unwrap(),remaining)), match remaining {
                    None => None, Some(count) => Some((count - 1) as u32),
                })
            } else { (None,remaining) },
{
    let selected = crate::allowance_usage::retirement_lookup(
        principal, guard,
        |_:&u64, selected:u64| -> (r:bool) ensures r==(retired==Some(selected)) {
            retired==Some(selected)
        },
        |selected:u64, held:&u64| -> (r:Option<(u64,Option<u32>)>)
            ensures r == if selected==owner && !expired && remaining!=Some(0)
                && (grant.3.is_none() || grant.3==request.3) && grant.0==request.0 && grant.1==request.1
                && (grant.2.is_none() || grant.2==Some(request.2)) {
                    Some((*held, match remaining {
                        None => None, Some(count) => Some((count - 1) as u32),
                    }))
                } else { None },
        {
            let mut next = remaining;
            if consume_session_endpoint(selected, request, owner, grant, expired, &mut next) {
                Some((*held,next))
            } else { None }
        },
    );
    match selected {
        None => (None,remaining),
        Some((held,next)) => (Some((held,remaining)),next),
    }
}


/// Follow live session dispatch with no workspace through the guarded
/// store decision, preserving the matched allowance's count transition.
fn dispatch_guarded_egress_consumption(
    principal:u64, guard:Option<u64>, retired:Option<u64>,
    request:(u64,u64,u16), owner:u64, grant:(u64,u64,Option<u16>,Option<u64>),
    expired:bool, remaining:Option<u32>,
) -> (out:(Option<(u64,Option<u32>)>,Option<u32>))
    ensures out == if guard.is_some() && retired!=Some(principal) && principal==owner
        && !expired && remaining!=Some(0) && grant.3.is_none()
        && grant.0==request.0 && grant.1==request.1
        && (grant.2.is_none() || grant.2==Some(request.2)) {
            (Some((guard.unwrap(),remaining)), match remaining {
                None => None, Some(count) => Some((count - 1) as u32),
            })
        } else { (None,remaining) },
{
    egress_reply::session_lookup(principal,request,
        |capsule:u64, host:u64, port:u16| -> (a:(u64,u64,u16))
            ensures a==(capsule,host,port),
        { (capsule,host,port) },
        |selected:u64, action:&(u64,u64,u16)| -> (r:(Option<(u64,Option<u32>)>,Option<u32>))
            ensures r == if guard.is_some() && retired!=Some(selected) && selected==owner
                && !expired && remaining!=Some(0) && grant.3.is_none()
                && grant.0==action.0 && grant.1==action.1
                && (grant.2.is_none() || grant.2==Some(action.2)) {
                    (Some((guard.unwrap(),remaining)), match remaining {
                        None => None, Some(count) => Some((count - 1) as u32),
                    })
                } else { (None,remaining) },
        {
            consume_guarded_session_endpoint(selected,guard,retired,
                (action.0,action.1,action.2,None),owner,grant,expired,remaining)
        })
}

/// Two serialized dispatches sharing a one-use session entry can admit it
/// only once. Retirement or a scope mismatch on the first dispatch leaves
/// the use available to a later eligible dispatch.
fn dispatch_single_use_egress_twice(
    principal: u64, first_guard: Option<u64>, second_guard: Option<u64>,
    first_retired: Option<u64>, second_retired: Option<u64>,
    request: (u64,u64,u16), grant: (u64,u64,Option<u16>,Option<u64>),
) -> (out: (bool,bool,Option<u32>))
    ensures
        !(out.0 && out.1),
        out.2 == if out.0 || out.1 { Some(0) } else { Some(1) },
        out.0 ==> first_guard.is_some() && first_retired != Some(principal),
        out.1 ==> second_guard.is_some() && second_retired != Some(principal),
{
    let first = dispatch_guarded_egress_consumption(
        principal,first_guard,first_retired,request,principal,grant,false,Some(1),
    );
    let second = dispatch_guarded_egress_consumption(
        principal,second_guard,second_retired,request,principal,grant,false,first.1,
    );
    (first.0.is_some(),second.0.is_some(),second.1)
}

/// In a serialized batch against one fixed entry, each admission accounts
/// for one use and each refusal preserves the remaining count.
fn dispatch_finite_egress_batch(
    samples: &[(Option<u64>,Option<u64>,(u64,u64,u16),bool)],
    principal:u64, owner:u64, grant:(u64,u64,Option<u16>,Option<u64>), initial:u32,
) -> (out:(usize,u32))
    ensures out.0 <= samples.len(), out.0 + out.1 == initial,
{
    let mut i = 0;
    let mut accepted = 0;
    let mut remaining = initial;
    while i < samples.len()
        invariant i <= samples.len(), accepted <= i, accepted + remaining == initial,
        decreases samples.len() - i,
    {
        let (guard,retired,request,expired) = samples[i];
        let (matched,next) = dispatch_guarded_egress_consumption(
            principal,guard,retired,request,owner,grant,expired,Some(remaining),
        );
        if matched.is_some() {
            assert(remaining > 0);
            accepted += 1;
        }
        remaining = next.unwrap();
        i += 1;
    }
    (accepted,remaining)
}

/// Apply the store's retention rule to the cleared owner's selected entry.
/// A cleared session entry can no longer authorize or spend an egress use.
fn dispatch_after_owner_session_clear(
    principal:u64, guard:Option<u64>, retired:Option<u64>,
    request:(u64,u64,u16), grant:(u64,u64,Option<u16>,Option<u64>),
    session_only:bool, expired:bool, remaining:Option<u32>,
) -> (out:(Option<(u64,Option<u32>)>,Option<u32>))
    ensures session_only ==> out == (None,remaining),
{
    if !crate::allowance_usage::retain_after_session_clear(session_only) {
        return (None,remaining);
    }
    dispatch_guarded_egress_consumption(
        principal,guard,retired,request,principal,grant,expired,remaining,
    )
}

/// Given the previous count captured by the atomic update, only the last
/// close clears an entry owned by the disconnecting principal.
fn retain_allowance_after_connection_close(
    previous: Result<usize,usize>, disconnecting:u64, owner:u64, session_only:bool,
) -> (retained:bool)
    ensures retained == !(previous == Ok(1usize) && disconnecting == owner && session_only),
{
    crate::session_close::cleanup_owner(previous, disconnecting) != Some(owner)
        || crate::allowance_usage::retain_after_session_clear(session_only)
}

/// Carry the owner-scoped last-close decision into lookup of an existing
/// entry. A peer disconnect cannot revoke this owner's session allowance.
fn dispatch_after_connection_close(
    previous:Result<usize,usize>, disconnecting:u64, owner:u64,
    principal:u64, guard:Option<u64>, retired:Option<u64>,
    request:(u64,u64,u16), grant:(u64,u64,Option<u16>,Option<u64>),
    session_only:bool, expired:bool, remaining:Option<u32>,
) -> (out:(Option<(u64,Option<u32>)>,Option<u32>))
    ensures out == if !(previous == Ok(1usize) && disconnecting == owner && session_only)
        && guard.is_some() && retired!=Some(principal) && principal==owner
        && !expired && remaining!=Some(0) && grant.3.is_none()
        && grant.0==request.0 && grant.1==request.1
        && (grant.2.is_none() || grant.2==Some(request.2)) {
            (Some((guard.unwrap(),remaining)), match remaining {
                None => None, Some(count) => Some((count - 1) as u32),
            })
        } else { (None,remaining) },
{
    if !retain_allowance_after_connection_close(previous,disconnecting,owner,session_only) {
        return (None,remaining);
    }
    dispatch_guarded_egress_consumption(
        principal,guard,retired,request,owner,grant,expired,remaining,
    )
}

}
