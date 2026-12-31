//! Correlate operator replies with the exact attempted profile writes.
use crate::{consent_identity, consent_reply::{self, Decision, Destination, Writer}};
use vstd::prelude::*;

verus! {

/// Separate storage failures from an unexpected principal, action or scope.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Error { Retired, Binding, Destination, Storage(u8) }

struct Profile<'a> {
    principal:&'a [u8],action:&'a [u8],scope:Destination<&'a [u8]>,failure:Option<u8>,
    calls:Vec<(&'a [u8],&'a [u8],Destination<&'a [u8]>)>,
}

impl<'a> Profile<'a> {
    closed spec fn result(&self,p:&[u8],a:&[u8],d:Destination<&[u8]>) -> Result<(),Error> {
        if p@ != self.principal@ || a@ != self.action@ || d != self.scope {Err(Error::Binding)}
        else {match self.failure {Some(e) => Err(Error::Storage(e)),None => Ok(())}}
    }

    fn write(&mut self,p:&'a [u8],a:&'a [u8],d:Destination<&'a [u8]>) -> (r:Result<(),Error>)
        ensures final(self).calls@ == old(self).calls@.push((p,a,d)), r == old(self).result(p,a,d),
    {
        self.calls.push((p,a,d));
        if p != self.principal || a != self.action {return Err(Error::Binding);}
        assert(p@ =~= self.principal@ && a@ =~= self.action@);
        match (d,self.scope) {
            (Destination::Hosted(x),Destination::Hosted(y)) => {
                if x != y {return Err(Error::Binding);} assert(x@ =~= y@); assert(x == y);
            },
            (Destination::AstridWorkspace,Destination::AstridWorkspace) => {},
            _ => return Err(Error::Binding),
        }
        match self.failure {Some(e) => Err(Error::Storage(e)),None => Ok(())}
    }
}

impl<'a> Writer<&'a [u8],&'a [u8],&'a [u8]> for Profile<'a> {
    type Error = Error;
    closed spec fn attempts(&self) -> Seq<(&'a [u8],&'a [u8],Destination<&'a [u8]>)> {self.calls@}
    closed spec fn permits(&self,p:&'a [u8],a:&'a [u8],d:Destination<&'a [u8]>,r:Result<(),Error>) -> bool {
        r == self.result(p,a,d)
    }
    fn hosted(&mut self,p:&'a [u8],a:&'a [u8],path:&'a [u8]) -> Result<(),Error> {
        self.write(p,a,Destination::Hosted(path))
    }
    fn workspace(&mut self,p:&'a [u8],a:&'a [u8]) -> Result<(),Error> {
        self.write(p,a,Destination::AstridWorkspace)
    }
}

fn answer<'a>(principal:&'a [u8],owner:u128,stamped:Option<&[u8]>,stamped_owner:Option<u128>,request:&[u8],response:Option<&[u8]>,wire:&[u8],
    owner_guard:Result<(),()>,caller:Result<Option<u128>,()>,responder:Result<Option<u128>,()>,
    action:&'a [u8],target:Result<Destination<&'a [u8]>,Error>,profile:&mut Profile<'a>)
    -> (out:Option<Result<Decision,Error>>)
    ensures ({
        let matched = stamped matches Some(p) && p@ == principal@ && stamped_owner == Some(owner)
            && (response matches Some(actual) && actual@ == request@);
        let decision = consent_reply::scope(wire@);
        &&& final(profile).calls@ == match target {
            Ok(d) if matched && owner_guard.is_ok() && caller.is_ok() && responder.is_ok() && decision == Decision::Always => old(profile).calls@.push((principal,action,d)),
            _ => old(profile).calls@,
        }
        &&& out == if !matched {None} else if owner_guard.is_err() || caller.is_err() || responder.is_err() {Some(Err(Error::Retired))} else if decision != Decision::Always {Some(Ok(decision))}
            else {Some(match target {Err(e) => Err(e),Ok(d) => match old(profile).result(principal,action,d) {
                Ok(()) => Ok(Decision::Always),Err(e) => Err(e)
            }})}
    }),
{
    if !consent_identity::matches_response(principal,owner,request,stamped,stamped_owner,response) {return None;}
    let Some(held) = consent_reply::admit(owner_guard,
        || -> (r:Result<Option<u128>,()>) ensures r == caller { caller },
        || -> (r:Result<Option<u128>,()>) ensures r == responder { responder }) else {return Some(Err(Error::Retired));};
    assert(held.guards() == (owner_guard.unwrap(),caller.unwrap(),responder.unwrap()));
    Some(held.apply_from(&wire,
        |selected: &&[u8]| -> (projected: &[u8]) ensures projected == *selected { *selected },
        principal,action,target,profile))
}

/// Persistent write trace for two signed envelopes. The model executes registry transitions and
/// computes profile eligibility independently for both envelope observations.
fn signed_answer<'a>(
    principal:&'a [u8], owner:u128, stamped:Option<&[u8]>, stamped_owner:Option<u128>,
    request:&[u8], response:Option<&[u8]>,
    owner_guard:Result<(),()>,caller:&crate::hosted_device_profile::SignedLookup,
    responder:&crate::hosted_device_profile::SignedLookup, wire:&[u8],
    action:&'a [u8], target:Result<Destination<&'a [u8]>,Error>, profile:&mut Profile<'a>,
) -> (out:Option<Result<Decision,Error>>)
    ensures ({
        let matched = stamped matches Some(p) && p@ == principal@ && stamped_owner == Some(owner)
            && (response matches Some(actual) && actual@ == request@);
        let live = owner_guard.is_ok() && caller.permitted() && responder.permitted();
        let decision = consent_reply::scope(wire@);
        &&& final(profile).calls@ == match target {
            Ok(d) if matched && live && decision == Decision::Always =>
                old(profile).calls@.push((principal,action,d)),
            _ => old(profile).calls@,
        }
        &&& out == if !matched {None} else if !live {Some(Err(Error::Retired))}
            else if decision != Decision::Always {Some(Ok(decision))}
            else {Some(match target {Err(e) => Err(e), Ok(d) =>
                match old(profile).result(principal,action,d) {
                    Ok(()) => Ok(Decision::Always), Err(e) => Err(e),
                }
            })}
    }),
{
    answer(principal,owner,stamped,stamped_owner,request,response,wire,owner_guard,caller.admission(),responder.admission(),
        action,target,profile)
}

/// On the wire, only session consent can install a session grant. A lone
/// responder generation still routes through the profile transaction.
fn session_generation_route(bytes:&[u8], generation:u128) -> (r:crate::consent_reply::SessionRoute)
    ensures r == if bytes@ == b"approve_session"@ { crate::consent_reply::SessionRoute::CheckProfile }
        else { crate::consent_reply::SessionRoute::Skip },
{
    assert(b"approve"@.len() != b"approve_session"@.len());
    let decision = crate::consent_reply::classify(bytes);
    crate::consent_reply::session_route::<u128,u128>(decision,(None,None),(None,Some(generation)))
}

/// The reply only succeeds if its selected session write succeeds.
fn session_reply_result(
    wire:&[u8], caller:(Option<u64>,Option<u128>), responder:(Option<u64>,Option<u128>),
    direct:Result<(),u64>, profiled:Result<(),u64>,
) -> (out:Result<Decision,u64>)
    ensures ({
        let decision = crate::consent_reply::scope(wire@);
        let write = if caller.0.is_none() && caller.1.is_none()
            && responder.0.is_none() && responder.1.is_none() { direct } else { profiled };
        out == if decision == Decision::Session && write.is_err() {
            Err(write.unwrap_err())
        } else { Ok(decision) }
    }),
{
    let decision = crate::consent_reply::classify(wire);
    let route = crate::consent_reply::session_route(decision,caller,responder);
    crate::consent_reply::apply_session(route, (direct,profiled), Ok(()),
        |result:(Result<(),u64>,Result<(),u64>)| -> (r:Result<(),u64>) ensures r == result.0 { result.0 },
        |result:(Result<(),u64>,Result<(),u64>)| -> (r:Result<(),u64>) ensures r == result.1 { result.1 },
    )?;
    Ok(decision)
}

/// A stamped command reply runs the store operation only after both
/// device observations admit the same profile.
fn profiled_session_reply_result<E:Copy>(
    wire:&[u8], caller:(Option<u64>,Option<u128>), responder:(Option<u64>,Option<u128>),
    current:[bool;2], write:Result<(),E>, rejected:E,
) -> (out:Result<Decision,E>)
    ensures ({
        let decision = crate::consent_reply::scope(wire@);
        let stamped = caller.0.is_some() || caller.1.is_some()
            || responder.0.is_some() || responder.1.is_some();
        out == if decision == Decision::Session && stamped && !(current[0] && current[1]) {
            Err(rejected)
        } else if decision == Decision::Session && write.is_err() {
            Err(write.unwrap_err())
        } else { Ok(decision) }
    }),
{
    let decision = crate::consent_reply::classify(wire);
    let route = crate::consent_reply::session_route(decision,caller,responder);
    crate::consent_reply::apply_session(route, write, Ok(()),
        |install:Result<(),E>| -> (r:Result<(),E>) ensures r == install { install },
        |install:Result<(),E>| -> (r:Result<(),E>)
            ensures r == if current[0] && current[1] { install } else { Err(rejected) },
        {
            let written = crate::profile_command::on_current_profile(
                current,[false,true],
                |profile:&[bool;2], second:bool| -> (ok:bool)
                    ensures ok == if second { profile[1] } else { profile[0] },
                { if second { profile[1] } else { profile[0] } },
                |_: [bool;2]| -> (result:Result<(),E>) ensures result == install { install },
            );
            match written {
                Some(result) => result,
                None => Err(rejected),
            }
        },
    )?;
    Ok(decision)
}

/// A matched and admitted command reply preserves the chosen session outcome.
fn answer_with_session_write<'a>(
    principal:&'a [u8], owner:u128, stamped:Option<&[u8]>, stamped_owner:Option<u128>,
    request:&[u8], response:Option<&[u8]>, wire:&[u8],
    owner_guard:Result<(),()>, caller:Result<Option<u128>,()>, responder:Result<Option<u128>,()>,
    action:&'a [u8], target:Result<Destination<&'a [u8]>,Error>, profile:&mut Profile<'a>,
    session_stamps:((Option<u64>,Option<u128>),(Option<u64>,Option<u128>)),
    current:[bool;2], write:Result<(),Error>,
) -> (out:Option<Result<Decision,Error>>)
    ensures ({
        let matched = stamped matches Some(p) && p@ == principal@ && stamped_owner == Some(owner)
            && (response matches Some(actual) && actual@ == request@);
        let live = owner_guard.is_ok() && caller.is_ok() && responder.is_ok();
        let decision = consent_reply::scope(wire@);
        let has_stamp = session_stamps.0.0.is_some() || session_stamps.0.1.is_some()
            || session_stamps.1.0.is_some() || session_stamps.1.1.is_some();
        &&& final(profile).calls@ == match target {
            Ok(d) if matched && live && decision == Decision::Always =>
                old(profile).calls@.push((principal,action,d)),
            _ => old(profile).calls@,
        }
        &&& out == if !matched { None } else if !live { Some(Err(Error::Retired)) }
            else { Some(match decision {
                Decision::Session if has_stamp && !(current[0] && current[1]) => Err(Error::Retired),
                Decision::Session => match write { Ok(()) => Ok(decision), Err(e) => Err(e) },
                Decision::Always => match target {
                    Err(e) => Err(e),
                    Ok(d) => match old(profile).result(principal,action,d) {
                        Ok(()) => Ok(decision), Err(e) => Err(e),
                    },
                },
                _ => Ok(decision),
            }) }
    }),
{
    match answer(principal,owner,stamped,stamped_owner,request,response,wire,
        owner_guard,caller,responder,action,target,profile) {
        Some(Ok(Decision::Session)) => Some(profiled_session_reply_result(
            wire,session_stamps.0,session_stamps.1,current,write,Error::Retired,
        )),
        other => other,
    }
}

/// The selected command allowance is forwarded without substituting its
/// owner, command family, or workspace, under the original retirement guard.
fn install_command_session_grant(
    owner:u64, family:u64, workspace:u64, guard:u64, retired:Option<u64>,
    write:Result<(),Error>,
) -> (out:Result<(u64,(u64,u64,u64)),Error>)
    ensures out == if retired==Some(owner) { Err(Error::Retired) }
        else { match write {
            Ok(()) => Ok((guard,(owner,family,workspace))),
            Err(e) => Err(e),
        } },
{
    crate::allowance_usage::insert_for_owner(&guard,(owner,family,workspace),
        |_:&u64, grant:&(u64,u64,u64)| -> (closed:bool) ensures closed == (retired==Some(grant.0)),
        { retired==Some(grant.0) },
        |_:&(u64,u64,u64)| -> (error:Error) ensures error == Error::Retired,
        { Error::Retired },
        |held:&u64, grant:(u64,u64,u64)| -> (stored:Result<(u64,(u64,u64,u64)),Error>)
            ensures stored == match write { Ok(()) => Ok((*held,grant)), Err(e) => Err(e) },
        { match write { Ok(()) => Ok((*held,grant)), Err(e) => Err(e) } },
    )
}

/// Compose the selected session route with guarded insertion. A successful
/// receipt carries the exact stored command grant and pre-insertion guard.
fn stored_command_session_reply(
    wire:&[u8], caller:(Option<u64>,Option<u128>), responder:(Option<u64>,Option<u128>),
    current:[bool;2], owner:u64, family:u64, workspace:u64, guard:u64,
    retired:Option<u64>, write:Result<(),Error>,
) -> (out:Result<Option<(u64,(u64,u64,u64))>,Error>)
    ensures ({
        let session = consent_reply::scope(wire@) == Decision::Session;
        let stamped = caller.0.is_some() || caller.1.is_some()
            || responder.0.is_some() || responder.1.is_some();
        out == if !session { Ok(None) }
            else if (stamped && !(current[0] && current[1])) || retired==Some(owner) {
                Err(Error::Retired)
            } else {
                match write {
                    Ok(()) => Ok(Some((guard,(owner,family,workspace)))),
                    Err(e) => Err(e),
                }
            }
    }),
{
    let decision = consent_reply::classify(wire);
    let route = consent_reply::session_route(decision,caller,responder);
    let insertion = |()| -> (stored:Result<(u64,(u64,u64,u64)),Error>)
        ensures stored == if retired==Some(owner) { Err(Error::Retired) }
            else { match write {
                Ok(()) => Ok((guard,(owner,family,workspace))),
                Err(e) => Err(e),
            } },
    {
        install_command_session_grant(owner,family,workspace,guard,retired,write)
    };
    consent_reply::apply_session(route, (), Ok(None),
        |()| -> (result:Result<Option<(u64,(u64,u64,u64))>,Error>)
            ensures result == if retired==Some(owner) { Err(Error::Retired) } else {
                match write { Ok(()) => Ok(Some((guard,(owner,family,workspace)))), Err(e) => Err(e) }
            },
        { Ok(Some(insertion(())?)) },
        |()| -> (result:Result<Option<(u64,(u64,u64,u64))>,Error>)
            ensures result == if !(current[0] && current[1]) || retired==Some(owner) {
                Err(Error::Retired)
            } else {
                match write { Ok(()) => Ok(Some((guard,(owner,family,workspace)))), Err(e) => Err(e) }
            },
        {
            let stored = crate::profile_command::on_current_profile(
                current,[false,true],
                |profile:&[bool;2], second:bool| -> (ok:bool)
                    ensures ok == if second { profile[1] } else { profile[0] },
                { if second { profile[1] } else { profile[0] } },
                |_: [bool;2]| -> (result:Result<(u64,(u64,u64,u64)),Error>)
                    ensures result == if retired==Some(owner) { Err(Error::Retired) }
                        else { match write {
                            Ok(()) => Ok((guard,(owner,family,workspace))),
                            Err(e) => Err(e),
                        } },
                { insertion(()) },
            );
            match stored {
                Some(result) => Ok(Some(result?)),
                None => Err(Error::Retired),
            }
        },
    )
}

/// The builder receives all original command-scope fields. When its
/// projection is faithful, the checked store call receives that exact record.
fn install_built_command_grant(
    owner:u64, family:u64, workspace:u64, session_only:bool,
    expected:(u64,u64,u64,bool), refusal:Error,
) -> (out:Result<(),Error>)
    ensures out == if expected == (owner,family,workspace,session_only) {
        Ok(())
    } else { Err(refusal) },
{
    consent_reply::install_command_allowance(owner,family,workspace,session_only,
        |p:u64, f:u64, w:u64, s:bool| -> (grant:(u64,u64,u64,bool))
            ensures grant == (p,f,w,s),
        { (p,f,w,s) },
        |grant:(u64,u64,u64,bool)| -> (result:Result<(),Error>)
            ensures result == if grant==expected { Ok(()) } else { Err(refusal) },
        { if grant==expected { Ok(()) } else { Err(refusal) } },
    )
}

/// Inserting the admitted command grant changes only its owner and allowance key.
fn store_command_bucket(
    grant:(u64,u64,u64,u64), prior:Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>,
) -> (after:Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>)
    ensures after@ == prior@.insert((grant.0,grant.1),grant),
{
    crate::allowance_usage::insert_selected(grant,
        |entry:&(u64,u64,u64,u64)| -> (key:(u64,u64)) ensures key==(entry.0,entry.1),
        { (entry.0,entry.1) },
        |key:(u64,u64), entry:(u64,u64,u64,u64)| -> (updated:Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>)
            ensures updated@ == prior@.insert(key,entry),
        { Ghost(prior@.insert(key,entry)) },
    )
}

/// A rejected insertion preserves the prior map. A successful insertion
/// changes only the selected allowance ID in the admitted owner's bucket.
fn store_guarded_command_bucket(
    grant:(u64,u64,u64,u64), guard:u64, retired:Option<u64>,
    prior:Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>, write_error:Option<Error>,
) -> (out:Result<Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>,Error>)
    ensures out == if retired==Some(grant.0) { Err(Error::Retired) }
        else { match write_error {
            Some(error) => Err(error),
            None => Ok(Ghost(prior@.insert((grant.0,grant.1),grant))),
        } },
{
    crate::allowance_usage::insert_for_owner(&guard,grant,
        |_:&u64, entry:&(u64,u64,u64,u64)| -> (closed:bool)
            ensures closed == (retired==Some(entry.0)),
        { retired==Some(entry.0) },
        |_:&(u64,u64,u64,u64)| -> (error:Error) ensures error==Error::Retired,
        { Error::Retired },
        |_:&u64, entry:(u64,u64,u64,u64)|
            -> (updated:Result<Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>,Error>)
            ensures updated == match write_error {
                Some(error) => Err(error),
                None => Ok(Ghost(prior@.insert((entry.0,entry.1),entry))),
            },
        {
            match write_error {
                Some(error) => Err(error),
                None => Ok(store_command_bucket(entry,prior)),
            }
        },
    )
}

/// A writer error leaves the original bucket state in service. A successful
/// write preserves every other owner/allowance key, including absent keys.
fn apply_command_bucket_write(
    grant:(u64,u64,u64,u64), guard:u64, retired:Option<u64>,
    prior:Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>, write_error:Option<Error>,
) -> (out:(Result<(),Error>,Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>))
    ensures ({
        let key = (grant.0,grant.1);
        &&& out.0 == if retired==Some(grant.0) { Err(Error::Retired) }
            else { match write_error { Some(error) => Err(error), None => Ok(()) } }
        &&& out.1@ == if out.0.is_ok() { prior@.insert(key,grant) } else { prior@ }
        &&& forall|other:(u64,u64)| other != key ==>
            #[trigger] out.1@.contains_key(other) == prior@.contains_key(other)
        &&& forall|other:(u64,u64)| other != key && prior@.contains_key(other) ==>
            #[trigger] out.1@[other] == prior@[other]
    }),
{
    let (status,after) = match store_guarded_command_bucket(grant,guard,retired,prior,write_error) {
        Ok(after) => (Ok(()),after),
        Err(error) => (Err(error),prior),
    };
    (status,after)
}

/// The next guarded insertion cannot overwrite a different owner's grant,
/// whether it succeeds, observes retirement, or reports a write failure.
fn second_command_write_preserves_first_owner(
    first:(u64,u64,u64,u64), next:(u64,u64,u64,u64), guard:u64,
    retired:Option<u64>, prior:Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>,
    write_error:Option<Error>,
) -> (out:(Result<(),Error>,Ghost<Map<(u64,u64),(u64,u64,u64,u64)>>))
    requires first.0 != next.0,
    ensures out.1@.contains_key((first.0,first.1)),
        out.1@[(first.0,first.1)] == first,
        out.0.is_ok() ==> out.1@.contains_key((next.0,next.1))
            && out.1@[(next.0,next.1)] == next,
{
    let (first_status,after_first) = apply_command_bucket_write(first,guard,None,prior,None);
    assert(first_status.is_ok());
    let (status,after_next) = apply_command_bucket_write(next,guard,retired,after_first,write_error);
    proof {
        assert(after_first@.contains_key((first.0,first.1)));
        assert(after_next@.contains_key((first.0,first.1)));
        assert(after_next@[(first.0,first.1)] == after_first@[(first.0,first.1)]);
    }
    (status,after_next)
}

/// The proof's audit observation distinguishes a store denial from session approval.
fn recorded_command_reply(decision:Decision, written:Result<(),Error>)
    -> (out:Result<Decision,Error>)
    ensures out == match written { Err(error) => Err(error), Ok(()) => Ok(decision) },
{
    consent_reply::finish_write(match written { Ok(()) => Ok(decision), Err(error) => Err(error) },
        |reply:Result<Decision,&Error>| -> (observed:Decision)
            ensures observed == match reply { Err(_) => Decision::Deny, Ok(scope) => scope },
        { match reply { Err(_) => Decision::Deny, Ok(scope) => scope } },
    )
}

/// The explicit command outcome owns the only audit slot; a later
/// fallback cannot claim it regardless of the writer's result.
fn command_reply_claims_audit_once(decision:Decision, written:Result<(),Error>)
    -> (out:(Result<(Decision,bool),Error>,bool))
    ensures out.0 == match written {
        Ok(()) => Ok((decision,true)),
        Err(error) => Err(error),
    }, !out.1,
{
    let mut decided = false;
    let claimed = consent_reply::claim_decision(&mut decided);
    let response = consent_reply::finish_write(match written { Ok(()) => Ok(decision), Err(error) => Err(error) },
        |reply:Result<Decision,&Error>| -> (observed:(Decision,bool))
            ensures observed == (match reply { Err(_) => Decision::Deny, Ok(scope) => scope },claimed),
        { (match reply { Err(_) => Decision::Deny, Ok(scope) => scope },claimed) },
    );
    let fallback = consent_reply::claim_decision(&mut decided);
    (response,fallback)
}

/// Committed and queued deliveries both retain the exact selected outcome.
fn command_audit_delivery(
    allowed_to_block:bool, receipt:Option<u64>, decision:Decision,
) -> (out:(Option<u64>,Decision))
    ensures out == if allowed_to_block { (receipt,decision) } else { (None,decision) },
{
    consent_reply::record_decision(allowed_to_block,receipt,decision,
        |selected:Decision, prompt:u64| -> (r:(Option<u64>,Decision))
            ensures r == (Some(prompt),selected),
        { (Some(prompt),selected) },
        |selected:Decision| -> (r:(Option<u64>,Decision))
            ensures r == (None,selected),
        { (None,selected) },
    )
}

/// The command result and audit path agree for every reply. The committed
/// record carries the original prompt receipt, even when the write fails.
fn command_reply_commits_its_observed_outcome(
    decision:Decision, written:Result<(),Error>, receipt:u64,
) -> (out:(Result<(Option<u64>,Decision),Error>,bool))
    ensures out.0 == match written {
        Ok(()) => Ok((Some(receipt),decision)),
        Err(error) => Err(error),
    }, !out.1,
{
    let mut decided = false;
    let claimed = consent_reply::claim_decision(&mut decided);
    assert(claimed);
    let response = consent_reply::finish_write(match written { Ok(()) => Ok(decision), Err(error) => Err(error) },
        |reply:Result<Decision,&Error>| -> (recorded:(Option<u64>,Decision))
            ensures recorded == (Some(receipt),match reply {
                Ok(scope) => scope,
                Err(_) => Decision::Deny,
            }),
        {
            let observed = match reply { Ok(scope) => scope, Err(_) => Decision::Deny };
            command_audit_delivery(true,Some(receipt),observed)
        },
    );
    let fallback = consent_reply::claim_decision(&mut decided);
    (response,fallback)
}

fn require_exact_approval_wait_event<'a,E>(
    event: &'a E, principal: &[u8], owner: u128, request: &[u8],
    stamp: impl FnOnce(&'a E) -> (Option<&'a [u8]>,Option<u128>,Option<&'a [u8]>),
) -> (out: Option<&'a E>)
    requires stamp.requires((event,)),
    ensures out matches Some(selected) ==> selected == event && exists|bytes: &[u8], response: &[u8]|
        #[trigger] stamp.ensures((event,),(Some(bytes),Some(owner),Some(response)))
        && bytes@ == principal@ && response@ == request@,
{
    consent_identity::accept_event(event,principal,owner,request,stamp)
}


}
