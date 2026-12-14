//! Process token selection must bind both the creator and the capsule to the selected entry.
use crate::process_selection::{self, Selection};
use std::collections::HashMap;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_inv,obeys_key_model};
use vstd::laws_eq::obeys_concrete_eq;

verus! {
/// Every preparation uses the owner observed on this call and the command that
/// passed both policy checks and write-ahead admission.
fn persistent_spawn<P,E,M,G:crate::spawn_admission::Gate<P,E,M>>(gate:&mut G,
    names:&[String], capsule:&str, command:&str, idle:Option<u64>)
    -> (out:Result<(P,M),crate::spawn_admission::Refusal<E>>)
    ensures ({
        use crate::spawn_admission::{Check,Refusal};
        let before = old(gate).checks();
        let after = final(gate).checks();
        let count = before.len();
        let granted = exists|i:int| 0 <= i < names.len() && (#[trigger] names@[i])@ == "allow_persistent"@;
        match out {
            Ok((owner,mount)) => granted && idle != Some(0) && after == before +
                seq![Check::Principal(command@,true), Check::Host(capsule@,command@,None),
                     Check::Owner(Some(owner)), Check::Cancelled(false), Check::Audit(command@,None),
                     Check::Prepare(owner,command@,Ok(mount))],
            Err(Refusal::Prepare(error)) => granted && idle != Some(0) && exists|owner:P| after == before +
                seq![Check::Principal(command@,true), Check::Host(capsule@,command@,None),
                     Check::Owner(Some(owner)), Check::Cancelled(false), Check::Audit(command@,None),
                     Check::Prepare(owner,command@,Err(error))],
            Err(_) => after.take(count as int) == before && forall|i:int| count <= i < after.len() ==>
                !(#[trigger] after[i] is Prepare),
        }
    }),
{
    let ghost before = gate.checks();
    let out = crate::spawn_admission::authorize(gate,names,capsule,command,idle);
    let ghost observed = out;
    proof {
        use crate::spawn_admission::Check;
        match observed {
            Ok((p,m)) => assert(gate.checks() =~= before + seq![
                Check::Principal(command@,true),Check::Host(capsule@,command@,None),
                Check::Owner(Some(p)),Check::Cancelled(false),Check::Audit(command@,None),Check::Prepare(p,command@,Ok(m))]),
            Err(crate::spawn_admission::Refusal::Prepare(e)) => {
                let p = choose|p:P| gate.checks() == before.push(Check::Principal(command@,true))
                    .push(Check::Host(capsule@,command@,None)).push(Check::Owner(Some(p)))
                    .push(Check::Cancelled(false)).push(Check::Audit(command@,None)).push(Check::Prepare(p,command@,Err(e)));
                assert(gate.checks() =~= before + seq![Check::Principal(command@,true),Check::Host(capsule@,command@,None),
                    Check::Owner(Some(p)),Check::Cancelled(false),Check::Audit(command@,None),Check::Prepare(p,command@,Err(e))]);
            },
            Err(_) => { assert(gate.checks().take(before.len() as int) =~= before); },
        }
    }
    out
}

/// The quota scan counts no live rows beyond the selected owner's retained set.
fn persistent_owner_count(
    entries:&HashMap<[u8;32],Entry<bool>>, principal:&[u8],
) -> (out:(usize,usize))
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(),
    ensures out.1 <= out.0,
{
    use crate::persistent_process_quota::Charge;
    let classify = |entry:&Entry<bool>| -> (out:Charge)
        ensures out == if entry.creator@ != principal@ { Charge::Foreign }
            else if entry.target { Charge::Live }
            else { Charge::Retained },
    {
        if !crate::registry_keys::owned_by(principal,entry.creator.as_slice()) { Charge::Foreign }
        else if entry.target { Charge::Live }
        else { Charge::Retained }
    };
    let out = crate::persistent_process_quota::count(entries,classify);
    proof {
        let ghost_charges = choose|charges:Seq<Charge>| #[trigger] charges.len() <= usize::MAX
            && out.0 == charges.filter(|c:Charge| !(c is Foreign)).len()
            && out.1 == charges.filter(|c:Charge| c is Live).len();
        quota_live_subset(ghost_charges);
    }
    out
}

proof fn quota_live_subset(charges:Seq<crate::persistent_process_quota::Charge>)
    ensures charges.filter(|c:crate::persistent_process_quota::Charge| c is Live).len()
        <= charges.filter(|c:crate::persistent_process_quota::Charge| !(c is Foreign)).len(),
    decreases charges.len(),
{
    if charges.len() > 0 {
        use crate::persistent_process_quota::Charge;
        let prefix = charges.drop_last();
        let last = charges.last();
        quota_live_subset(prefix);
        assert(charges =~= prefix.push(last));
        prefix.lemma_filter_push(last,|c:Charge| c is Live);
        prefix.lemma_filter_push(last,|c:Charge| !(c is Foreign));
    }
}

/// All four observed limits must permit admission, with shutdown taking precedence.
fn persistent_registry_quota(closed:bool, entries:usize, total_limit:usize,
    retained:usize, retained_limit:usize, live:usize, live_limit:usize)
    -> (out:Result<(),crate::persistent_process_quota::Refusal>)
    ensures ({
        use crate::persistent_process_quota::Refusal;
        out == if closed { Err(Refusal::Cancelled) }
            else if entries >= total_limit || retained >= retained_limit { Err(Refusal::RegistryFull) }
            else if live >= live_limit { Err(Refusal::Quota) }
            else { Ok(()) }
    }),
{
    crate::persistent_process_quota::registry(closed,entries,total_limit)?;
    crate::persistent_process_quota::owner(retained,retained_limit,live,live_limit)
}

/// A quota refusal hands off the exact rejected candidate and reports the original refusal.
fn persistent_quota_cleanup<C,F:FnOnce(C)>(
    candidate:C, error:crate::persistent_process_quota::Refusal, cleanup:F,
) -> (out:Result<(),crate::persistent_process_quota::Refusal>)
    requires cleanup.requires((candidate,)),
    ensures cleanup.ensures((candidate,),()), out == Err(error),
{
    crate::persistent_process_quota::reject(candidate,error,cleanup)
}

/// A missing exit observation cannot retire the selected row or return a success.
fn confirmed_persistent_stop<E,T,R,F:FnOnce(u32)->R>(
    key:u32, observation:Result<Option<E>,T>, remove:F,
) -> (out:Result<(E,R),crate::process_exit_confirmation::ExitRefusal>)
    requires observation matches Ok(Some(_)) ==> remove.requires((key,)),
    ensures match observation {
        Ok(Some(exit))=>out matches Ok((record,removed)) && record==exit
            && remove.ensures((key,),removed),
        Ok(None)=>out==Err(crate::process_exit_confirmation::ExitRefusal::ChannelClosed),
        Err(_)=>out==Err(crate::process_exit_confirmation::ExitRefusal::Timeout),
    },
{
    let exit=crate::process_exit_confirmation::confirm(observation)?;
    Ok(crate::process_exit_confirmation::finish_confirmed(key,exit,remove))
}

/// A launch prelude can require a pipe without granting subsequent registry writes.
fn persistent_stdin_publication<P>(keep:Option<bool>, prelude:bool, pipe:Option<P>)
    -> (out:(bool,crate::process_stdin_custody::Stdin<P>))
    ensures out.0 == (keep == Some(true) || prelude),
        out.1 == match (keep,pipe) {
            (Some(true),Some(pipe)) => crate::process_stdin_custody::Stdin::Idle(pipe),
            _ => crate::process_stdin_custody::Stdin::Closed,
        },
{
    let required = crate::process_stdin_custody::requires_pipe(keep,prelude);
    let retained = crate::process_stdin_custody::retain_pipe(keep,pipe);
    (required,crate::process_stdin_custody::Stdin::new(retained))
}

/// A checked-out pipe is exclusive. Retirement or close prevents restoration.
fn persistent_stdin_custody<P>(pipe: P, close_during_write: bool, written: bool)
    -> (out: crate::process_stdin_custody::Stdin<P>)
    ensures out == if written && !close_during_write {
        crate::process_stdin_custody::Stdin::Idle(pipe)
    } else {
        crate::process_stdin_custody::Stdin::Closed
    },
{
    use crate::process_stdin_custody::Stdin;
    let mut slot = Stdin::new(Some(pipe));
    let selected = slot.checkout();
    assert(selected == Some(pipe));
    let competing = slot.checkout();
    assert(competing.is_none());
    if close_during_write {
        slot.close();
        let open = slot.is_open();
        assert(!open);
    }
    if let Some(selected) = selected {
        slot.finish(selected, written);
    }
    slot
}

/// Two distinct retained streams cannot be interchanged at the read boundary.
fn persistent_log_stream(
    stdout: &std::collections::VecDeque<u8>,
    stderr: &std::collections::VecDeque<u8>,
    want_stdout: bool,
) -> (out: (Vec<u8>, u64, u64))
    ensures ({
        let stream = if want_stdout { stdout@ } else { stderr@ };
        let count = if stream.len() < 8 { stream.len() as int } else { 8 };
        out.0@ == stream.subrange(0,count) && out.1 == count && out.2 == 0
    }),
{
    let selected = crate::process_log_window::select(stdout, stderr, want_stdout);
    crate::process_log_window::read(selected, 0, None, 8)
}

/// A partial pipe acquisition starts neither reader. Both complete readers get the same row.
fn persistent_log_readers(core:u64, stdout:Option<u8>, stderr:Option<u32>)
    -> (out:Option<((u64,u8),(u64,u32))>)
    ensures out == match (stdout,stderr) {
        (Some(stdout),Some(stderr)) => Some(((core,stdout),(core,stderr))),
        _ => None,
    },
{
    let pipes = crate::process_log_window::pipe_pair(stdout,stderr)?;
    Some(crate::process_log_window::start_readers(&core,pipes,
        |core:&u64, descriptor:u8| -> (out:(u64,u8)) ensures out == (*core,descriptor),
        { (*core,descriptor) },
        |core:&u64, descriptor:u32| -> (out:(u64,u32)) ensures out == (*core,descriptor),
        { (*core,descriptor) },
    ))
}

/// A native read routes only its reported prefix to the intended ring.
fn persistent_log_publish<'a>(
    stdout:&'a u8, stderr:&'a u8, want_stdout:bool, chunk:&'a [u8], count:usize,
) -> (out:Option<(&'a u8,&'a [u8])>)
    ensures if count <= chunk@.len() {
        out matches Some((target,bytes))
            && target == (if want_stdout { stdout } else { stderr })
            && bytes@ == chunk@.take(count as int)
    } else {
        out.is_none()
    },
{
    let (direction,bytes) = crate::process_log_window::route_prefix(chunk,count,want_stdout)?;
    Some((crate::process_log_window::select(stdout,stderr,direction),bytes))
}

/// Backpressure commits all of the reported bytes or leaves the original buffer intact.
fn persistent_log_backpressure(
    ring:&mut std::collections::VecDeque<u8>, chunk:&[u8], count:usize, capacity:usize,
) -> (out:Option<usize>)
    ensures ({
        if count <= chunk@.len() && old(ring)@.len() + count <= capacity {
            out == Some(0) && final(ring)@ == old(ring)@ + chunk@.take(count as int)
        } else {
            out.is_none() && final(ring)@ == old(ring)@
        }
    }),
{
    let (_,bytes) = crate::process_log_window::route_prefix(chunk,count,true)?;
    crate::process_log_window::append(ring,bytes,capacity,true)
}

/// A pipe's EOF cannot complete the other stream or bypass confirmation and cursor checks.
fn persistent_clean_eof<E>(stdout:bool, reader_stdout:bool,
    observation:Result<usize,E>, exited:bool, next:u64, end:u64) -> (out:bool)
    ensures out == (exited && stdout == reader_stdout && observation == Ok(0) && next >= end),
{
    let (mut out_eof,mut err_eof) = (false,false);
    crate::process_log_window::observe_eof(&mut out_eof,&mut err_eof,reader_stdout,observation);
    let eof = *crate::process_log_window::select(&out_eof,&err_eof,stdout);
    crate::process_log_window::drained(exited,eof,next,end)
}

/// Draining one stream cannot send its bytes to the other stream's reply.
fn persistent_log_drain(
    stdout:&mut std::collections::VecDeque<u8>,
    stderr:&mut std::collections::VecDeque<u8>,
) -> (out:(Vec<u8>,Vec<u8>))
    ensures out.0@ == old(stdout)@ && out.1@ == old(stderr)@,
        final(stdout)@.len() == 0 && final(stderr)@.len() == 0,
{
    let (mut stdout_front, mut stderr_front) = (0,0);
    crate::process_log_window::drain_pair(stdout,&mut stdout_front,stderr,&mut stderr_front)
}

struct Entry<T> { creator: Vec<u8>, package: Vec<u8>, target: T }

fn resolve<'a,T>(entries: &'a HashMap<[u8;32],Entry<T>>, key: &[u8;32],
    principal: &[u8], capsule: &[u8]) -> (out: Selection<'a,Entry<T>>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures if entries@.contains_key(*key) {
        let e = entries@[*key];
        if e.creator@ == principal@ && e.package@ == capsule@ {
            out == Selection::Owned(&e)
        } else { out == Selection::Foreign }
    } else { out == Selection::Absent },
{
    process_selection::select(entries,key,|e: &'a Entry<T>| -> (yes:bool)
        ensures yes == (e.creator@ == principal@ && e.package@ == capsule@),
    { process_selection::matches(principal,capsule,e.creator.as_slice(),e.package.as_slice()) })
}
/// Status can disclose only the exact snapshot target owned by both caller domains.
fn persistent_status(
    entries:&HashMap<[u8;32],Entry<u64>>, key:&[u8;32], principal:&[u8], capsule:&[u8],
) -> (out:Option<u64>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures out == if entries@.contains_key(*key) && entries@[*key].creator@ == principal@
            && entries@[*key].package@ == capsule@ {
        Some(entries@[*key].target)
    } else { None },
{
    process_selection::disclose(entries,key,
        |entry:&Entry<u64>| -> (owned:bool)
            ensures owned == (entry.creator@ == principal@ && entry.package@ == capsule@),
        { process_selection::matches(principal,capsule,entry.creator.as_slice(),entry.package.as_slice()) },
        |entry:&Entry<u64>| -> (reply:u64) ensures reply == entry.target,
        { entry.target },
    )
}

/// Every request independently contributes its selected row or no response.
fn persistent_status_batch(
    entries:&HashMap<[u8;32],Entry<u64>>, keys:&[[u8;32]], principal:&[u8], capsule:&[u8],
) -> (out:Vec<u64>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures ({
        let selected = keys@.map_values(|key:[u8;32]| if entries@.contains_key(key)
            && entries@[key].creator@ == principal@ && entries@[key].package@ == capsule@ {
            Some(entries@[key].target)
        } else { None });
        out@ == selected.filter(|reply:Option<u64>| reply.is_some())
            .map_values(|reply:Option<u64>| reply.unwrap())
    }),
{
    let lookup = |key:&[u8;32]| -> (reply:Option<u64>)
        ensures reply == if entries@.contains_key(*key) && entries@[*key].creator@ == principal@
            && entries@[*key].package@ == capsule@ { Some(entries@[*key].target) } else { None },
    { persistent_status(entries,key,principal,capsule) };
    let out = process_selection::disclose_many(keys,lookup);
    proof {
        let selected = keys@.map_values(|key:[u8;32]| if entries@.contains_key(key)
            && entries@[key].creator@ == principal@ && entries@[key].package@ == capsule@ {
            Some(entries@[key].target)
        } else { None });
        let observed = choose|observed:Seq<Option<u64>>| #[trigger] observed.len() == keys@.len()
            && (forall|i:int| 0 <= i < observed.len() ==> #[trigger] lookup.ensures((&keys@[i],),observed[i]))
            && out@ == observed.filter(|reply:Option<u64>| reply.is_some())
                .map_values(|reply:Option<u64>| reply.unwrap());
        assert forall|i:int| 0 <= i < keys@.len() implies observed[i] == selected[i] by {
            assert(lookup.ensures((&keys@[i],),observed[i]));
            assert(selected[i] == if entries@.contains_key(keys@[i])
                && entries@[keys@[i]].creator@ == principal@ && entries@[keys@[i]].package@ == capsule@ {
                Some(entries@[keys@[i]].target)
            } else { None });
        }
        assert(observed =~= selected);
    }
    out
}

/// The selected owned process exposes its PID only during the running phase.
fn persistent_status_snapshot(
    entries:&HashMap<[u8;32],Entry<(crate::persistent_process_snapshot::Phase,u32,Option<u8>)>>,
    key:&[u8;32], principal:&[u8], capsule:&[u8],
) -> (out:Option<crate::persistent_process_snapshot::Snapshot<u8>>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures ({
        if entries@.contains_key(*key) && entries@[*key].creator@ == principal@
            && entries@[*key].package@ == capsule@ {
            let (phase,pid,exit) = entries@[*key].target;
            out matches Some(snapshot)
                && snapshot.phase == phase
                && snapshot.pid == if phase is Running { Some(pid) } else { None }
                && snapshot.exit == if phase is Exited { exit } else { None }
        } else { out.is_none() }
    }),
{
    use crate::persistent_process_snapshot::{Phase,Snapshot};
    process_selection::disclose(entries,key,
        |entry:&Entry<(Phase,u32,Option<u8>)>| -> (owned:bool)
            ensures owned == (entry.creator@ == principal@ && entry.package@ == capsule@),
        { process_selection::matches(principal,capsule,entry.creator.as_slice(),entry.package.as_slice()) },
        |entry:&Entry<(Phase,u32,Option<u8>)>| -> (snapshot:Snapshot<u8>)
            ensures ({
                let (phase,pid,exit) = entry.target;
                snapshot.phase == phase
                    && snapshot.pid == if phase is Running { Some(pid) } else { None }
                    && snapshot.exit == if phase is Exited { exit } else { None }
            }),
        {
            let (phase,pid,exit) = entry.target;
            crate::persistent_process_snapshot::observe(phase,pid,exit,0,0)
        },
    )
}

/// Static status text is obtained from the same owned row as the projection.
fn persistent_status_identity(
    entries:&HashMap<[u8;32],Entry<(String,String,String)>>,
    key:&[u8;32], principal:&[u8], capsule:&[u8],
) -> (out:Option<(String,String,String)>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures ({
        if entries@.contains_key(*key) && entries@[*key].creator@ == principal@
            && entries@[*key].package@ == capsule@ {
            let (id,label,command) = entries@[*key].target;
            out matches Some(info) && info.0@ == id@ && info.1@ == label@ && info.2@ == command@
        } else { out.is_none() }
    }),
{
    process_selection::disclose(entries,key,
        |entry:&Entry<(String,String,String)>| -> (owned:bool)
            ensures owned == (entry.creator@ == principal@ && entry.package@ == capsule@),
        { process_selection::matches(principal,capsule,entry.creator.as_slice(),entry.package.as_slice()) },
        |entry:&Entry<(String,String,String)>| -> (info:(String,String,String))
            ensures info.0@ == entry.target.0@ && info.1@ == entry.target.1@ && info.2@ == entry.target.2@,
        { crate::persistent_process_snapshot::identity(&entry.target.0,&entry.target.1,&entry.target.2) },
    )
}

/// Status uses the owned row's spawn and last-touch observations with one clock sample.
fn persistent_status_elapsed(
    entries:&HashMap<[u8;32],Entry<(u64,u64)>>, key:&[u8;32], principal:&[u8], capsule:&[u8], now:u64,
) -> (out:Option<(u64,u64)>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures ({
        if entries@.contains_key(*key) && entries@[*key].creator@ == principal@
            && entries@[*key].package@ == capsule@ {
            let (spawned,touched) = entries@[*key].target;
            out == Some((
                if now > spawned { (now-spawned) as u64 } else { 0 },
                if now > touched { (now-touched) as u64 } else { 0 },
            ))
        } else { out.is_none() }
    }),
{
    process_selection::disclose(entries,key,
        |entry:&Entry<(u64,u64)>| -> (owned:bool)
            ensures owned == (entry.creator@ == principal@ && entry.package@ == capsule@),
        { process_selection::matches(principal,capsule,entry.creator.as_slice(),entry.package.as_slice()) },
        |entry:&Entry<(u64,u64)>| -> (elapsed:(u64,u64))
            ensures elapsed == (
                if now > entry.target.0 { (now-entry.target.0) as u64 } else { 0 },
                if now > entry.target.1 { (now-entry.target.1) as u64 } else { 0 },
            ),
        {
            crate::persistent_process_snapshot::elapsed(&now,&entry.target.0,&entry.target.1,
                |current:&u64,origin:&u64| -> (delta:u128)
                    ensures delta == if *current > *origin { (*current-*origin) as u128 } else { 0 },
                { current.saturating_sub(*origin) as u128 },
            )
        },
    )
}

/// The scan discloses exactly the rows passing both ownership and label admission.
fn persistent_list(
    entries:&HashMap<[u8;32],Entry<(bool,u64)>>, principal:&[u8], capsule:&[u8],
) -> (out:Vec<u64>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures exists|keys:Seq<[u8;32]>| #[trigger] keys.len() == out@.len()
        && keys.no_duplicates()
        && (forall|k:[u8;32]| #[trigger] entries@.contains_key(k)
            ==> keys.contains(k) == (entries@[k].creator@ == principal@
                && entries@[k].package@ == capsule@ && entries@[k].target.0))
        && (forall|i:int| 0 <= i < keys.len() ==> entries@.contains_key(#[trigger] keys[i])
            && out@[i] == entries@[keys[i]].target.1),
{
    let admits = |entry:&Entry<(bool,u64)>| -> (yes:bool)
        ensures yes == (entry.creator@ == principal@ && entry.package@ == capsule@ && entry.target.0),
    { process_selection::matches(principal,capsule,entry.creator.as_slice(),entry.package.as_slice()) && entry.target.0 };
    let project = |entry:&Entry<(bool,u64)>| -> (info:u64) ensures info == entry.target.1, { entry.target.1 };
    let out = process_selection::list(entries,admits,project);
    proof {
        let keys = choose|keys:Seq<[u8;32]>| #[trigger] keys.len() == out@.len()
            && keys.no_duplicates()
            && (forall|k:[u8;32]| entries@.contains_key(k) ==> admits.ensures((&entries@[k],),keys.contains(k)))
            && (forall|i:int| 0 <= i < keys.len() ==> entries@.contains_key(#[trigger] keys[i])
                && project.ensures((&entries@[keys[i]],),out@[i]));
        assert forall|k:[u8;32]| #[trigger] entries@.contains_key(k) implies
            keys.contains(k) == (entries@[k].creator@ == principal@
                && entries@[k].package@ == capsule@ && entries@[k].target.0) by {
            assert(admits.ensures((&entries@[k],),keys.contains(k)));
        }
        assert forall|i:int| 0 <= i < keys.len() implies entries@.contains_key(#[trigger] keys[i])
            && out@[i] == entries@[keys[i]].target.1 by {
            assert(project.ensures((&entries@[keys[i]],),out@[i]));
        }
    }
    out
}

/// A newly constructed one-shot registry has neither an owned process to
/// operate on nor a record that release can remove, regardless of the key.
fn one_shot_registry_refuses_every_target(key: &[u8; 32], principal: &[u8], capsule: &[u8])
    -> (absent: bool)
    requires obeys_key_model::<[u8; 32]>(), obeys_concrete_eq::<[u8; 32]>(),
    ensures absent,
{
    let (_, (), (), mut entries): (Option<u64>, (), (), HashMap<[u8; 32], Entry<u64>>) =
        crate::one_shot_process::fresh(
            || (), || (),
            || -> (out: HashMap<[u8; 32], Entry<u64>>)
                ensures hash_map_inv(&out), out@ == Map::empty(),
            { process_selection::empty_registry() },
        );
    let selected = resolve(&entries, key, principal, capsule) matches Selection::Absent;
    let removed = process_selection::release(&mut entries, key, |_: &Entry<u64>| true,
        |_: &Entry<u64>| false) matches process_selection::Release::Absent;
    selected && removed
}

fn typed_process_handle_keeps_its_creator(entry: Option<(u64, bool)>, principal: &str)
    -> (out: crate::spawn_admission::HandleAdmission<(u64, bool)>)
    ensures match (entry, out) {
        (None, crate::spawn_admission::HandleAdmission::Closed) => true,
        (Some((_, false)), crate::spawn_admission::HandleAdmission::Foreign) => true,
        (Some((id, true)), crate::spawn_admission::HandleAdmission::Owned(row)) => row == (id, true),
        _ => false,
    },
{
    crate::spawn_admission::admit_handle(entry, principal,
        |row: &(u64, bool), _: &str| -> (allowed: bool) ensures allowed == row.1,
        { row.1 },
    )
}

fn disclosed_process_pid(
    entry: Option<(bool, Option<u32>)>, principal: &str,
) -> (out: Option<u32>)
    ensures out == match entry { Some((true, id)) => id, _ => None },
{
    use crate::spawn_admission::HandleAdmission;
    let admitted = crate::spawn_admission::admit_handle(entry, principal,
        |row: &(bool, Option<u32>), _: &str| -> (allowed: bool)
            ensures allowed == row.0, { row.0 },
    );
    let HandleAdmission::Owned(row) = admitted else { return None; };
    crate::spawn_admission::observe_child_pid(&row,
        |row: &(bool, Option<u32>)| -> (child: Option<&Option<u32>>)
            ensures child == Some(&row.1), { Some(&row.1) },
        |child: &Option<u32>| -> (pid: Option<u32>)
            ensures pid == *child, { *child },
    )
}

/// Publication can receive only the new child's observed, nonzero PID.
fn persistent_launch_pid(child: &Option<u32>) -> (out: Option<u32>)
    ensures out == match *child { Some(pid) if pid != 0 => Some(pid), _ => None },
{
    crate::spawn_admission::persistent_child_pid(
        child,
        |observed: &Option<u32>| -> (pid: Option<u32>) ensures pid == *observed, { *observed },
    )
}

/// A transient interruption preserves the monitor's custody. Only the
/// supplied loss observation may return a lost child, with its exact error.
fn classify_monitor_wait<S>(observation: Result<S,(bool,bool)>)
    -> (out: crate::process_exit_confirmation::MonitorObservation<S,(bool,bool)>)
    ensures ({
        use crate::process_exit_confirmation::MonitorObservation;
        out == match observation {
            Ok(status) => MonitorObservation::Confirmed(status),
            Err((true,interrupted)) => MonitorObservation::Lost((true,interrupted)),
            Err((false,true)) => MonitorObservation::Retry,
            Err((false,false)) => MonitorObservation::Retire,
        }
    }),
{
    crate::process_exit_confirmation::monitor_observation(
        observation,
        |error:&(bool,bool)| -> (lost:bool) ensures lost == error.0, { error.0 },
        |error:&(bool,bool)| -> (interrupted:bool) ensures interrupted == error.1, { error.1 },
    )
}

/// The nonblocking probe preserves its exact result and binds the signal to
/// the child selected for retirement.
fn checked_retirement_probe<C,S,E,Signal:FnOnce(C)>(
    child:C, observed:Result<Option<S>,E>, signal:Signal,
) -> (result:Result<Option<S>,E>)
    requires observed == Ok(None) ==> signal.requires((child,)),
    ensures result == observed,
        result == Ok(None) ==> signal.ensures((child,),()),
{
    crate::process_exit_confirmation::signal_after_probe(child,observed,signal)
}

/// A failed blocking wait can finish only with a status from the fresh probe
/// or when that probe reports loss of custody.
fn checked_retirement_completion<S,E>(
    observed:Result<Option<S>,(E,bool)>,
) -> (done:Option<Result<S,(E,bool)>>)
    ensures done == match observed {
        Ok(Some(status)) => Some(Ok(status)),
        Err((error,true)) => Some(Err((error,true))),
        _ => None,
    },
{
    crate::process_exit_confirmation::finish_retirement_probe(
        observed,
        |error:&(E,bool)| -> (lost:bool) ensures lost == error.1, { error.1 },
    )
}

/// The direct signal path only sends to the selected nonzero child PID.
fn direct_process_signal(entry: Option<(bool, Option<u32>)>, principal: &str, sig: u8)
    -> (out: Option<Result<(), crate::signal_target::DeliveryError<u8>>>)
    ensures out == match entry {
        Some((true, Some(pid))) => Some(if pid == 0 {
            Err(crate::signal_target::DeliveryError::Closed)
        } else if pid > i32::MAX {
            Err(crate::signal_target::DeliveryError::InvalidPid)
        } else { Ok(()) }),
        _ => None,
    },
{
    let pid = disclosed_process_pid(entry, principal)?;
    Some(crate::signal_target::deliver(pid, sig,
        |_: i32, _: u8| -> (sent: bool) ensures !sent, { false },
        |sent_pid: i32, sent_signal: u8| -> (result: Result<(), u8>)
            requires sent_pid as int == pid as int && sent_signal == sig,
            ensures result == Ok(()),
        { Ok(()) },
    ))
}

// A selected entry with a terminal phase cannot invoke native delivery.
fn signal_running_entry(entries: &HashMap<[u8;32],Entry<(bool,u32)>>, key: &[u8;32],
    principal: &[u8], capsule: &[u8], signal:u8, delivery:Result<(),u8>)
    -> (out:Option<Result<bool,u8>>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures if entries@.contains_key(*key) && entries@[*key].creator@ == principal@
            && entries@[*key].package@ == capsule@ {
        out == Some(if entries@[*key].target.0 {
            match delivery { Ok(()) => Ok(true), Err(error) => Err(error) }
        } else { Ok(false) })
    } else { out.is_none() },
{
    let Selection::Owned(entry) = resolve(entries,key,principal,capsule) else { return None; };
    let (running,pid) = entry.target;
    Some(crate::signal_target::while_running(running,pid,signal,
        |target:u32,requested:u8| -> (result:Result<(),u8>)
            requires target == pid && requested == signal,
            ensures result == delivery,
        { delivery },
    ))
}

// The observed group and fallback outcomes are defined only for the selected
// entry's PID and requested signal. Foreign or absent entries return early.
fn signal(entries: &HashMap<[u8;32],Entry<u32>>, key: &[u8;32], principal: &[u8], capsule: &[u8],
    sig: u8, group_ok: bool, direct: Result<(),u8>) -> (out: Option<Result<(),crate::signal_target::DeliveryError<u8>>>)
    requires hash_map_inv(entries), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures if entries@.contains_key(*key) && entries@[*key].creator@ == principal@
            && entries@[*key].package@ == capsule@ {
        let pid = entries@[*key].target;
        out == Some(if pid == 0 { Err(crate::signal_target::DeliveryError::Closed) }
            else if pid > i32::MAX { Err(crate::signal_target::DeliveryError::InvalidPid) }
            else if group_ok { Ok(()) }
            else { match direct { Ok(()) => Ok(()), Err(e) => Err(crate::signal_target::DeliveryError::Send(e)) } })
    } else { out.is_none() },
{
    let Selection::Owned(entry) = resolve(entries,key,principal,capsule) else { return None; };
    let pid = entry.target;
    Some(crate::signal_target::deliver(pid,sig,|target:i32,s:u8| -> (ok:bool)
        requires target as int == pid as int && s == sig,
        ensures ok == group_ok,
    { group_ok }, |target:i32,s:u8| -> (r:Result<(),u8>)
        requires target as int == pid as int && s == sig,
        ensures r == direct,
    { direct }))
}

// Each index denotes one opaque token and its precomputed keyed digest. Even
// distinct tokens may collide. The returned entry carries the admitted target.
fn publish_child<T>(entries: &mut HashMap<[u8;32],Entry<(u8,T)>>, keys: &[[u8;32];9], candidate: Entry<T>)
    -> (out: Result<u8,Entry<T>>)
    requires hash_map_inv(old(entries)), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures hash_map_inv(final(entries)), match out {
        Ok(i) => i < 9 && !old(entries)@.contains_key(keys@[i as int])
            && (forall|j:u8| j < i ==> old(entries)@.contains_key(#[trigger] keys@[j as int]))
            && final(entries)@ == old(entries)@.insert(keys@[i as int],Entry {
                creator: candidate.creator, package: candidate.package, target: (i,candidate.target),
            }),
        Err(e) => e == candidate && final(entries)@ == old(entries)@
            && forall|i:u8| i < 9 ==> old(entries)@.contains_key(#[trigger] keys@[i as int]),
    },
{
    let ghost before = entries@;
    let mint = |i:u8| -> (token:u8) ensures token == i, { i };
    let digest = |token:&u8| -> (key:[u8;32]) requires *token < 9, ensures key == keys@[*token as int],
        { keys[*token as usize] };
    let build = |token:&u8,e:Entry<T>| -> (entry:Entry<(u8,T)>)
        ensures entry == (Entry { creator:e.creator, package:e.package, target:(*token,e.target) }),
        { Entry { creator:e.creator, package:e.package, target:(*token,e.target) } };
    let result = crate::process_publication::publish(entries,candidate,mint,digest,build);
    proof {
        match result {
            Ok(i) => {
                assert(crate::process_publication::installed(before,entries@,i,candidate,mint,digest,build));
                let attempt = choose|a:u8| a < 9 && mint.ensures((a,),i)
                    && forall|j:u8| j < a ==> #[trigger] crate::process_publication::collided(before,mint,digest,j);
                assert(attempt == i);
                assert forall|j:u8| j < i implies before.contains_key(#[trigger] keys@[j as int]) by {
                    assert(crate::process_publication::collided(before,mint,digest,j));
                    let (t,k) = choose|t:u8,k:[u8;32]| mint.ensures((j,),t) && digest.ensures((&t,),k) && before.contains_key(k);
                    assert(t == j && k == keys@[j as int]);
                }
                let (k,e) = choose|k:[u8;32],e:Entry<(u8,T)>| digest.ensures((&i,),k)
                    && !before.contains_key(k) && build.ensures((&i,candidate),e)
                    && entries@ == #[trigger] before.insert(k,e);
                assert(k == keys@[i as int]);
            },
            Err(_) => {
                assert forall|i:u8| i < 9 implies before.contains_key(#[trigger] keys@[i as int]) by {
                    assert(crate::process_publication::collided(before,mint,digest,i));
                    let (t,k) = choose|t:u8,k:[u8;32]| mint.ensures((i,),t) && digest.ensures((&t,),k) && before.contains_key(k);
                    assert(t == i && k == keys@[i as int]);
                }
            },
        }
    }
    result
}

/// The monitor receives the exact child, cleanup and token before that token
/// can reach the live registry or its failed-publication cancellation path.
fn monitor_token_for_publication<C, R, T, Reservation, Start: FnOnce(C, R, Reservation, &T)>(
    child: C, cleanup: R, reservation: Reservation, token: T, start: Start,
) -> (out: T)
    requires start.requires((child, cleanup, reservation, &token)),
    ensures out == token, start.ensures((child, cleanup, reservation, &out), ()),
{
    crate::process_publication::start_monitor(child, cleanup, reservation, token, start)
}

fn require_confirmed_stop_retirement<K, E, Entry, Receiver, Remove, Reap>(
    key: K, exit: crate::process_exit_confirmation::ConfirmedExit<E>, receiver: Receiver, remove: Remove, reap: Reap,
) -> (out: (E, Receiver))
    where Remove: FnOnce(K) -> Option<Entry>, Reap: FnOnce(Entry),
    requires remove.requires((key,)),
        forall|entry: Entry| #[trigger] remove.ensures((key,), Some(entry))
            ==> reap.requires((entry,)),
    ensures out.0 == exit.observed(), out.1 == receiver,
        remove.ensures((key,), None) || exists|entry: Entry|
            #[trigger] remove.ensures((key,), Some(entry)) && reap.ensures((entry,), ()),
{
    crate::process_exit_confirmation::retire_confirmed(key, exit, receiver, remove, reap)
}

fn require_owned_release<K: Eq + core::hash::Hash, T, E, O, L, Reap>(
    entries: &mut HashMap<K, T>, key: &K, owns: O, live: L,
    foreign: E, running: E, reap: Reap,
) -> (out: Result<(), E>)
    where O: FnOnce(&T) -> bool, L: FnOnce(&T) -> bool, Reap: FnOnce(T),
    requires hash_map_inv(old(entries)), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        old(entries)@.contains_key(*key) ==> owns.requires((&old(entries)@[*key],)),
        old(entries)@.contains_key(*key) && owns.ensures((&old(entries)@[*key],), true)
            ==> live.requires((&old(entries)@[*key],)),
        old(entries)@.contains_key(*key) && owns.ensures((&old(entries)@[*key],), true)
            && live.ensures((&old(entries)@[*key],), false)
            ==> reap.requires((old(entries)@[*key],)),
    ensures hash_map_inv(final(entries)),
        final(entries)@ != old(entries)@ ==> {
            let before = old(entries)@;
            before.contains_key(*key)
                && owns.ensures((&before[*key],), true)
                && live.ensures((&before[*key],), false)
                && final(entries)@ == before.remove(*key)
                && reap.ensures((before[*key],), ())
                && out == Ok(())
        },
{
    let outcome = crate::process_selection::release(entries, key, owns, live);
    crate::process_selection::finish_release(outcome, foreign, running, reap)
}

fn require_cancelled_stdin_checkout<Row, Pipe, Close, Dispose>(
    row: &Row, pipe: Option<Pipe>, close: Close, dispose: Dispose,
)
    where Close: FnOnce(&Row), Dispose: FnOnce(Pipe),
    requires pipe.is_some() ==> close.requires((row,)),
        pipe matches Some(checked_out) ==> dispose.requires((checked_out,)),
    ensures pipe matches Some(checked_out) ==>
        close.ensures((row,), ()) && dispose.ensures((checked_out,), ()),
{
    crate::process_stdin_custody::cancel_checkout(row, pipe, close, dispose);
}

fn require_admitted_stdin_dispatch<G, Input, R, E, Run: FnOnce(&G, Input) -> Option<Result<R, E>>>(
    admission: Result<G, E>, input: Input, run: Run, cancelled: E,
) -> (out: Result<(G, Result<R, E>), E>)
    requires admission matches Ok(guard) ==> run.requires((&guard, input)),
    ensures match admission {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok((retained, result)) && retained == guard
            && (run.ensures((&guard, input), Some(result))
                || (run.ensures((&guard, input), None) && result == Err(cancelled))),
    },
{
    crate::spawn_admission::run_admitted_stdin(admission, input, run, cancelled)
}

fn require_stdin_write_completion<P, E>(
    slot: &mut crate::process_stdin_custody::Stdin<P>, pipe: P, written: Result<(), E>, bytes: &[u8],
) -> (out: Result<usize, E>)
    ensures out == match written { Ok(()) => Ok(bytes.len()), Err(error) => Err(error) },
        *final(slot) == if written.is_ok() && *old(slot) is Writing {
            crate::process_stdin_custody::Stdin::Idle(pipe)
        } else {
            crate::process_stdin_custody::Stdin::Closed
        },
{
    crate::process_stdin_custody::complete_write(slot, pipe, written, bytes)
}

fn require_stdin_write_admission<'a, Principal, Row, E, Resolve, TooLarge>(
    id: &str, principal: &Principal, capsule: &str, bytes: &'a [u8], limit: usize,
    resolve: Resolve, too_large: TooLarge,
) -> (out: Result<(Row, &'a [u8]), E>)
    where Resolve: FnOnce(&str, &Principal, &str) -> Result<Row, E>, TooLarge: FnOnce() -> E,
    requires bytes.len() <= limit ==> resolve.requires((id, principal, capsule)),
        bytes.len() > limit ==> too_large.requires(()),
    ensures match out {
        Ok((row, payload)) => bytes.len() <= limit && payload == bytes
            && resolve.ensures((id, principal, capsule), Ok(row)),
        Err(error) => if bytes.len() > limit { too_large.ensures((), error) }
            else { resolve.ensures((id, principal, capsule), Err(error)) },
    },
{
    crate::process_stdin_custody::admit_write(id, principal, capsule, bytes, limit, resolve, too_large)
}

fn require_tracked_cleanup_completion<I, R, Dispose: FnOnce(I)>(
    injection: I, reservation: R, dispose: Dispose,
) -> (retained: R)
    requires dispose.requires((injection,)),
    ensures retained == reservation, dispose.ensures((injection,), ()),
{
    crate::process_cleanup::finish_tracked_cleanup(injection, reservation, dispose)
}

fn require_rejected_cleanup_evidence<C, S, E, Lost: FnOnce(&E) -> bool>(
    cleanup: C, observation: Result<S, E>, lost: Lost,
) -> (out: Result<crate::process_exit_confirmation::RejectedCleanup<C>, (C, E)>)
    requires observation matches Err(error) ==> lost.requires((&error,)),
    ensures match (observation, out) {
        (Ok(_), Ok(crate::process_exit_confirmation::RejectedCleanup::Exited(ready))) => ready == cleanup,
        (Err(error), Ok(crate::process_exit_confirmation::RejectedCleanup::Lost(ready))) =>
            ready == cleanup && lost.ensures((&error,), true),
        (Err(error), Err((retained, reported))) =>
            retained == cleanup && reported == error && lost.ensures((&error,), false),
        _ => false,
    },
{
    crate::process_exit_confirmation::admit_rejected_cleanup(cleanup, observation, lost)
}

fn require_prepublication_custody<C, P, E, Retire: FnOnce(C)>(
    custody: C, prepared: Result<P, E>, retire: Retire,
) -> (out: Result<(C, P), E>)
    requires prepared.is_err() ==> retire.requires((custody,)),
    ensures match prepared {
        Ok(fields) => out == Ok((custody, fields)),
        Err(error) => out == Err(error) && retire.ensures((custody,), ()),
    },
{
    crate::spawn_admission::finish_prepublication(custody, prepared, retire)
}

fn require_reserved_spawn<R, C, P, E, Authorize, Spawn>(
    reservation: Result<R, E>, command: Result<C, E>, authorize: Authorize, spawn: Spawn,
) -> (out: Result<(R, P), E>)
    where Authorize: FnOnce() -> Result<(), E>, Spawn: FnOnce(C) -> Result<P, E>,
    requires reservation.is_ok() && command.is_ok() ==> authorize.requires(()),
        match command {
            Ok(prepared) => reservation.is_ok() && authorize.ensures((), Ok(()))
                ==> spawn.requires((prepared,)),
            Err(_) => true,
        },
    ensures match reservation {
        Err(error) => out == Err(error),
        Ok(original) => match command {
            Err(error) => out == Err(error),
            Ok(prepared) => match out {
                Ok((retained, child)) => retained == original && authorize.ensures((), Ok(()))
                    && spawn.ensures((prepared,), Ok(child)),
                Err(error) => authorize.ensures((), Err(error))
                    || (authorize.ensures((), Ok(())) && spawn.ensures((prepared,), Err(error))),
            },
        },
    },
{
    crate::spawn_admission::spawn_reserved(reservation, command, authorize, spawn)
}

fn require_open_tracker_reservation<G, T, R, Closed, Reserve>(
    guard: G, tracker: &T, closed: Closed, reserve: Reserve,
) -> (out: Option<R>)
    where Closed: FnOnce(&G, &T) -> bool, Reserve: FnOnce(&G, &T) -> R,
    requires closed.requires((&guard, tracker)),
        closed.ensures((&guard, tracker), false) ==> reserve.requires((&guard, tracker)),
    ensures match out {
        Some(reservation) => closed.ensures((&guard, tracker), false)
            && reserve.ensures((&guard, tracker), reservation),
        None => closed.ensures((&guard, tracker), true),
    },
{
    crate::process_cleanup::reserve_while_open(guard, tracker, closed, reserve)
}

fn require_rejected_retirement_custody<T, C, R, Start: FnOnce(T, C, R)>(
    reservation: T, child: C, cleanup: R, start: Start,
)
    requires start.requires((reservation, child, cleanup)),
    ensures start.ensures((reservation, child, cleanup), ()),
{
    crate::process_publication::start_rejected_retirement(reservation, child, cleanup, start);
}


/// An exhausted publication can request termination only through the token
/// belonging to the monitor that received this launch's child and cleanup.
fn cancel_unpublished_monitor<C,R,T,Reservation,Start:FnOnce(C,R,Reservation,&T),Cancel:FnOnce(T)>(
    child:C, cleanup:R, reservation:Reservation, token:T, start:Start, cancel:Cancel,
)
    requires start.requires((child,cleanup,reservation,&token)), cancel.requires((token,)),
    ensures start.ensures((child,cleanup,reservation,&token),()), cancel.ensures((token,),()),
{
    let token = monitor_token_for_publication(child,cleanup,reservation,token,start);
    crate::process_reap::request_termination(token,cancel);
}

// Resolve the token just published, allowing the next caller to differ from
// the creator. The old digest map may already contain other tenants' tokens.
fn publish_then_lookup<T:Copy>(entries: &mut HashMap<[u8;32],Entry<(u8,T)>>,
    keys:&[[u8;32];9], candidate:Entry<T>, principal:&[u8], capsule:&[u8])
    -> (out:(Option<u8>,Option<T>))
    requires hash_map_inv(old(entries)), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures match out.0 {
        Some(i) => i < 9 && !old(entries)@.contains_key(keys@[i as int])
            && out.1 == if principal@ == candidate.creator@ && capsule@ == candidate.package@ {
                Some(candidate.target)
            } else { None },
        None => out.1.is_none() && final(entries)@ == old(entries)@,
    },
{
    let Ok(i) = publish_child(entries,keys,candidate) else { return (None,None); };
    let selected = match resolve(entries,&keys[i as usize],principal,capsule) {
        Selection::Owned(entry) => Some(entry.target.1),
        Selection::Foreign | Selection::Absent => None,
    };
    (Some(i),selected)
}


// The phase bit is the observation supplied under the native entry mutex.
fn release_child<T>(entries:&mut HashMap<[u8;32],Entry<(bool,T)>>, key:&[u8;32],
    principal:&[u8], capsule:&[u8]) -> (out:process_selection::Release<Entry<(bool,T)>>)
    requires hash_map_inv(old(entries)), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures hash_map_inv(final(entries)), ({
        let before = old(entries)@;
        if !before.contains_key(*key) {
            out == process_selection::Release::Absent && final(entries)@ == before
        } else {
            let e = before[*key];
            if e.creator@ != principal@ || e.package@ != capsule@ {
                out == process_selection::Release::Foreign && final(entries)@ == before
            } else if e.target.0 {
                out == process_selection::Release::Live && final(entries)@ == before
            } else {
                out == process_selection::Release::Removed(e) && final(entries)@ == before.remove(*key)
            }
        }
    }),
{
    process_selection::release(entries,key,|e:&Entry<(bool,T)>| -> (yes:bool)
        ensures yes == (e.creator@ == principal@ && e.package@ == capsule@),
    { process_selection::matches(principal,capsule,e.creator.as_slice(),e.package.as_slice()) },
        |e:&Entry<(bool,T)>| -> (yes:bool) ensures yes == e.target.0, { e.target.0 })
}

// Retirement spans every capsule of this principal. A key witness accounts
// for every entry handed to the cleanup loop, including duplicate payloads.
fn retire_principal<T>(entries:&mut HashMap<[u8;32],Entry<T>>, principal:&[u8])
    -> (removed:Vec<Entry<T>>)
    requires hash_map_inv(old(entries)), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures ({
        let before = old(entries)@;
        &&& final(entries)@ == before.restrict(before.dom().filter(|k| before[k].creator@ != principal@))
        &&& exists|keys:Seq<[u8;32]>| keys.no_duplicates() && keys.len() == removed@.len()
            && (forall|k:[u8;32]| #[trigger] before.contains_key(k) ==> (keys.contains(k) == (before[k].creator@ == principal@)))
            && (forall|i:int| 0 <= i < keys.len() ==> before.contains_key(#[trigger] keys[i]) && removed@[i] == before[keys[i]])
    }),
{
    let ghost before = entries@;
    let owns = |entry:&Entry<T>| -> (yes:bool) ensures yes == (entry.creator@ == principal@), {
        crate::registry_keys::owned_by(principal,entry.creator.as_slice())
    };
    let removed = crate::process_retirement::drain_for(entries,owns);
    proof {
        let keys = choose|keys:Seq<[u8;32]>| crate::process_retirement::retired(before,entries@,keys,removed@,owns);
        assert forall|k:[u8;32]| #[trigger] before.contains_key(k) implies
            (keys.contains(k) == (before[k].creator@ == principal@)) by {
            assert(owns.ensures((&before[k],),keys.contains(k)));
        }
        assert(entries@ =~= before.restrict(before.dom().filter(|k| before[k].creator@ != principal@)));
    }
    removed
}

// Publication and retirement share the same map. At this order an admitted
// child is either handed to its owner's cleanup or stays at the minted key.
fn publish_then_retire<T>(entries: &mut HashMap<[u8;32],Entry<(u8,T)>>,
    keys: &[[u8;32];9], candidate: Entry<T>, retiring: &[u8])
    -> (out: (Option<u8>,Vec<Entry<(u8,T)>>))
    requires hash_map_inv(old(entries)), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures match out.0 {
        Some(i) => {
            let k = keys@[i as int];
            let published = Entry { creator: candidate.creator, package: candidate.package, target: (i,candidate.target) };
            &&& i < 9 && !old(entries)@.contains_key(k)
            &&& if candidate.creator@ == retiring@ {
                !final(entries)@.contains_key(k) && out.1@.contains(published)
            } else {
                final(entries)@.contains_key(k) && final(entries)@[k] == published
            }
        },
        None => final(entries)@ == old(entries)@ && out.1@.len() == 0,
    },
{
    let Ok(i) = publish_child(entries,keys,candidate) else { return (None, Vec::new()); };
    let ghost admitted = entries@;
    let removed = retire_principal(entries,retiring);
    proof {
        let k = keys@[i as int];
        if candidate.creator@ == retiring@ {
            let removed_keys = choose|ks:Seq<[u8;32]>| ks.no_duplicates() && ks.len() == removed@.len()
                && (forall|k:[u8;32]| #[trigger] admitted.contains_key(k) ==> (ks.contains(k) == (admitted[k].creator@ == retiring@)))
                && (forall|j:int| 0 <= j < ks.len() ==> admitted.contains_key(#[trigger] ks[j]) && removed@[j] == admitted[ks[j]]);
            assert(admitted.contains_key(k));
            assert(admitted[k].creator == candidate.creator);
            assert(removed_keys.contains(k));
            let j = removed_keys.index_of(k);
            assert(removed_keys[j] == k && removed@[j] == admitted[k]);
            assert(removed@.contains(admitted[k]));
        }
    }
    (Some(i), removed)
}

struct Cleanup<T> { received: Vec<T> }

impl<T> crate::process_batch::Reaper<T> for Cleanup<T> {
    closed spec fn calls(&self) -> Seq<T> { self.received@ }
    fn reap(&mut self, entry: T) { self.received.push(entry); }
}

// Follow retirement past mutex release to the sequence of cleanup calls.
// The reaper may have received earlier batches.
fn retire_and_reap<T>(entries: &mut HashMap<[u8;32],Entry<T>>, principal: &[u8],
    cleanup: &mut Cleanup<Entry<T>>)
    requires hash_map_inv(old(entries)), obeys_key_model::<[u8;32]>(), obeys_concrete_eq::<[u8;32]>(),
    ensures ({
        let before = old(entries)@;
        let prior = old(cleanup).received@;
        let after = final(cleanup).received@;
        &&& final(entries)@ == before.restrict(before.dom().filter(|k| before[k].creator@ != principal@))
        &&& exists|keys:Seq<[u8;32]>, batch:Seq<Entry<T>>| after == prior + batch
            && keys.no_duplicates() && keys.len() == batch.len()
            && (forall|k:[u8;32]| #[trigger] before.contains_key(k) ==> (keys.contains(k) == (before[k].creator@ == principal@)))
            && (forall|i:int| 0 <= i < keys.len() ==> before.contains_key(#[trigger] keys[i]) && batch[i] == before[keys[i]])
    }),
{
    let ghost before = entries@;
    let batch = retire_principal(entries,principal);
    crate::process_batch::reap_batch(batch,cleanup);
    proof {
        let keys = choose|ks:Seq<[u8;32]>| ks.no_duplicates() && ks.len() == batch@.len()
            && (forall|k:[u8;32]| #[trigger] before.contains_key(k) ==> (ks.contains(k) == (before[k].creator@ == principal@)))
            && (forall|i:int| 0 <= i < ks.len() ==> before.contains_key(#[trigger] ks[i]) && batch@[i] == before[ks[i]]);
        assert(cleanup.received@ == old(cleanup).received@ + batch@);
    }
}

// Graceful daemon shutdown detaches every token, including two different
// tokens that refer to equal abstract values. The witness binds each callback
// to a distinct original (token, entry) pair in arbitrary map iteration order.
fn shutdown_and_reap<T>(entries: &mut HashMap<[u8;32],Entry<T>>, cleanup: &mut Cleanup<Entry<T>>)
    requires hash_map_inv(old(entries)), obeys_key_model::<[u8;32]>(),
    ensures final(entries)@ == Map::<[u8;32],Entry<T>>::empty(), ({
        let before = old(entries)@;
        let prior = old(cleanup).received@;
        let after = final(cleanup).received@;
        exists|order:Seq<([u8;32],Entry<T>)>| order.no_duplicates() && order.to_set() == before.kv_pairs()
            && after.len() == prior.len() + order.len() && after.take(prior.len() as int) == prior
            && (forall|i:int| 0 <= i < order.len() ==> after[prior.len()+i] == (#[trigger] order[i]).1)
    }),
{
    let drained = crate::process_cleanup::take_all(entries);
    crate::process_cleanup::reap_all(drained,cleanup);
    proof {
        let prior = old(cleanup).received@;
        let after = cleanup.received@;
        let order = choose|order:Seq<([u8;32],Entry<T>)>| order.no_duplicates()
            && order.to_set() == drained@.kv_pairs() && after == prior + crate::process_cleanup::values(order);
        assert(after.take(prior.len() as int) =~= prior);
        assert forall|i:int| 0 <= i < order.len() implies after[prior.len()+i] == (#[trigger] order[i]).1 by {
            assert(after[prior.len()+i] == crate::process_cleanup::values(order)[i]);
        }
    }
}

// Cancellation is tied to the detached entry's exact token, even if two
// entries have carried the same numeric PID.
fn reap_requests_only_the_detached_token<Cancel: FnOnce(u64)>(token: u64, cancel: Cancel)
    requires cancel.requires((token,)),
    ensures cancel.ensures((token,), ()),
{
    crate::process_reap::request_termination(token, cancel);
}
// Claim and undelivered cleanup consume the same custody slot. A later
// cleanup observation cannot take the mount or its admission a second time.
fn pending_projection_custody_is_consumed_once<M, P>(
    slot: &mut Option<(M, P)>,
) -> (out: Option<(M, P)>)
    ensures out == *old(slot), final(slot).is_none(),
{
    let owned = crate::capsule_candidate_ownership::take(slot);
    let again = crate::capsule_candidate_ownership::take(slot);
    assert(again.is_none());
    owned
}
// If the worker's receiver has gone away, fallback receives the original
// mount and its admission, even after the source slot has been emptied.
fn failed_projection_worker_handoff_returns_original_custody<M, P>(mount: M, permit: P)
    -> (out: Option<(M, P)>)
    ensures out == Some((mount, permit)),
{
    let mut pending = Some((mount, permit));
    let owned = crate::capsule_candidate_ownership::take(&mut pending).unwrap();
    crate::capsule_candidate_ownership::handoff_or_retain(
        owned,
        true,
        |owned: (M, P)| -> (sent: Result<(), (M, P)>)
            ensures sent == Err(owned),
        { Err(owned) },
    )
}

fn unready_projection_worker_cannot_accept_custody<T, Send: FnOnce(T) -> Result<(), T>>(
    custody: T,
    send: Send,
) -> (retained: Option<T>)
    requires forall|returned: T| send.ensures((custody,), Err(returned)) ==> returned == custody,
    ensures retained == Some(custody),
{
    crate::capsule_candidate_ownership::handoff_or_retain(custody, false, send)
}

}
