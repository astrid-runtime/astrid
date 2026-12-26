//! Disclosure for a borrowed slot in a fixed store and socket-liveness observation.
use crate::device_session_phase::poll_live;
use crate::principal_binding::matches_pair;
use crate::request_identity::{resolve, observe, project, Field, Source};
use vstd::prelude::*;

verus! {

/// The two guest operations select distinct projections of the same identity.
/// The registry observation is independent of the socket and may contain a
/// conflicting entry for the same slot, including after a socket is retired.
fn read_field(borrowed:u32, typed_slot:u32, signed:bool, acquired:bool, retired:bool, socket:(u128,u128),
    alias:&[u8], uid:&[u8;32], forward:Option<&[u8;32]>, reverse:Option<&[u8]>,
    registered_slot:u32, registered:Option<(u128,u128)>, owner:bool)
    -> (out:Result<Option<u128>,()>)
    ensures out == if borrowed != typed_slot { Err(()) } else {
        let bound = (forward matches Some(current) && current@ == uid@)
            && (reverse matches Some(current) && current@ == alias@);
        let identity = if signed { if acquired && !retired && bound {Some(socket)} else {None} }
            else if borrowed == registered_slot {registered} else {None};
        Ok(match identity {Some(pair)=>Some(if owner {pair.0} else {pair.1}),None=>None})
    },
{
    let field=if owner {Field::Owner} else {Field::Principal};
    let render=|pair:(u128,u128)| -> (v:u128)
        ensures v == if owner {pair.0} else {pair.1},
        {
            project(field,&pair,
                |p:&(u128,u128)| -> (v:u128) ensures v==p.0 {p.0},
                |p:&(u128,u128)| -> (v:u128) ensures v==p.1 {p.1})
        };
    let bound=matches_pair(alias,uid,forward,reverse);
    resolve(borrowed,
        |slot:u32| -> (r:Result<Source<u128>,()>)
            ensures r == if slot != typed_slot {Err(())}
                else if signed {Ok(Source::Signed(if acquired && !retired && bound {
                    Some(if owner {socket.0} else {socket.1})
                } else {None}))}
                else {Ok(Source::Registered)},
        {
            if slot != typed_slot {return Err(());}
            if !signed {return Ok(Source::Registered);}
            let held=if acquired {Some((retired,socket))} else {None};
            let value=observe(held, |s:&(bool,(u128,u128))| -> (v:Option<u128>)
                ensures v == if !bound || s.0 {None} else {Some(if owner {s.1.0} else {s.1.1})},
                {
                    if !bound { return None; }
                    poll_live(s.0, || -> (field:u128)
                        ensures field == if owner {s.1.0} else {s.1.1}
                        { render(s.1) })
                });
            Ok(Source::Signed(value))
        },
        |slot:u32| -> (r:Option<u128>)
            ensures r == if slot!=registered_slot {None} else {
                match registered {Some(pair)=>Some(if owner {pair.0} else {pair.1}),None=>None}
            },
        {
            if slot!=registered_slot {return None;}
            match registered {Some(pair)=>Some(render(pair)),None=>None}
        },
    )
}

fn require_signed_identity_refusal<I,U,B,L,T>(
    identity: &I, uid: U,
    bind: impl FnOnce(&I,U) -> Option<B>,
    hold_live: impl FnOnce() -> Option<L>,
    render: impl FnOnce(&I,&B,&L) -> T,
) -> (out: Option<T>)
    requires bind.requires((identity,uid)), hold_live.requires(()),
        forall|b:B,l:L| #[trigger] bind.ensures((identity,uid),Some(b))
            && #[trigger] hold_live.ensures((),Some(l)) ==> render.requires((identity,&b,&l)),
    ensures out.is_none() ==> bind.ensures((identity,uid),None)
        || hold_live.ensures((),None),
{
    crate::request_identity::project_live(identity,uid,bind,hold_live,render)
}

fn require_signed_poll_refusal<I,U,B,L,S,T>(
    identity: &I, uid: U, stream: S,
    bind: impl FnOnce(&I,U) -> Option<B>,
    hold_live: impl FnOnce() -> Option<L>,
    poll: impl FnOnce(S,&B,&L) -> T,
) -> (out: Option<T>)
    requires bind.requires((identity,uid)), hold_live.requires(()),
        forall|b:B,l:L| #[trigger] bind.ensures((identity,uid),Some(b))
            && #[trigger] hold_live.ensures((),Some(l)) ==> poll.requires((stream,&b,&l)),
    ensures out.is_none() ==> bind.ensures((identity,uid),None) || hold_live.ensures((),None),
{
    crate::request_identity::poll_socket(identity,uid,stream,bind,hold_live,poll)
}

fn require_retirement_priority<C,T>(
    context: C,
    retirement: impl FnOnce(C) -> (C,bool),
    work: impl FnOnce(C) -> T,
) -> (out: Option<T>)
    requires retirement.requires((context,)),
        forall|next: C| #[trigger] retirement.ensures((context,),(next,false))
            ==> work.requires((next,)),
    ensures out.is_none() ==> exists|next: C|
        #[trigger] retirement.ensures((context,),(next,true)),
{
    crate::device_session_phase::poll_retirement_first(context,retirement,work)
}

/// An open receiver retained by a projection bars acknowledgement exactly when
/// its channel belongs to a matching serving slot in the registry snapshot.
/// Channel identity and the native watch receiver count are adapter inputs.
fn certify_registry<'a,F>(entries:&mut [crate::device_session_phase::Entry<u64>],
    owner:&'a str,key:&'a str,generation:Option<u128>,closed:F,Ghost(open):Ghost<Set<u64>>)
    -> (out:Option<crate::device_session_phase::DeviceRetirement<'a>>)
    where F:Fn(&u64)->bool,
    requires forall|j:int| 0<=j<old(entries).len() ==> old(entries)@[j].phase.consistent(),
        forall|s:&u64| #[trigger] closed.requires((s,)),
        forall|s:&u64,v:bool| #[trigger] closed.ensures((s,),v) ==> v == !open.contains(*s),
    ensures out matches Some(r) ==> r.identity()==(owner,key)
            && r.scope()==crate::device_session_phase::RetirementScope::Registration(generation),
        out.is_none() == exists|j:usize| j<old(entries).len() &&
            #[trigger] crate::device_session_phase::target(old(entries)@[j as int],owner,key,crate::device_session_phase::RetirementScope::Registration(generation)) &&
            open.contains(old(entries)@[j as int].signal),
{
    use crate::device_session_phase::{RetirementScope, target};
    let ghost original = entries@;
    let batch = crate::hosted_device_profile::retire_exact_session_channel(entries, owner, key, generation);
    let ghost scope = RetirementScope::Registration(generation);
    let ghost handles = batch.handles();
    let receipt = batch.certify(closed);
    proof {
        if receipt.is_some() {
            assert forall|j: usize| j < original.len() && #[trigger] target(original[j as int], owner, key, scope)
                implies !open.contains(original[j as int].signal) by {
                let channel = original[j as int].signal;
                assert(handles.contains(channel));
                let k = choose|k: int| 0 <= k < handles.len() && handles[k] == channel;
                assert(closed.ensures((&handles[k],), true));
            }
        } else {
            let k = choose|k: int| 0 <= k < handles.len() && closed.ensures((&handles[k],), false);
            let channel = handles[k];
            assert(handles.contains(channel));
            let j = choose|j: int| 0 <= j < original.len()
                && (#[trigger] original[j]).signal == channel && original[j].owner@ == owner@
                && original[j].phase.bound() == Some(key@) && original[j].phase.generation() == generation;
            assert(target(original[j], owner, key, scope));
            assert(exists|i: usize| i < original.len() && #[trigger] target(original[i as int], owner, key, scope)
                && open.contains(original[i as int].signal)) by { assert(j as usize as int == j); }
        }
    }
    receipt
}

/// The channel adapter reports the number of live receivers. The same
/// zero-count check used by the runtime feeds the exact drain certificate.
fn certify_registry_receiver_counts<'a, Count>(
    entries: &mut [crate::device_session_phase::Entry<u64>],
    owner: &'a str, key: &'a str, generation: Option<u128>, count: Count,
    receivers: Ghost<Map<u64, usize>>,
) -> (out: Option<crate::device_session_phase::DeviceRetirement<'a>>)
    where Count: Fn(&u64) -> usize + Copy,
    requires
        forall|i: int| 0 <= i < old(entries).len() ==> old(entries)@[i].phase.consistent(),
        forall|channel: &u64| #[trigger] count.requires((channel,)),
        forall|channel: &u64, n: usize| #[trigger] count.ensures((channel,), n)
            ==> receivers@.contains_key(*channel) && receivers@[*channel] == n,
    ensures
        out matches Some(receipt) ==> receipt.identity() == (owner, key)
            && receipt.scope() == crate::device_session_phase::RetirementScope::Registration(generation)
            && (forall|i: int| 0 <= i < old(entries).len()
                && #[trigger] crate::device_session_phase::target(old(entries)@[i], owner, key,
                    crate::device_session_phase::RetirementScope::Registration(generation))
                ==> receivers@.contains_key(old(entries)@[i].signal) && receivers@[old(entries)@[i].signal] == 0),
{
    let ghost original = entries@;
    let batch = crate::hosted_device_profile::retire_exact_session_channel(entries, owner, key, generation);
    let ghost channels = batch.handles();
    let closed = |signal: &u64| -> (drained: bool)
        requires count.requires((signal,)),
        ensures receivers@.contains_key(*signal), drained == (receivers@[*signal] == 0),
    { crate::device_session_phase::receivers_drained(count(signal)) };
    let receipt = batch.certify(closed);
    proof {
        if let Some(certified) = &receipt {
            assert(certified.scope() == crate::device_session_phase::RetirementScope::Registration(generation));
            assert forall|i: int| 0 <= i < original.len()
                && #[trigger] crate::device_session_phase::target(original[i], owner, key,
                    crate::device_session_phase::RetirementScope::Registration(generation))
                implies receivers@.contains_key(original[i].signal) && receivers@[original[i].signal] == 0 by {
                assert(channels.contains(original[i].signal));
                let j = choose|j: int| 0 <= j < channels.len() && channels[j] == original[i].signal;
                assert(closed.ensures((&channels[j],), true));
            }
        }
    }
    receipt
}

enum PublicationResult { WriteFailed, Pending, SyncFailed, Acknowledged(String,Option<u128>) }

/// Exercise the exact filename, updated profile, removed fingerprint, retired
/// channels and directory-barrier argument on the successful management path.
fn acknowledge_removal<F,W,S>(directory:u64,owner:&str,key:&str,generation:Option<u128>,profile:u64,write_ok:bool,sync_ok:bool,write:W,sync:S,
    entries:&mut [crate::device_session_phase::Entry<u64>],closed:F,Ghost(open):Ghost<Set<u64>>)
    -> (result:(PublicationResult,Ghost<(u64,String)>))
    where F:Fn(&u64)->bool, W:FnOnce(&(u64,String),&u64)->Result<(),()>, S:FnOnce(&(u64,String))->Result<(),()>,
    requires forall|j:int| 0<=j<old(entries).len() ==> old(entries)@[j].phase.consistent(),
        forall|s:&u64| #[trigger] closed.requires((s,)),
        forall|s:&u64,v:bool| #[trigger] closed.ensures((s,),v) ==> v == !open.contains(*s),
        forall|at:&(u64,String)| at.0==directory && at.1@==owner@+".toml"@ ==> #[trigger] write.requires((at,&profile)),
        forall|at:&(u64,String),r:Result<(),()>| #[trigger] write.ensures((at,&profile),r) ==> r.is_ok()==write_ok,
        forall|at:&(u64,String)| at.0==directory && at.1@==owner@+".toml"@ ==> #[trigger] sync.requires((at,)),
        forall|at:&(u64,String),r:Result<(),()>| #[trigger] sync.ensures((at,),r) ==> r.is_ok()==sync_ok,
    ensures ({
        let out=result.0;
        let at=result.1@;
        let pending=exists|j:usize| j<old(entries).len() &&
            #[trigger] crate::device_session_phase::target(old(entries)@[j as int],owner,key,crate::device_session_phase::RetirementScope::Registration(generation)) &&
            open.contains(old(entries)@[j as int].signal);
        let write_result:Result<(),()>=if out is WriteFailed {Err(())} else {Ok(())};
        &&& at.0==directory && at.1@==owner@+".toml"@
            && write.ensures((&at,&profile),write_result)
            && (out is SyncFailed ==> sync.ensures((&at,),Err(())))
            && (out is Acknowledged ==> sync.ensures((&at,),Ok(())))
        &&& (out is WriteFailed)==!write_ok
        &&& (out is Pending)==(write_ok && pending)
        &&& (out is SyncFailed)==(write_ok && !pending && !sync_ok)
        &&& (out is Acknowledged)==(write_ok && !pending && sync_ok)
        &&& out matches PublicationResult::Acknowledged(id,certified) ==> id@==key@ && certified==generation
            && (forall|i: int| 0 <= i < old(entries).len()
                && (#[trigger] old(entries)@[i]).owner@ == owner@
                && old(entries)@[i].phase.bound() == Some(key@)
                && old(entries)@[i].phase.generation() == generation
                ==> !open.contains(old(entries)@[i].signal))
    }),
{
    let ghost original = entries@;
    let target=(directory,crate::profile_name::filename(owner));
    let ghost at=target;
    let published=match crate::published_removal::PublishedRemoval::publish(target,(owner,key,generation),&profile,write) {
        Ok(p)=>p,Err(())=>{ assert(write.ensures((&at,&profile),Err(()))); return (PublicationResult::WriteFailed,Ghost(at)); },
    };
    let subject=published.subject();
    let receipt=match certify_registry(entries,subject.0,subject.1,subject.2,closed,Ghost(open)) {
        Some(r)=>r,None=>return (PublicationResult::Pending,Ghost(at)),
    };
    use crate::published_removal::RemovalConfirmationError;
    use crate::device_session_phase::DeviceRetirement;
    proof {
        assert forall|i: int| 0 <= i < original.len()
            && (#[trigger] original[i]).owner@ == owner@
            && original[i].phase.bound() == Some(key@)
            && original[i].phase.generation() == generation
            implies !open.contains(original[i].signal) by {
            let slot = i as usize;
            assert(slot as int == i);
            assert(crate::device_session_phase::target(original[slot as int], owner, key,
                crate::device_session_phase::RetirementScope::Registration(generation)));
        }
    }
    let certified_generation = receipt.certifies_generation(generation);
    assert(certified_generation && receipt.covers_registration(generation));
    let outcome=match published.confirm_matching(
        receipt,
        |subject: &(&str,&str,Option<u128>), candidate: &DeviceRetirement<'_>| -> (matched: bool)
            ensures matched == (subject.0@ == candidate.identity().0@
                && subject.1@ == candidate.identity().1@
                && candidate.covers_registration(subject.2)),
        { candidate.certifies_subject(subject.0,subject.1,subject.2) },
        sync,
    ) {
        Err(RemovalConfirmationError::ReceiptMismatch)=>{ assert(false); return (PublicationResult::SyncFailed,Ghost(at)); },
        Err(RemovalConfirmationError::Barrier(()))=>PublicationResult::SyncFailed,
        Ok(confirmed)=>{
            assert(confirmed.scope()==crate::device_session_phase::RetirementScope::Registration(generation));
            let certified = confirmed.certifies_generation(generation);
            assert(certified);
            PublicationResult::Acknowledged(confirmed.key_id().to_owned(),subject.2)
        },
    };
    (outcome,Ghost(at))
}

}
