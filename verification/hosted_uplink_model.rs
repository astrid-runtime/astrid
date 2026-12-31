//! Compose descriptor lookup with tracked admission and the enqueue arguments.
//! The runtime supplies the store-local registry, guard and channel.
use crate::{guest_uplink, principal_invocation_state::PrincipalInvocation};
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
struct Descriptor<'a> { id: u128, name: &'a str, platform: &'a str }

spec fn duplicate(a: Descriptor, b: Descriptor) -> bool {
    a.name@ == b.name@ && a.platform@ == b.platform@
}

fn register<'a>(entries: &mut Vec<Descriptor<'a>>, d: Descriptor<'a>, limit: usize)
    -> (ok: bool)
    ensures
        ok == (old(entries).len() < limit &&
            forall|i:int| 0 <= i < old(entries).len() ==> !duplicate(#[trigger] old(entries)@[i], d)),
        final(entries)@ == if ok { old(entries)@.push(d) } else { old(entries)@ },
{
    let same = |a: &Descriptor, b: &Descriptor| -> (same: bool)
        ensures same == duplicate(*a,*b),
    { guest_uplink::same_endpoint(a.name,a.platform,b.name,b.platform) };
    let ghost before = entries@;
    let outcome = guest_uplink::register(entries,d,limit,same);
    if outcome.is_ok() {
        assert forall|i:int| 0 <= i < before.len() implies !duplicate(#[trigger] before[i],d) by {
            assert(same.ensures((&before[i],&d),false));
        }
    }
    outcome.is_ok()
}

fn tracked_send<'a>(tracker: &mut PrincipalInvocation, entries: &[Descriptor<'a>],
    requested: u128, user: &'a str, content: &'a str)
    -> (receipt: Option<(u128,&'a str,&'a str,&'a str,usize)>)
    ensures
        final(tracker).active_count() == old(tracker).active_count(),
        final(tracker).is_retired() == old(tracker).is_retired(),
        receipt.is_some() == (!old(tracker).is_retired() && old(tracker).active_count() < usize::MAX
            && exists|i:int| 0 <= i < entries.len() && (#[trigger] entries@[i]).id == requested),
        receipt matches Some(r) ==> exists|i:int| 0 <= i < entries.len() &&
            (#[trigger] entries@[i]).id == requested &&
            r == (requested, entries@[i].platform, user, content, (old(tracker).active_count() + 1) as usize) &&
            forall|j:int| 0 <= j < i ==> (#[trigger] entries@[j]).id != requested,
{
    if !tracker.begin() { return None; }
    let identify = |d:&Descriptor| -> (id:u128) ensures id == d.id, { d.id };
    let enqueue = |held: &&PrincipalInvocation, d: &Descriptor<'a>, event: (&'a str,&'a str)|
        -> (r:(u128,&'a str,&'a str,&'a str,usize))
        ensures r == (d.id,d.platform,event.0,event.1,held.active_count()),
    { (d.id,d.platform,event.0,event.1,held.active()) };
    let result = guest_uplink::send(&*tracker,entries,requested,(user,content),identify,enqueue);
    if result.is_none() {
        assert forall|j:int| 0 <= j < entries.len() implies (#[trigger] entries@[j]).id != requested by {
            assert(guest_uplink::skipped(identify,&entries@[j],requested));
        }
    } else {
        let ghost r = result.unwrap();
        let ghost i = choose|i:int| 0 <= i < entries.len()
            && #[trigger] identify.ensures((&entries@[i],),requested)
            && enqueue.ensures((&&*tracker,&entries@[i],(user,content)),r)
            && forall|j:int| 0 <= j < i ==> #[trigger] guest_uplink::skipped(identify,&entries@[j],requested);
        assert forall|j:int| 0 <= j < i implies (#[trigger] entries@[j]).id != requested by {
            assert(guest_uplink::skipped(identify,&entries@[j],requested));
        }
        assert(entries@[i].id == requested);
        assert(enqueue.ensures((&&*tracker,&entries@[i],(user,content)),r));
    }
    tracker.finish();
    result
}

fn require_registered_uplink_id<D,G,I,E,Identity,Register>(
    descriptor: D, admission: Result<G,E>, identity: Identity, register: Register,
) -> (out: Result<I,E>)
    where Identity: FnOnce(&D) -> I, Register: FnOnce(&G,D) -> Result<(),E>,
    requires identity.requires((&descriptor,)),
        admission matches Ok(guard) ==> register.requires((&guard,descriptor)),
    ensures forall|id: I| out == Ok(id) ==> identity.ensures((&descriptor,),id)
        && (admission matches Ok(g) && register.ensures((&g,descriptor),Ok(()))),
{
    guest_uplink::publish(descriptor,admission,identity,register)
}


fn require_same_uplink_policy_endpoint<C: Copy,N,P,D,E,Check,Build>(
    capsule: C, endpoint: (N,N), profile: P, check: Check, denied: E, build: Build,
) -> (out: Result<D,E>)
    where Check: FnOnce(C,&(N,N)) -> bool, Build: FnOnce(C,(N,N),P) -> Result<D,E>,
    requires check.requires((capsule,&endpoint)), build.requires((capsule,endpoint,profile)),
    ensures forall|descriptor: D| out == Ok(descriptor) ==>
        check.ensures((capsule,&endpoint),true)
            && build.ensures((capsule,endpoint,profile),Ok(descriptor)),
{
    guest_uplink::prepare(capsule,endpoint,profile,Some(check),denied,build)
}


fn require_exact_uplink_queue_message<G,D,C,M,E,Build,Enqueue>(
    guard: &G, descriptor: &D, event: (String,String), channel: Option<C>,
    unavailable: E, build: Build, enqueue: Enqueue,
) -> (out: Result<bool,E>)
    where Build: FnOnce(&D,(String,String)) -> M, Enqueue: FnOnce(&G,C,M) -> bool,
    requires
        channel.is_some() ==> build.requires((descriptor,event)),
        channel matches Some(c) ==> forall|m: M|
            #[trigger] build.ensures((descriptor,event),m) ==> enqueue.requires((guard,c,m)),
    ensures match channel {
        None => out == Err(unavailable),
        Some(c) => exists|m: M, queued: bool|
            #[trigger] build.ensures((descriptor,event),m)
            && #[trigger] enqueue.ensures((guard,c,m),queued) && out == Ok(queued),
    },
{
    guest_uplink::enqueue_message(guard,descriptor,event,channel,unavailable,build,enqueue)
}


fn require_exact_uplink_message_fields<D,I>(
    descriptor: &D, event: (String,String),
    identify: impl FnOnce(&D) -> I, platform: impl FnOnce(&D) -> String,
) -> (out: guest_uplink::MessageFields<I>)
    requires identify.requires((descriptor,)), platform.requires((descriptor,)),
    ensures identify.ensures((descriptor,),out.uplink_id),
        platform.ensures((descriptor,),out.platform),
        out.platform_user_id == event.0,
        out.content == event.1,
{
    guest_uplink::message_fields(descriptor,event,identify,platform)
}


fn require_uplink_registration_fields<C,S,P,E>(
    capsule: C, endpoint: (String,String), profile: P,
    source: impl FnOnce(C) -> Result<S,E>,
) -> (out: Result<guest_uplink::RegistrationFields<S,P>,E>)
    requires source.requires((capsule,)),
    ensures match out {
        Ok(fields) => fields.name == endpoint.0 && fields.platform == endpoint.1
            && fields.profile == profile && source.ensures((capsule,),Ok(fields.source)),
        Err(error) => source.ensures((capsule,),Err(error)),
    },
{
    guest_uplink::registration_fields(capsule,endpoint,profile,source)
}


}
