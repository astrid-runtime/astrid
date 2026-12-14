//! Bind uplink registry mutations and sends to the descriptor on this Wasmtime store.
use vstd::prelude::*;

verus! {

pub(super) enum RegistrationError { Full, Duplicate }

pub(super) fn same_endpoint(name: &str, platform: &str, other_name: &str, other_platform: &str)
    -> (same: bool) ensures same == (name@ == other_name@ && platform@ == other_platform@),
{
    name == other_name && platform == other_platform
}

/// The manifest check runs in the host before registration. Preserve the
/// registry on refusal, and append the exact descriptor exactly once on success.
pub(super) fn register<D,F>(registry: &mut Vec<D>, descriptor: D, limit: usize, same: F)
    -> (result: Result<(),RegistrationError>) where F: Fn(&D,&D) -> bool,
    requires forall|a:&D,b:&D| #[trigger] same.requires((a,b)),
    ensures
        (result matches Err(RegistrationError::Full)) == (old(registry).len() >= limit),
        result matches Err(RegistrationError::Duplicate) ==> exists|i:int| 0 <= i < old(registry).len()
            && #[trigger] same.ensures((&old(registry)@[i],&descriptor),true),
        result.is_ok() ==> forall|i:int| 0 <= i < old(registry).len() ==>
            #[trigger] same.ensures((&old(registry)@[i],&descriptor),false),
        final(registry)@ == if result.is_ok() { old(registry)@.push(descriptor) } else { old(registry)@ },
{
    if registry.len() >= limit { return Err(RegistrationError::Full); }
    let mut i = 0;
    while i < registry.len()
        invariant i <= registry.len(), registry.len() < limit, registry@ == old(registry)@,
            forall|a:&D,b:&D| #[trigger] same.requires((a,b)),
            forall|j:int| 0 <= j < i ==> #[trigger] same.ensures((&registry@[j],&descriptor),false),
        decreases registry.len() - i,
    {
        if same(&registry[i],&descriptor) { return Err(RegistrationError::Duplicate); }
        i = i.saturating_add(1);
    }
    registry.push(descriptor);
    Ok(())
}

/// Keep the guest name and hand the normalized platform to policy and build.
pub(super) fn normalize_endpoint<E>(
    name: String, platform: String, invalid: E,
    normalize: impl FnOnce(String) -> String,
    has_name: impl FnOnce(&String) -> bool,
) -> (out: Result<(String,String),E>)
    requires normalize.requires((platform,)), has_name.requires((&name,)),
    ensures forall|n: String, p: String| out == Ok((n,p)) ==>
        n == name && has_name.ensures((&name,),true)
            && normalize.ensures((platform,),p) && p@.len() > 0,
{
    let normalized = normalize(platform);
    if !has_name(&name) || normalized.is_empty() {
        return Err(invalid);
    }
    Ok((name,normalized))
}

pub(super) struct RegistrationFields<S, P> {
    pub(super) name: String,
    pub(super) platform: String,
    pub(super) source: S,
    pub(super) profile: P,
}

pub(super) fn registration_fields<C, S, P, E>(
    capsule: C, endpoint: (String,String), profile: P,
    source: impl FnOnce(C) -> Result<S,E>,
) -> (out: Result<RegistrationFields<S,P>,E>)
    requires source.requires((capsule,)),
    ensures match out {
        Ok(fields) => fields.name == endpoint.0 && fields.platform == endpoint.1
            && fields.profile == profile && source.ensures((capsule,),Ok(fields.source)),
        Err(error) => source.ensures((capsule,),Err(error)),
    },
{
    let source = source(capsule)?;
    let (name, platform) = endpoint;
    Ok(RegistrationFields { name, platform, source, profile })
}

/// Prepare a descriptor from the same endpoint observed by the policy gate.
pub(super) fn prepare<C: Copy, N, P, D, E, Check, Build>(
    capsule: C, endpoint: (N,N), profile: P, policy: Option<Check>, denied: E, build: Build,
) -> (out: Result<D,E>)
    where Check: FnOnce(C,&(N,N)) -> bool, Build: FnOnce(C,(N,N),P) -> Result<D,E>,
    requires
        policy matches Some(check) ==> check.requires((capsule,&endpoint)),
        build.requires((capsule,endpoint,profile)),
    ensures forall|descriptor: D| out == Ok(descriptor) ==>
        (policy matches Some(check) ==> check.ensures((capsule,&endpoint),true))
            && build.ensures((capsule,endpoint,profile),Ok(descriptor)),
{
    let allowed = match policy {
        Some(check) => check(capsule,&endpoint),
        None => true,
    };
    if !allowed {
        return Err(denied);
    }
    build(capsule,endpoint,profile)
}

/// Publish the selected descriptor only under a fresh device admission.
pub(super) fn publish<D, G, I, E, Identity, Register>(
    descriptor: D, admission: Result<G,E>, identity: Identity, register: Register,
) -> (out: Result<I,E>)
    where Identity: FnOnce(&D) -> I, Register: FnOnce(&G,D) -> Result<(),E>,
    requires identity.requires((&descriptor,)),
        admission matches Ok(guard) ==> register.requires((&guard,descriptor)),
    ensures match (admission,out) {
        (Err(error),Err(returned)) => returned == error,
        (Ok(guard),Ok(id)) => identity.ensures((&descriptor,),id)
            && register.ensures((&guard,descriptor),Ok(())),
        (Ok(guard),Err(error)) => register.ensures((&guard,descriptor),Err(error)),
        _ => false,
    },
{
    let guard = admission?;
    let id = identity(&descriptor);
    register(&guard,descriptor)?;
    Ok(id)
}

pub(super) struct MessageFields<I> {
    pub(super) uplink_id: I,
    pub(super) platform: String,
    pub(super) platform_user_id: String,
    pub(super) content: String,
}

/// Build the guest-controlled and descriptor-bound fields before native
/// metadata is added.
pub(super) fn message_fields<D, I>(
    descriptor: &D, event: (String,String),
    identify: impl FnOnce(&D) -> I, platform: impl FnOnce(&D) -> String,
) -> (out: MessageFields<I>)
    requires identify.requires((descriptor,)), platform.requires((descriptor,)),
    ensures identify.ensures((descriptor,),out.uplink_id),
        platform.ensures((descriptor,),out.platform),
        out.platform_user_id == event.0,
        out.content == event.1,
{
    let (platform_user_id, content) = event;
    MessageFields {
        uplink_id: identify(descriptor),
        platform: platform(descriptor),
        platform_user_id,
        content,
    }
}

/// Construct the message from the selected descriptor and exact inbound
/// fields, then enqueue it on the selected channel while holding admission.
pub(super) fn enqueue_message<G, D, C, M, E, Build, Enqueue>(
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
            && #[trigger] enqueue.ensures((guard,c,m),queued)
            && out == Ok(queued),
    },
{
    let Some(channel) = channel else {
        return Err(unavailable);
    };
    let message = build(descriptor,event);
    let queued = enqueue(guard,channel,message);
    assert(build.ensures((descriptor,event),message));
    assert(enqueue.ensures((guard,channel,message),queued));
    Ok(queued)
}

pub(super) open spec fn skipped<D,I: Fn(&D) -> u128>(identify: I, descriptor: &D, requested: u128) -> bool {
    exists|other:u128| #[trigger] identify.ensures((descriptor,),other) && other != requested
}

/// Select the first matching registered descriptor. Only that descriptor and
/// the unchanged event arguments are handed to the enqueue operation.
pub(super) fn send<G,D,E,T,I,F>(guard: G, registry: &[D], requested: u128, event: E, identify: I, enqueue: F)
    -> (outcome: Option<T>) where I: Fn(&D) -> u128, F: FnOnce(&G,&D,E) -> T,
    requires forall|d:&D| #[trigger] identify.requires((d,)),
        forall|d:&D| #[trigger] enqueue.requires((&guard,d,event)),
    ensures
        outcome matches Some(value) ==> exists|i:int| 0 <= i < registry.len()
            && #[trigger] identify.ensures((&registry@[i],),requested)
            && enqueue.ensures((&guard,&registry@[i],event),value)
            && forall|j:int| 0 <= j < i ==> #[trigger] skipped(identify,&registry@[j],requested),
        outcome.is_none() ==> forall|j:int| 0 <= j < registry.len() ==> #[trigger] skipped(identify,&registry@[j],requested),
{
    let mut i = 0;
    while i < registry.len()
        invariant i <= registry.len(), forall|d:&D| #[trigger] identify.requires((d,)),
            forall|d:&D| #[trigger] enqueue.requires((&guard,d,event)),
            forall|j:int| 0 <= j < i ==> #[trigger] skipped(identify,&registry@[j],requested),
        decreases registry.len() - i,
    {
        let descriptor = &registry[i];
        let id = identify(descriptor);
        if id == requested {
            let result = enqueue(&guard,descriptor,event);
            assert(identify.ensures((&registry@[i as int],),requested));
            return Some(result);
        }
        assert(identify.ensures((&registry@[i as int],),id));
        assert(skipped(identify,&registry@[i as int],requested));
        i = i.saturating_add(1);
    }
    None
}

}
