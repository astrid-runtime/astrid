//! Resolve a borrowed connection before disclosing a field of its host-owned identity.
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(super) enum Field {
    Owner,
    Principal,
}

/// Render only the requested field of the identity selected by the caller.
pub(super) fn project<I, T>(
    field: Field, identity: &I,
    owner: impl FnOnce(&I) -> T, principal: impl FnOnce(&I) -> T,
) -> (out: T)
    requires match field {
        Field::Owner => owner.requires((identity,)),
        Field::Principal => principal.requires((identity,)),
    },
    ensures match field {
        Field::Owner => owner.ensures((identity,),out),
        Field::Principal => principal.ensures((identity,),out),
    },
{
    match field {
        Field::Owner => owner(identity),
        Field::Principal => principal(identity),
    }
}

/// Keep the acquired socket alive through the guarded identity projection.
pub(super) fn observe<S,I,P>(socket:Option<S>, project:P) -> (out:Option<I>)
    where P:FnOnce(&S)->Option<I>,
    requires forall|s:&S| #[trigger] project.requires((s,)),
    ensures match socket {
        None=>out.is_none(),
        Some(s)=>project.ensures((&s,),out),
    },
{
    let socket=socket?;
    project(&socket)
}

/// Render the selected identity under both its principal binding and the
/// selected session's retirement guard.
pub(super) fn project_live<I, U, B, L, T>(
    identity: &I, uid: U,
    bind: impl FnOnce(&I,U) -> Option<B>,
    hold_live: impl FnOnce() -> Option<L>,
    render: impl FnOnce(&I,&B,&L) -> T,
) -> (out: Option<T>)
    requires bind.requires((identity,uid)), hold_live.requires(()),
        forall|b:B,l:L| #[trigger] bind.ensures((identity,uid),Some(b))
            && #[trigger] hold_live.ensures((),Some(l)) ==> render.requires((identity,&b,&l)),
    ensures
        out.is_none() ==> bind.ensures((identity,uid),None)
            || hold_live.ensures((),None),
        forall|value:T| out == Some(value) ==> exists|b:B,l:L|
            #[trigger] render.ensures((identity,&b,&l),value)
            && hold_live.ensures((),Some(l))
            && bind.ensures((identity,uid),Some(b)),
{
    let binding = bind(identity,uid)?;
    let live = hold_live()?;
    let value = render(identity,&binding,&live);
    assert(render.ensures((identity,&binding,&live),value));
    Some(value)
}

/// Run the selected native I/O poll under both authority guards.
pub(super) fn poll_socket<I, U, B, L, S, T>(
    identity: &I, uid: U, stream: S,
    bind: impl FnOnce(&I,U) -> Option<B>,
    hold_live: impl FnOnce() -> Option<L>,
    poll: impl FnOnce(S,&B,&L) -> T,
) -> (out: Option<T>)
    requires bind.requires((identity,uid)), hold_live.requires(()),
        forall|b:B,l:L| #[trigger] bind.ensures((identity,uid),Some(b))
            && #[trigger] hold_live.ensures((),Some(l)) ==> poll.requires((stream,&b,&l)),
    ensures
        out.is_none() ==> bind.ensures((identity,uid),None) || hold_live.ensures((),None),
        forall|value:T| out == Some(value) ==> exists|b:B,l:L|
            #[trigger] poll.ensures((stream,&b,&l),value)
            && bind.ensures((identity,uid),Some(b))
            && hold_live.ensures((),Some(l)),
{
    let binding = bind(identity,uid)?;
    let live = hold_live()?;
    let value = poll(stream,&binding,&live);
    assert(poll.ensures((stream,&binding,&live),value));
    Some(value)
}

pub(super) enum Source<I> {
    Signed(Option<I>),
    Registered,
}

/// Only an ordinary typed stream may consult the per-store registration table.
/// A signed handle with no live identity is terminal, even if its slot is registered.
pub(super) fn resolve<I,E,L,R>(rep:u32, lookup:L, registered:R) -> (out:Result<Option<I>,E>)
    where L:FnOnce(u32)->Result<Source<I>,E>, R:FnOnce(u32)->Option<I>,
    requires lookup.requires((rep,)), registered.requires((rep,)),
    ensures match out {
        Err(e)=>lookup.ensures((rep,),Err(e)),
        Ok(identity)=>lookup.ensures((rep,),Ok(Source::Signed(identity))) ||
            (lookup.ensures((rep,),Ok(Source::Registered)) && registered.ensures((rep,),identity)),
    },
{
    match lookup(rep) {
        Err(error)=>Err(error),
        Ok(Source::Signed(identity))=>Ok(identity),
        Ok(Source::Registered)=>Ok(registered(rep)),
    }
}

}
