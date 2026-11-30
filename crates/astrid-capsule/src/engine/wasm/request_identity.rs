//! Resolve a borrowed connection before disclosing a field of its host-owned identity.
use vstd::prelude::*;

verus! {

/// Keep the acquired socket alive while checking its session and reading its identity.
pub(super) fn observe<S,I,R,P>(socket:Option<S>, retired:R, identity:P) -> (out:Option<I>)
    where R:FnOnce(&S)->bool, P:FnOnce(&S)->I,
    requires forall|s:&S| #[trigger] retired.requires((s,)),
        forall|s:&S| #[trigger] identity.requires((s,)),
    ensures match socket {
        None=>out.is_none(),
        Some(s)=>match out {
            None=>retired.ensures((&s,),true),
            Some(i)=>retired.ensures((&s,),false) && identity.ensures((&s,),i),
        },
    },
{
    let socket=socket?;
    if retired(&socket) {None} else {Some(identity(&socket))}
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
