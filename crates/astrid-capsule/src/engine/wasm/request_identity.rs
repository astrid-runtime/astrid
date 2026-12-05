//! Resolve a borrowed connection before disclosing a field of its host-owned identity.
use vstd::prelude::*;

verus! {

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
