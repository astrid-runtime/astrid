//! Keep the state passed to revocation hydration bound to the serving handoff.
use vstd::prelude::*;

verus! {
pub(super) struct Pending<'a, S> { state: &'a S }
pub(super) struct Ready<'a, S> { state: &'a S }

pub(super) fn begin<'a, S, T, F>(state: &'a S, hydrate: F) -> (out: (Pending<'a,S>, T))
    where F: FnOnce(&'a S) -> T,
    requires hydrate.requires((state,)),
    ensures out.0.subject() == state, hydrate.ensures((state,),out.1),
{
    (Pending { state }, hydrate(state))
}

impl<'a, S> Pending<'a,S> {
    pub(super) closed spec fn subject(self) -> &'a S { self.state }

    pub(super) fn finish<E>(self, result: Result<(), E>) -> (out: Result<Ready<'a,S>, E>)
        ensures match result {
            Ok(()) => out matches Ok(ready) && ready.subject() == self.subject(),
            Err(error) => out == Err(error),
        },
    {
        match result {
            Ok(()) => Ok(Ready { state: self.state }),
            Err(error) => Err(error),
        }
    }
}

impl<'a, S> Ready<'a,S> {
    pub(super) closed spec fn subject(self) -> &'a S { self.state }

    pub(super) fn state(self) -> (state: &'a S)
        ensures state == self.subject(),
    { self.state }
}
}
