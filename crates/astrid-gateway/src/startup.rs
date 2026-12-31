//! Retain one gateway's audit observers through revocation hydration.
use vstd::prelude::*;

verus! {
pub(super) struct Pending<'a, S, O> { state: &'a S, observers: O }
pub(super) struct Ready<'a, S, O> { state: &'a S, observers: O }

pub(super) fn begin<'a, S, O, T, C, F>(
    state: &'a S, capture: C, hydrate: F,
) -> (out: (Pending<'a,S,O>, T))
    where C: FnOnce(&'a S) -> O, F: FnOnce(&'a S) -> T,
    requires capture.requires((state,)), hydrate.requires((state,)),
    ensures out.0.subject() == state,
        capture.ensures((state,),out.0.observers()),
        hydrate.ensures((state,),out.1),
{
    let observers = capture(state);
    (Pending { state, observers }, hydrate(state))
}

impl<'a, S, O> Pending<'a,S,O> {
    pub(super) closed spec fn subject(self) -> &'a S { self.state }
    pub(super) closed spec fn observers(self) -> O { self.observers }

    pub(super) fn finish<E>(self, result: Result<(), E>) -> (out: Result<Ready<'a,S,O>, E>)
        ensures match result {
            Ok(()) => out matches Ok(ready) && ready.subject() == self.subject()
                && ready.observers() == self.observers(),
            Err(error) => out == Err(error),
        },
    {
        match result {
            Ok(()) => Ok(Ready { state: self.state, observers: self.observers }),
            Err(error) => Err(error),
        }
    }
}

impl<'a, S, O> Ready<'a,S,O> {
    pub(super) closed spec fn subject(self) -> &'a S { self.state }
    pub(super) closed spec fn observers(self) -> O { self.observers }

    pub(super) fn start<T, F>(self, start: F) -> (out: (&'a S, T))
        where F: FnOnce(&'a S, O) -> T,
        requires start.requires((self.subject(), self.observers())),
        ensures out.0 == self.subject(),
            start.ensures((self.subject(), self.observers()),out.1),
    {
        (self.state, start(self.state, self.observers))
    }
}
}
