//! Order the native launch release after publication of the selected scope.

use vstd::prelude::*;

verus! {

#[cfg(verus_keep_ghost)]
pub(crate) enum Step<S, E> {
    Publish(S, Result<(), E>),
    Release(S, Result<(), E>),
}

pub(crate) trait Launch<S, E> {
    spec fn history(&self) -> Seq<Step<S, E>>;

    fn publish(&mut self, scope: &S) -> (out: Result<(), E>)
        ensures final(self).history() == old(self).history().push(Step::Publish(*scope, out));

    fn release(&mut self, scope: &S) -> (out: Result<(), E>)
        ensures final(self).history() == old(self).history().push(Step::Release(*scope, out));
}

pub(crate) fn publish_then_release<S, E, L: Launch<S, E>>(
    launch: &mut L,
    scope: &S,
) -> (out: Result<(), E>)
    ensures
        final(launch).history() == old(launch).history().push(Step::Publish(*scope, out))
            && out.is_err()
        || final(launch).history() == old(launch).history()
            .push(Step::Publish(*scope, Ok(()))).push(Step::Release(*scope, out)),
{
    launch.publish(scope)?;
    launch.release(scope)
}

}
