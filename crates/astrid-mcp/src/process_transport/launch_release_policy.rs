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

pub(crate) fn publish_then_release<S, E, L: Launch<S, E>, B: FnOnce(&S) -> Result<(), E>>(
    launch: &mut L,
    scope: &S,
    bind: B,
) -> (out: Result<(), E>)
    requires bind.requires((scope,)),
    ensures exists|bound: Result<(), E>| #[trigger] bind.ensures((scope,), bound)
        && match bound {
            Err(error) => out == Err(error) && final(launch).history() == old(launch).history(),
            Ok(()) => final(launch).history() == old(launch).history().push(Step::Publish(*scope, out))
                && out.is_err()
                || final(launch).history() == old(launch).history()
                    .push(Step::Publish(*scope, Ok(()))).push(Step::Release(*scope, out)),
        },
{
    bind(scope)?;
    launch.publish(scope)?;
    launch.release(scope)
}

/// Admit the exact parked process only at a live lifetime observation.
pub(crate) fn release_if_live<P, R, E, F: FnOnce(P) -> Result<R, E>>(
    process: P,
    live: bool,
    stopped: E,
    release: F,
) -> (out: Result<R, E>)
    requires live ==> release.requires((process,)),
    ensures if live { release.ensures((process,), out) } else { out == Err(stopped) },
{
    if live {
        release(process)
    } else {
        Err(stopped)
    }
}

}
