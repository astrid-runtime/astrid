//! Admit the exact payload selected by the daemon's native launch gate.

use vstd::prelude::*;

verus! {

/// Announce custody before waiting for release with the same owned target.
#[cfg(any(target_os = "linux", verus_keep_ghost))]
pub(crate) fn announce_then<T, E, A: FnOnce() -> Result<(), E>, W: FnOnce(T) -> E>(
    target: T,
    announce: A,
    wait: W,
) -> (out: E)
    requires
        announce.requires(()),
        wait.requires((target,)),
    ensures exists|sent: Result<(), E>| #[trigger] announce.ensures((), sent)
        && match sent {
            Err(error) => out == error,
            Ok(()) => wait.ensures((target,), out),
        },
{
    match announce() {
        Ok(()) => wait(target),
        Err(error) => error,
    }
}

/// Retry a descriptor execution only on a selected failure, with the same file.
#[cfg(any(target_os = "linux", verus_keep_ghost))]
pub(crate) fn exec_pinned<T, E, X: FnOnce(&T) -> E, D: FnOnce(&E) -> bool, R: FnOnce(T) -> E>(
    target: T,
    exec: X,
    retryable: D,
    retry: R,
) -> (out: E)
    requires
        exec.requires((&target,)),
        forall|error: E| #[trigger] exec.ensures((&target,), error) ==> retryable.requires((&error,)),
        retry.requires((target,)),
    ensures exists|error: E| #[trigger] exec.ensures((&target,), error)
        && (retryable.ensures((&error,), false) && out == error
            || retryable.ensures((&error,), true) && retry.ensures((target,), out)),
{
    let error = exec(&target);
    if retryable(&error) {
        retry(target)
    } else {
        error
    }
}

pub(crate) fn exec_after_release<P, A, E, D: FnOnce() -> E, X: FnOnce(P, A) -> E>(
    observed: Result<u8, E>,
    release: u8,
    program: P,
    arguments: A,
    deny: D,
    exec: X,
) -> (out: E)
    requires
        observed == Ok(release) ==> exec.requires((program, arguments)),
        observed.is_ok() && observed != Ok(release) ==> deny.requires(()),
    ensures
        match observed {
            Ok(byte) if byte == release => exec.ensures((program, arguments), out),
            Ok(_) => deny.ensures((), out),
            Err(error) => out == error,
        },
{
    match observed {
        Ok(byte) if byte == release => exec(program, arguments),
        Ok(_) => deny(),
        Err(error) => error,
    }
}

}
