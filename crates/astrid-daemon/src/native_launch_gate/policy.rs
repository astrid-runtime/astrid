//! Admit the exact payload selected by the daemon's native launch gate.

use vstd::prelude::*;

verus! {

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
