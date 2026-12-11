//! Decide a capability query using the requested source in the caller's registry scope.
use vstd::prelude::*;

verus! {

pub(super) fn allowed<P: Copy, S: Copy, N: Copy, C, Find, Check>(
    principal: P, source: S, name: N, find: Find, check: Check,
) -> (out: bool)
    where Find: FnOnce(P, S) -> Option<C>, Check: FnOnce(C, N) -> bool,
    requires find.requires((principal, source)),
        forall|capsule: C| #[trigger] find.ensures((principal, source), Some(capsule))
            ==> check.requires((capsule, name)),
    ensures (find.ensures((principal, source), None) && !out)
        || (exists|capsule: C| #[trigger] find.ensures((principal, source), Some(capsule))
            && check.ensures((capsule, name), out)),
{
    match find(principal, source) {
        Some(capsule) => check(capsule, name),
        None => false,
    }
}

/// Release the Store's capability snapshot only while both guards are owned.
pub(super) fn enumerate<S: Copy, T, E, O, D, Begin, Device, Snapshot>(
    captured: S, begin: Begin, device: Device, snapshot: Snapshot,
) -> (out: Result<T, E>)
    where Begin: FnOnce() -> Result<O, E>, Device: FnOnce() -> Result<D, E>,
          Snapshot: FnOnce(S) -> T,
    requires begin.requires(()), device.requires(()), snapshot.requires((captured,)),
    ensures match out {
        Ok(value) => exists|operation: O, session: D|
            #[trigger] begin.ensures((), Ok(operation)) && #[trigger] device.ensures((), Ok(session))
                && snapshot.ensures((captured,), value),
        Err(error) => begin.ensures((), Err(error))
            || (exists|operation: O| #[trigger] begin.ensures((), Ok(operation))
                && device.ensures((), Err(error))),
    },
{
    let _operation = begin()?;
    let _device = device()?;
    Ok(snapshot(captured))
}

}
