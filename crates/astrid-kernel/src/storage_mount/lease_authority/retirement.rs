//! Bind registry removal and cleanup to the drained lease.

use vstd::prelude::*;

verus! {

/// Select cleanup after a gate-specific drain. The removal adapter
/// returns true only when it removes the selected registry entry, or
/// when the issuing registry has already been destroyed.
pub(crate) fn cleanup_target<'a, I, L, Remove>(
    id: &I,
    lease: &'a L,
    remove: Remove,
) -> (target: Option<&'a L>)
    where Remove: FnOnce(&I, &L) -> bool,
    requires remove.requires((id, lease)),
    ensures
        target.is_some() ==> target == Some(lease),
        remove.ensures((id, lease), target.is_some()),
{
    if remove(id, lease) { Some(lease) } else { None }
}

/// Run cleanup only on the exact lease released by registry removal.
/// The result describes whether the cleanup callback was invoked.
pub(crate) fn cleanup_after_removal<I, L, Remove, Cleanup>(
    id: &I,
    lease: &L,
    remove: Remove,
    cleanup: Cleanup,
) -> (invoked: bool)
    where Remove: FnOnce(&I, &L) -> bool, Cleanup: FnOnce(&L),
    requires
        remove.requires((id, lease)),
        cleanup.requires((lease,)),
    ensures
        remove.ensures((id, lease), invoked),
        invoked ==> cleanup.ensures((lease,), ()),
{
    if let Some(target) = cleanup_target(id, lease, remove) {
        cleanup(target);
        true
    } else {
        false
    }
}

/// Consume the native listener before making exit observable to waiters.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn close_listener<L, E, Close, Signal>(
    listener: L,
    exit: E,
    close: Close,
    signal: Signal,
)
    where Close: FnOnce(L), Signal: FnOnce(E),
    requires
        close.requires((listener,)),
        close.ensures((listener,), ()) ==> signal.requires((exit,)),
    ensures close.ensures((listener,), ()), signal.ensures((exit,), ()),
{
    close(listener);
    signal(exit);
}

}
