//! Close the native transport before releasing its exit signal.

use vstd::prelude::*;

verus! {

/// Close the native transport before making exit observable to waiters.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn close_before_release<L, E, Receipt, R, Close, Signal>(
    listener: L,
    exit: E,
    close: Close,
    signal: Signal,
) -> (result: R)
    where Close: FnOnce(L) -> Receipt, Signal: FnOnce(E, Receipt) -> R,
    requires
        close.requires((listener,)),
        forall|receipt: Receipt| close.ensures((listener,), receipt)
            ==> signal.requires((exit, receipt)),
    ensures exists|receipt: Receipt| close.ensures((listener,), receipt)
        && signal.ensures((exit, receipt), result),
{
    let receipt = close(listener);
    signal(exit, receipt)
}

/// Consume the socket and exit signal before closing either one.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn close_transport_once<L, E, Receipt, R, Close, Signal>(
    transport: &mut Option<(L, E)>, close: Close, signal: Signal,
) -> (result: Option<R>)
    where Close: FnOnce(L) -> Receipt, Signal: FnOnce(E, Receipt) -> R,
    requires (*old(transport)) matches Some((socket, exit)) ==>
        close.requires((socket,))
        && forall|receipt: Receipt| close.ensures((socket,), receipt)
            ==> signal.requires((exit, receipt)),
    ensures final(transport).is_none(),
        match *old(transport) {
            None => result.is_none(),
            Some((socket, exit)) => result matches Some(value)
                && exists|receipt: Receipt| close.ensures((socket,), receipt)
                    && signal.ensures((exit, receipt), value),
        },
{
    let (socket, exit) = transport.take()?;
    Some(close_before_release(socket, exit, close, signal))
}

/// Return the issuing lease only when its transport has been closed and
/// the corresponding completion sender has been released.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn close_bound_listener<'a, L, E, Lease, Receipt, Close, Signal>(
    transport: &mut Option<(L, E)>, lease: &'a Lease, close: Close, signal: Signal,
) -> (retired: Option<&'a Lease>)
    where Close: FnOnce(L) -> Receipt, Signal: FnOnce(E, Receipt),
    requires (*old(transport)) matches Some((socket, exit)) ==>
        close.requires((socket,))
        && forall|receipt: Receipt| close.ensures((socket,), receipt)
            ==> signal.requires((exit, receipt)),
    ensures
        final(transport).is_none(),
        match *old(transport) {
            None => retired.is_none(),
            Some((socket, exit)) => retired == Some(lease)
                && exists|receipt: Receipt| close.ensures((socket,), receipt)
                    && signal.ensures((exit, receipt), ()),
        },
{
    close_transport_once(transport, close, signal)?;
    Some(lease)
}

}
