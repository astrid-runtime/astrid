//! Preserve the event and the guard selected by the publication adapter.

use vstd::prelude::*;

verus! {

#[allow(clippy::manual_map)] // Verify the match directly without a library contract.
pub(super) fn admit<E, G>(event: E, guard: Option<G>) -> (out: Option<(E, G)>)
    ensures out == match guard { Some(g) => Some((event, g)), None => None },
{
    match guard {
        Some(g) => Some((event, g)),
        None => None,
    }
}

/// Replace the envelope's sequence with the value allocated by the bus.
pub(super) fn stamp_sequence(sequence: &mut u64, allocated: u64)
    ensures *final(sequence) == allocated,
{
    *sequence = allocated;
}

/// Submit the admitted event to the selected sender while retaining its guard.
#[expect(clippy::needless_pass_by_value, reason = "release publisher authority after enqueue and before observers")]
pub(super) fn broadcast<E, G, Sender, R, Send>(
    sender: &Sender, event: E, guard: G, send: Send,
) -> (out: R)
    where Send: FnOnce(&Sender, E, &G) -> R,
    requires send.requires((sender, event, &guard)),
    ensures send.ensures((sender, event, &guard), out),
{
    send(sender, event, &guard)
}

/// Notify the synchronous registry with the same event and bus.
pub(super) fn notify_observers<'event,'bus,E,Bus,Notify,Observed>(
    event: &'event E, bus: &'bus Bus, notify: Notify,
) -> (observed: Observed)
    where Notify: FnOnce(&'event E,&'bus Bus) -> Observed,
    requires notify.requires((event,bus)),
    ensures notify.ensures((event,bus),observed),
{
    notify(event,bus)
}

/// Pass the observed event to the callback only if the subscriber accepts it.
pub(crate) fn notify_subscriber<'a,E,Accept,Notify,Output>(
    event: &'a E, accept: Accept, notify: Notify,
) -> (out: Option<Output>)
    where Accept: FnOnce(&'a E) -> bool, Notify: FnOnce(&'a E) -> Output,
    requires accept.requires((event,)),
        accept.ensures((event,),true) ==> notify.requires((event,)),
    ensures out matches Some(value) ==> accept.ensures((event,),true)
        && notify.ensures((event,),value),
        out.is_none() ==> accept.ensures((event,),false),
{
    if accept(event) { Some(notify(event)) } else { None }
}

/// Return the exact received event when the subscription accepts it.
pub(super) fn matching_event<E, Match>(event: E, matches: Match) -> (out: Option<E>)
    where Match: FnOnce(&E) -> bool,
    requires matches.requires((&event,)),
    ensures
        out.is_some() ==> out == Some(event) && matches.ensures((&event,), true),
        out.is_none() ==> matches.ensures((&event,), false),
{
    if matches(&event) { Some(event) } else { None }
}

}
