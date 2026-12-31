//! Recheck captured delivery capacity under the publication-order lock.

use vstd::prelude::*;

verus! {

pub(crate) fn recheck<R, H>(
    delivery: Option<R>, observed_handoff: Option<(H, bool)>,
    delivery_required: bool, inbox_required: bool,
) -> (accepted: Option<(Option<R>, Option<H>)>)
    ensures
        accepted.is_some() == ((delivery.is_some() || !delivery_required)
            && match observed_handoff {
                Some((_, closed)) => !closed,
                None => !inbox_required,
            }),
        accepted matches Some(pair) ==> pair.0 == delivery
            && (match observed_handoff {
                Some((handoff, _)) => pair.1 == Some(handoff),
                None => pair.1.is_none(),
            }),
{
    if delivery.is_none() && delivery_required {
        return None;
    }
    let handoff = match observed_handoff {
        Some((_, true)) => return None,
        Some((handoff, false)) => Some(handoff),
        None if inbox_required => return None,
        None => None,
    };
    Some((delivery, handoff))
}

/// Acquire the route guards from the accepted delivery reservation.
pub(crate) fn route_guards<R,G,E,Acquire,Empty>(
    delivery:Option<&R>, acquire:Acquire, empty:Empty,
) -> (out:Result<G,E>)
    where Acquire:FnOnce(&R) -> Result<G,E>, Empty:FnOnce() -> G,
    requires delivery matches Some(route) ==> acquire.requires((route,)),
        delivery.is_none() ==> empty.requires(()),
    ensures match delivery {
        Some(route) => acquire.ensures((route,),out),
        None => out matches Ok(guards) && empty.ensures((),guards),
    },
{
    match delivery {
        Some(route) => acquire(route),
        None => Ok(empty()),
    }
}

/// Keep the event and its checked reservations together until publication.
pub(crate) fn publish_with_routes<Ev, R, H, G, Out, Error, Acquire, Empty, Publish>(
    event: Ev, delivery: Option<R>, handoff: Option<H>,
    acquire: Acquire, empty: Empty, publish: Publish,
) -> (out: Result<Out, Error>)
    where Acquire: FnOnce(&R) -> Result<G, Error>, Empty: FnOnce() -> G,
        Publish: FnOnce(Ev, Option<R>, Option<H>, G) -> Result<Out, Error>,
    requires delivery matches Some(route) ==> acquire.requires((&route,)),
        delivery.is_none() ==> empty.requires(()),
        forall|route: R, guards: G| delivery == Some(route)
            && #[trigger] acquire.ensures((&route,), Ok(guards))
            ==> publish.requires((event, delivery, handoff, guards)),
        forall|guards: G| delivery.is_none() && #[trigger] empty.ensures((), guards)
            ==> publish.requires((event, delivery, handoff, guards)),
    ensures match delivery {
        Some(route) => (out matches Err(error) && acquire.ensures((&route,), Err(error)))
            || exists|guards: G| #[trigger] acquire.ensures((&route,), Ok(guards))
                && #[trigger] publish.ensures((event, delivery, handoff, guards), out),
        None => exists|guards: G| #[trigger] empty.ensures((), guards)
            && #[trigger] publish.ensures((event, delivery, handoff, guards), out),
    },
{
    let guards = route_guards(delivery.as_ref(), acquire, empty)?;
    let out = publish(event, delivery, handoff, guards);
    proof {
        assert(publish.ensures((event, delivery, handoff, guards), out));
    }
    out
}

}
