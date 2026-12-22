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

}
