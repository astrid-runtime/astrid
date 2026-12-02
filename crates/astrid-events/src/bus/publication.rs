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

}
