//! Admission from one locked persistent registry observation.
use vstd::prelude::*;

verus! {

pub(super) enum Refusal { Cancelled, RegistryFull, Quota }

/// Reject global shutdown or exhaustion before inspecting the selected owner's rows.
pub(super) fn registry(closed:bool, entries:usize, limit:usize) -> (out:Result<(),Refusal>)
    ensures out == if closed { Err(Refusal::Cancelled) }
        else if entries >= limit { Err(Refusal::RegistryFull) }
        else { Ok(()) },
{
    if closed {
        Err(Refusal::Cancelled)
    } else if entries >= limit {
        Err(Refusal::RegistryFull)
    } else {
        Ok(())
    }
}

/// Retained rows consume the retained limit even after they have exited.
pub(super) fn owner(retained:usize, retained_limit:usize, live:usize, live_limit:usize)
    -> (out:Result<(),Refusal>)
    ensures out == if retained >= retained_limit { Err(Refusal::RegistryFull) }
        else if live >= live_limit { Err(Refusal::Quota) }
        else { Ok(()) },
{
    if retained >= retained_limit {
        Err(Refusal::RegistryFull)
    } else if live >= live_limit {
        Err(Refusal::Quota)
    } else {
        Ok(())
    }
}

}
