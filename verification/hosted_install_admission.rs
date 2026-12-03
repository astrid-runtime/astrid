//! Exercise the admission gate used by the durable package worker.
use crate::install_admission_decision::run;
use vstd::prelude::*;

verus! {

fn admit_exact_owner(owner: u64, allowed: bool) -> (operation: Option<u64>)
    ensures operation == if allowed { Some(owner) } else { None },
{
    run(owner,
        |candidate: u64| -> (result: Option<u64>)
            requires candidate == owner,
            ensures result == if allowed { Some(owner) } else { None },
        { if allowed { Some(owner) } else { None } },
        |candidate: u64| -> (effect_owner: u64)
            requires candidate == owner,
            ensures effect_owner == candidate,
        { candidate })
}

}
