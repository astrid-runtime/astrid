//! Exercise the admission gate used by the durable package worker.
use crate::device_session_phase::poll_deferred_live;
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

// The adapter supplies whether this was the exact envelope and whether its
// original authority remained observable. Other connection state is irrelevant.
fn native_install_receipt(
    owner: u64,
    exact_envelope: bool,
    live_policy: bool,
    closed: bool,
    retired: bool,
) -> (operation: Option<u64>)
    ensures operation == if exact_envelope && live_policy && !closed && !retired {
        Some(owner)
    } else {
        None
    },
{
    run(owner,
        |candidate: u64| -> (permit: Option<u64>)
            requires candidate == owner,
            ensures permit == if exact_envelope && live_policy && !closed && !retired {
                Some(owner)
            } else { None },
        {
            if !exact_envelope || !live_policy {
                None
            } else {
                poll_deferred_live(closed, retired, || -> (selected: u64)
                    ensures selected == candidate,
                { candidate })
            }
        },
        |candidate: u64| -> (effect_owner: u64)
            requires candidate == owner,
            ensures effect_owner == candidate,
        { candidate })
}

}
