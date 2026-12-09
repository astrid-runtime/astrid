//! Compose the permit mint with the deadline observation used by the runtime gate.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

fn mount_gate_mints_only_the_selected_permit<T>(
    state: &mut State, live: bool, selected: T,
) -> (permit: Option<T>)
    ensures
        permit == (if !old(state).parts().0 && old(state).parts().1 < usize::MAX && live {
            Some(selected)
        } else { None }),
        final(state).parts().0 == old(state).parts().0,
        final(state).parts().1 as int == old(state).parts().1 as int
            + if permit.is_some() { 1int } else { 0int },
{
    state.admit_permit(
        || -> (accepted: bool) ensures accepted == live { live },
        || -> (value: T) ensures value == selected { selected },
    )
}

// Compose the two checked operations called while the production gate is locked.
fn mount_gate_admits_only_a_live_deadline<T>(
    state: &mut State, deadline: crate::storage_callback::IdleDeadline<u64>,
    within_idle: bool, wall: Option<u64>, selected: T,
) -> (permit: Option<T>)
    ensures
        permit == (if !old(state).parts().0 && old(state).parts().1 < usize::MAX
            && deadline.monotonic.is_some() && (crate::storage_callback::ClockObservation {
                within_idle, now: wall, expires: deadline.epoch_secs,
            }).valid() { Some(selected) } else { None }),
        final(state).parts().0 == old(state).parts().0,
        final(state).parts().1 as int == old(state).parts().1 as int
            + if permit.is_some() { 1int } else { 0int },
{
    let live = move || -> (allowed: bool)
        ensures allowed == (deadline.monotonic.is_some() && (crate::storage_callback::ClockObservation {
            within_idle, now: wall, expires: deadline.epoch_secs,
        }).valid()),
    {
        let mut sampled = deadline;
        sampled.observe(within_idle, wall)
    };
    state.admit_permit(live, || -> (value: T) ensures value == selected { selected })
}

// Even a successful renewal by already admitted work cannot reopen a sealed gate.
fn renewing_after_seal_cannot_admit_another_permit<T>(
    state: &mut State,
    deadline: &mut crate::storage_callback::IdleDeadline<u64>,
    renewed: (u64, u64),
    selected: T,
) -> (permit: Option<T>)
    requires
        old(deadline).monotonic.is_some(),
        old(deadline).epoch_secs > 0,
        renewed.1 > 0,
    ensures
        permit.is_none(),
        final(state).parts() == (true, old(state).parts().1),
        final(deadline).monotonic == Some(renewed.0),
        final(deadline).epoch_secs == renewed.1,
{
    state.close();
    deadline.renew(true, Some(0),
        || -> (replacement: Option<(u64, u64)>) ensures replacement == Some(renewed)
        { Some(renewed) },
    );
    // Give the second request a valid clock observation despite the seal.
    let sampled = crate::storage_callback::IdleDeadline {
        monotonic: deadline.monotonic,
        epoch_secs: deadline.epoch_secs,
    };
    mount_gate_admits_only_a_live_deadline(state, sampled, true, Some(0), selected)
}

}
