//! Compose production admission, shutdown, release and the drain observation.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

fn close_before_finishing(state: &mut State) -> (drained: bool)
    requires old(state).parts().1 > 0,
    ensures
        final(state).parts().0,
        final(state).parts().1 as int == old(state).parts().1 as int - 1,
        drained == (old(state).parts().1 == 1),
{
    state.close();
    let awaiting = state.drained();
    assert(!awaiting);
    let late = state.admit();
    assert(!late);
    let last = state.release();
    let drained = state.drained();
    assert(last == Some(drained));
    drained
}

// A mount callback has separate permits for its lifetime and its backend entry.
// Closing before backend admission rejects the entry even with a retained lease.
fn close_before_mount_effect(state: &mut State)
    requires old(state).parts() == (false, 0usize),
    ensures final(state).parts() == (true, 0usize),
{
    let callback = state.admit();
    assert(callback);
    state.close();
    let late = state.admit();
    assert(!late);
    let drained = state.drained();
    assert(!drained);
    let after_callback = state.release();
    assert(after_callback == Some(true));
    let drained = state.drained();
    assert(drained);
}

// The blocking worker retains both counts even if the asynchronous waiter
// is cancelled. The model checks that closing and dropping the first permit
// do not authorize cleanup.
fn close_during_mount_effect(state: &mut State)
    requires old(state).parts() == (false, 0usize),
    ensures final(state).parts() == (true, 0usize),
{
    let callback = state.admit();
    assert(callback);
    let effect = state.admit();
    assert(effect);
    state.close();
    let late = state.admit();
    assert(!late);
    let drained = state.drained();
    assert(!drained);
    let after_effect = state.release();
    assert(after_effect == Some(false));
    let drained = state.drained();
    assert(!drained);
    let after_callback = state.release();
    assert(after_callback == Some(true));
    let drained = state.drained();
    assert(drained);
}

}
