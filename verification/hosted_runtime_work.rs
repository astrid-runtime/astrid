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

// A successful prefix poll accepted by the transport does not authorize
// another poll for the body after this lease's fence has closed.
fn seal_between_reply_polls<T, U, P: FnOnce() -> T, B: FnOnce() -> U>(
    state: &mut State, prefix: P, body: B,
) -> (result: Option<T>)
    requires !old(state).parts().0, prefix.requires(()),
    ensures final(state).parts() == (true, old(state).parts().1),
        result matches Some(value) && prefix.ensures((), value),
{
    let prefix_result = state.while_open(prefix);
    state.close();
    let body_result = state.while_open(body);
    assert(body_result.is_none());
    prefix_result
}

}
