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

}
