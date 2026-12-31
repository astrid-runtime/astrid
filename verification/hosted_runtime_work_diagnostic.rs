//! Verify shared diagnostic worker ownership across shutdown.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

// Model the ownership of one already-counted diagnostic after handoff.
// Rust supplies the two Arc references in the native router and worker.
struct DiagnosticOwners {
    router: bool,
    worker: bool,
}

impl DiagnosticOwners {
    spec fn live(&self) -> bool {
        self.router || self.worker
    }

    fn release_owner(&mut self, worker: bool, state: &mut State)
        requires
            if worker { old(self).worker } else { old(self).router },
            old(state).parts().1 > 0,
        ensures
            final(self).router == (old(self).router && worker),
            final(self).worker == (old(self).worker && !worker),
            final(state).parts().0 == old(state).parts().0,
            final(state).parts().1 as int == old(state).parts().1 as int
                - if final(self).live() { 0int } else { 1int },
    {
        if worker { self.worker = false; } else { self.router = false; }
        if !self.worker && !self.router {
            let released = state.release();
            assert(released.is_some());
        }
    }
}

fn close_during_shared_diagnostic(state: &mut State, worker_exits_first: bool)
    requires old(state).parts() == (false, 0usize),
    ensures final(state).parts() == (true, 0usize),
{
    let admitted = state.admit();
    assert(admitted);
    let mut owners = DiagnosticOwners { router: true, worker: true };
    state.close();
    let late = state.admit();
    assert(!late);
    owners.release_owner(worker_exits_first, state);
    let awaiting = state.drained();
    assert(!awaiting);
    owners.release_owner(!worker_exits_first, state);
    let drained = state.drained();
    assert(drained);
}

}
