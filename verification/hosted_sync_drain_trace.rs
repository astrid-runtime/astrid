//! Compose a sealed mount gate with interleaved worker and peer releases.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

enum DrainStep {
    Probe,
    WaiterDrop,
    PeerDrop,
    EffectDrop,
    CallbackDrop,
}

// Each prefix of a valid trace preserves the worker's outstanding counts.
// A dropped join waiter contributes no release event.
fn observe_sync_drain_trace(
    gate: &mut State, mut peers: usize, trace: &[DrainStep],
) -> (observed: Option<(bool, usize, bool, bool)>)
    requires
        peers as int + 2 <= usize::MAX,
        old(gate).parts() == (true, (peers as int + 2) as usize),
    ensures
        final(gate).parts().0,
        observed matches Some((drained, remaining_peers, effect_held, callback_held)) ==> {
            &&& final(gate).parts().1 as int == remaining_peers as int
                + (if effect_held { 1int } else { 0int })
                + (if callback_held { 1int } else { 0int })
            &&& (effect_held ==> callback_held)
            &&& drained == (remaining_peers == 0 && !effect_held && !callback_held)
        },
{
    let mut effect = true;
    let mut callback = true;
    let mut index = 0usize;
    while index < trace.len()
        invariant
            index <= trace.len(),
            gate.parts().0,
            gate.parts().1 as int == peers as int
                + (if effect { 1int } else { 0int })
                + (if callback { 1int } else { 0int }),
            effect ==> callback,
        decreases trace.len() - index,
    {
        match trace[index] {
            DrainStep::Probe => {
                let witness = gate.observe_drain();
                assert((effect || callback || peers > 0) ==> witness.is_none());
            },
            DrainStep::WaiterDrop => {},
            DrainStep::PeerDrop => {
                if peers == 0 { return None; }
                let released = gate.release_for_drain();
                assert(released.is_some());
                peers -= 1;
            },
            DrainStep::EffectDrop => {
                if !effect { return None; }
                let released = gate.release_for_drain();
                assert(released == Some(false));
                effect = false;
            },
            DrainStep::CallbackDrop => {
                if effect || !callback { return None; }
                let released = gate.release_for_drain();
                assert(released == Some(peers == 0));
                callback = false;
            },
        }
        index += 1;
    }
    Some((gate.observe_drain().is_some(), peers, effect, callback))
}

}
