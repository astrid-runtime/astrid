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

// These are the gate operations that can interleave between the callback
// observation, listener exit, connection observation and registry cleanup.
// RuntimeWork serializes each operation under the same mutex.
enum GateInterleaving {
    AdmitCallback,
    AdmitEffect(bool),
    PollTransport,
    Release,
    Seal,
    ObserveDrain,
}

// Both drains are observed before the registry lock is taken. This
// preservation argument lets an earlier observation remain valid after
// later lock acquisitions and suspension points.
fn preserve_observed_mount_drain(gate: &mut State, trace: &[GateInterleaving])
    requires old(gate).parts() == (true, 0usize),
    ensures final(gate).parts() == (true, 0usize),
{
    let mut index = 0usize;
    while index < trace.len()
        invariant index <= trace.len(), gate.parts() == (true, 0usize),
        decreases trace.len() - index,
    {
        match trace[index] {
            GateInterleaving::AdmitCallback => {
                let admitted = gate.admit();
                assert(!admitted);
            },
            GateInterleaving::AdmitEffect(live) => {
                let permit = gate.admit_permit(|| live, || ());
                assert(permit.is_none());
            },
            GateInterleaving::PollTransport => {
                let polled = gate.while_open(|| ());
                assert(polled.is_none());
            },
            GateInterleaving::Release => {
                let released = gate.release_for_drain();
                assert(released.is_none());
            },
            GateInterleaving::Seal => gate.close(),
            GateInterleaving::ObserveDrain => {
                let witness = gate.observe_drain();
                assert(witness.is_some());
            },
        }
        index += 1;
    }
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

// Hold both witnesses while other tasks contend for either gate. The state
// proof even permits an attempted release at zero, which the scalar
// transition rejects without changing the gate.
fn acknowledge_preserved_mount_drains<T>(
    callbacks: &mut State, connections: &mut State, callback_interleaving: &[GateInterleaving],
    connection_interleaving: &[GateInterleaving], callback_matches: bool, connection_matches: bool,
    subject: T,
) -> (receipt: Option<T>)
    requires
        old(callbacks).parts() == (true, 0usize),
        old(connections).parts() == (true, 0usize),
    ensures
        final(callbacks).parts() == (true, 0usize),
        final(connections).parts() == (true, 0usize),
        receipt == if callback_matches && connection_matches { Some(subject) } else { None },
{
    let callback = callbacks.observe_drain().unwrap();
    preserve_observed_mount_drain(callbacks, callback_interleaving);
    let connection = connections.observe_drain().unwrap();
    preserve_observed_mount_drain(connections, connection_interleaving);
    connection.acknowledge_matching(callback, connection_matches, callback_matches, subject)
}

// A valid callback release prefix can acknowledge only its own retired lease.
// The connection, endpoint, registry and cleanup checks remain prerequisites.
fn revoke_after_sync_drain_trace<V>(
    callbacks: &mut State, connections: &mut State, peers: usize, trace: &[DrainStep],
    callback_interleaving: &[GateInterleaving], connection_interleaving: &[GateInterleaving],
    callback_matches: bool, connection_matches: bool, endpoint_matches: bool,
    id: u64, lease: u64, listener: u64, exit: &Result<V, ()>, current: Option<u64>,
    drain_error: String, replaced: String, cleanup: Result<(), String>, removed: bool, absent: bool,
    removal_error: String,
) -> (receipt: Result<u64, String>)
    requires
        peers as int + 2 <= usize::MAX,
        old(callbacks).parts() == (true, (peers as int + 2) as usize),
    ensures
        receipt.is_ok() ==> {
            &&& receipt == Ok(id)
            &&& final(callbacks).parts() == (true, 0usize)
            &&& final(connections).parts() == (true, 0usize)
            &&& callback_matches && connection_matches && endpoint_matches
            &&& exit.is_err() && listener == lease
            &&& (current.is_none() || (current == Some(lease) && cleanup.is_ok() && removed && absent))
        },
{
    let counted = observe_sync_drain_trace(callbacks, peers, trace);
    let Some((true, _, _, _)) = counted else { return Err(drain_error); };
    if connections.observe_drain().is_none() { return Err(drain_error); }
    let observed = acknowledge_preserved_mount_drains(
        callbacks, connections, callback_interleaving, connection_interleaving,
        callback_matches, connection_matches, (id, lease),
    );
    if observed.is_none() { return Err(drain_error); }
    crate::hosted_runtime_work::native_mount_revocation_receipt(
        callbacks, connections, callback_matches, connection_matches, endpoint_matches,
        id, lease, listener, exit, current, drain_error, replaced, cleanup, removed, absent, removal_error,
    )
}

}
