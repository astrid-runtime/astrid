//! Bind principal retirement to numeric targets in the ephemeral registry snapshot.
use crate::{process_batch, registry_keys, tracker_registry};
use std::collections::HashMap;
use vstd::prelude::*;
use vstd::std_specs::hash::hash_map_inv;

verus! {

/// The reaper receives the exact obligations removed from the process row.
fn tracked_reaper_keeps_cleanup(child: u64, mount: Option<u64>, injection: Option<u64>)
    -> (work: (u64, Option<u64>, Option<u64>))
    ensures work == (child, mount, injection),
{
    crate::spawn_admission::reaper_work(child, mount, injection,
        |child: u64, mount: Option<u64>, injection: Option<u64>|
            -> (work: (u64, Option<u64>, Option<u64>))
            ensures work == (child, mount, injection),
        { (child, mount, injection) },
    )
}

/// Cancellation and wait errors retain both the child and its mount for retry.
fn wait_completion_keeps_pending_cleanup(
    result: Option<Result<u8, u8>>, child: u64, mount: u64, pid: u32,
) -> (out: (Option<u64>, Option<u64>, Option<u64>, Option<u32>))
    ensures out == if result matches Some(Ok(_)) {
        (None, None, Some(mount), Some(pid))
    } else {
        (Some(child), Some(mount), None, None)
    },
{
    let mut selected_child = Some(child);
    let mut selected_mount = Some(mount);
    let (close, unregister) = crate::spawn_admission::complete_wait(
        matches!(result, Some(Ok(_))), &mut selected_child, &mut selected_mount, Some(pid),
    );
    (selected_child, selected_mount, close, unregister)
}

fn process_logs_disclose_the_admitted_pair(
    entry: Option<(bool, u64, u64)>, principal: &str,
) -> (out: Option<(u64, u64)>)
    ensures out == match entry { Some((true, stdout, stderr)) => Some((stdout, stderr)), _ => None },
{
    use crate::spawn_admission::HandleAdmission;
    let chosen = crate::spawn_admission::admit_handle(entry, principal,
        |row: &(bool, u64, u64), _: &str| -> (allowed: bool)
            ensures allowed == row.0, { row.0 },
    );
    let HandleAdmission::Owned(row) = chosen else { return None; };
    Some(crate::spawn_admission::read_log_pair(&row,
        |row: &(bool, u64, u64)| -> (out: u64) ensures out == row.1, { row.1 },
        |row: &(bool, u64, u64)| -> (out: u64) ensures out == row.2, { row.2 },
    ))
}

/// Compose one-shot custody construction and the spawn adapter's host-gate check.
fn gate_free_context_refuses_process_launch(capsule: &str, command: &str)
    -> (out: (Option<String>, u64, u64, u64))
    ensures out.0 matches Some(reason) && reason@ == "no security gate configured"@,
        out.1 == 1, out.2 == 2, out.3 == 3,
{
    let (gate, table, tracker, registry): (Option<u64>, u64, u64, u64) =
        crate::one_shot_process::fresh(
            || -> (r: u64) ensures r == 1, { 1 },
            || -> (r: u64) ensures r == 2, { 2 },
            || -> (r: u64) ensures r == 3, { 3 },
        );
    let refusal = crate::spawn_admission::host_refusal(gate.as_ref(), capsule, command,
        |_: &u64, _: &str, _: &str| None);
    (refusal, table, tracker, registry)
}

struct Dispatch { calls: Vec<u32> }

impl process_batch::Reaper<u32> for Dispatch {
    closed spec fn calls(&self) -> Seq<u32> { self.calls@ }
    fn reap(&mut self, pid: u32) { self.calls.push(pid); }
}

// Call identifiers are irrelevant to a principal-wide retirement.
fn cancel<C>(entries: &HashMap<u32,(Vec<u8>,Option<C>)>, principal: &[u8], sink: &mut Dispatch)
    requires hash_map_inv(entries), !entries@.contains_key(0),
    ensures ({
        let prior = old(sink).calls@;
        let calls = final(sink).calls@.skip(prior.len() as int);
        &&& final(sink).calls@ == prior + calls
        &&& calls.no_duplicates() && !calls.contains(0)
        &&& forall|pid:u32| calls.contains(pid) == (entries@.contains_key(pid) && entries@[pid].0@ == principal@)
    }),
{
    let pids = tracker_registry::owned_pids(entries, |owner:&Vec<u8>| -> (yes:bool)
        ensures yes == (owner@ == principal@),
    { registry_keys::owned_by(principal,owner.as_slice()) });
    assert forall|pid:u32| pids@.contains(pid) == (entries@.contains_key(pid) && entries@[pid].0@ == principal@) by {
        if entries@.contains_key(pid) {
            assert(pids@.contains(pid) == (entries@[pid].0@ == principal@));
        }
    }
    process_batch::reap_batch(pids,sink);
    assert(sink.calls@.skip(old(sink).calls@.len() as int) =~= pids@);
}

// The same numeric PID may be registered again with new ownership. Selection
// must use the current registration, and unregistering must remove that PID.
fn register_cancel_unregister<C>(entries: &mut HashMap<u32,(Vec<u8>,Option<C>)>, pid:u32,
    owner: Vec<u8>, call:Option<C>, retiring: &[u8]) -> (calls:Vec<u32>)
    requires hash_map_inv(old(entries)), !old(entries)@.contains_key(0),
    ensures final(entries)@ == old(entries)@.remove(pid),
        calls@.contains(pid) == (pid != 0 && owner@ == retiring@),
        forall|other:u32| other != pid ==> (calls@.contains(other) == (old(entries)@.contains_key(other) && old(entries)@[other].0@ == retiring@)),
{
    if tracker_registry::registrable(pid) {
        tracker_registry::register(entries,pid,(owner,call));
    }
    let mut sink = Dispatch { calls: Vec::new() };
    cancel(entries,retiring,&mut sink);
    assert(sink.calls@.skip(0) =~= sink.calls@);
    tracker_registry::unregister(entries,pid);
    assert(entries@ =~= old(entries)@.remove(pid));
    sink.calls
}
}
