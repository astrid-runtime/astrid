//! Guest-visible fields derived from one locked persistent process observation.
use vstd::prelude::*;

verus! {

/// Lifecycle phase. Maps to the WIT `process-phase`, which deliberately has
/// no `reaped` — a reaped id resolves to `no-such-process` instead. The host
/// spawns synchronously, so it never reports the WIT's transient `starting`.
///
/// `Unobserved` is terminal and is not an exit. The monitor's wait failed, so
/// there is no exit record, and the stored pid must not be signalled once
/// this phase is stored: the kernel may already have recycled it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Running,
    Exited,
    Unobserved,
}

/// The static text comes from the same row as the lifecycle observation.
pub(super) fn identity(id: &str, label: &str, command: &str)
    -> (out: (String, String, String))
    ensures out.0@ == id@, out.1@ == label@, out.2@ == command@,
{
    (id.to_owned(), label.to_owned(), command.to_owned())
}

pub(super) struct Snapshot<E> {
    pub(super) pid: Option<u32>,
    pub(super) phase: Phase,
    pub(super) exit: Option<E>,
    pub(super) bytes_dropped: u64,
}

pub(super) fn observe<E>(
    phase: Phase, pid: u32, exit: Option<E>, stdout_dropped: u64, stderr_dropped: u64,
) -> (out: Snapshot<E>)
    ensures out.phase == phase,
        out.pid == if phase is Running { Some(pid) } else { None },
        out.exit == if phase is Exited { exit } else { None },
        out.bytes_dropped == if stdout_dropped + stderr_dropped > u64::MAX {
            u64::MAX as int
        } else {
            stdout_dropped + stderr_dropped
        },
{
    let pid = if matches!(phase, Phase::Running) { Some(pid) } else { None };
    let exit = if matches!(phase, Phase::Exited) { exit } else { None };
    Snapshot {
        pid,
        phase,
        exit,
        bytes_dropped: stdout_dropped.saturating_add(stderr_dropped),
    }
}

}
