//! Per-process state, the monitor / reader tasks, and reaping primitives.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use astrid_core::principal::PrincipalId;
use tokio::sync::watch;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
    ErrorCode, ExitInfo, ProcessInfo, ProcessPhase, ProcessSignal,
};

use super::ring::{LogRing, Stream};

/// Terminal state recorded by the monitor task when the child exits.
#[derive(Clone, Copy)]
pub(super) struct ExitRecord {
    pub(super) exit_code: Option<i32>,
    pub(super) signal: Option<i32>,
}

impl From<ExitRecord> for ExitInfo {
    fn from(e: ExitRecord) -> Self {
        ExitInfo {
            exit_code: e.exit_code,
            signal: e.signal,
        }
    }
}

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

impl From<Phase> for ProcessPhase {
    fn from(p: Phase) -> Self {
        match p {
            Phase::Running => ProcessPhase::Running,
            // WIT has no unobserved phase. Project it as exited so status does
            // not advertise a live pid. `exit` stays empty; wait and stop error.
            Phase::Exited | Phase::Unobserved => ProcessPhase::Exited,
        }
    }
}

/// Mutable inner state, guarded by one `Mutex` shared between the monitor
/// task, the reader tasks, and host calls. The lock is held only for short,
/// non-`await` critical sections.
pub(super) struct ProcessCore {
    pub(super) phase: Phase,
    pub(super) exit: Option<ExitRecord>,
    pub(super) exited_at: Option<Instant>,
    pub(super) stdout: LogRing,
    pub(super) stderr: LogRing,
    pub(super) stdin: Option<tokio::process::ChildStdin>,
    pub(super) stdin_open: bool,
    pub(super) last_touch: Instant,
}

/// One persistent process. Metadata is immutable after spawn; live state
/// lives behind `core`.
pub(super) struct PersistentEntry {
    /// The raw `process-id`. Stored so `status` / `list-processes` can return
    /// the reattach key (the WIT requires `process-info.id`); the map is still
    /// *keyed* by the BLAKE3 hash of the id for lookup. Only ever returned to
    /// the owning `(principal, capsule)` — never logged (audit uses a hash).
    pub(super) id: String,
    pub(super) creator: PrincipalId,
    pub(super) capsule_id: Arc<str>,
    pub(super) label: String,
    pub(super) command: String,
    pub(super) os_pid: u32,
    pub(super) spawned_at: Instant,
    pub(super) max_lifetime: Duration,
    pub(super) idle_timeout: Duration,
    pub(super) exit_retention: Duration,
    pub(super) core: Arc<Mutex<ProcessCore>>,
    /// Latches the exit so `wait` / `stop` await it without racing the
    /// monitor task or holding the core lock across an `await`.
    pub(super) exit_rx: watch::Receiver<Option<ExitRecord>>,
    /// Ask the monitor to terminate and reap the child it owns.
    pub(super) terminate: CancellationToken,
}

impl PersistentEntry {
    pub(super) fn is_live(&self) -> bool {
        self.core
            .lock()
            .map(|c| c.phase == Phase::Running)
            .unwrap_or(false)
    }

    /// Non-draining status snapshot. Returns the reattach `id` (the WIT
    /// `process-info.id`); the caller is always the owning principal+capsule.
    pub(super) fn info(&self) -> ProcessInfo {
        let c = self.core.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let running = c.phase == Phase::Running;
        ProcessInfo {
            id: self.id.clone(),
            label: self.label.clone(),
            command: self.command.clone(),
            os_pid: running.then_some(self.os_pid),
            phase: c.phase.into(),
            exit: c.exit.map(Into::into),
            age_ms: now.saturating_duration_since(self.spawned_at).as_millis() as u64,
            idle_ms: now.saturating_duration_since(c.last_touch).as_millis() as u64,
            buffered_bytes: (c.stdout.len() + c.stderr.len()) as u64,
            bytes_dropped: c.stdout.overflow_dropped + c.stderr.overflow_dropped,
            stdin_open: c.stdin_open,
            cpu_ms: None,         // (NOT YET POPULATED — see WIT)
            mem_bytes_peak: None, // (NOT YET POPULATED — see WIT)
        }
    }
}

/// Handles cloned out of an entry so a host call can act without holding the
/// registry map lock.
pub(super) struct Resolved {
    pub(super) key: [u8; 32],
    pub(super) core: Arc<Mutex<ProcessCore>>,
    pub(super) exit_rx: watch::Receiver<Option<ExitRecord>>,
    pub(super) os_pid: u32,
}

/// Read the current exit (if any) without holding a lock across `await`.
pub(super) fn current_exit(core: &Arc<Mutex<ProcessCore>>) -> Option<ExitRecord> {
    core.lock().ok().and_then(|c| c.exit)
}

/// `true` once the monitor has lost the child. Terminal, with no exit record.
pub(super) fn is_unobserved(core: &Arc<Mutex<ProcessCore>>) -> bool {
    // Poison still carries the phase. Treating it as observed would let stop
    // signal a pid the monitor has already given up.
    core.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .phase
        == Phase::Unobserved
}

/// Signal a stored pid only while the row is `Running`.
///
/// The core lock is held across the phase check and the signal, and the
/// monitor takes the same lock to publish a lost child and to release its
/// handle. A caller that sees the loss therefore never signals. A caller
/// that saw `Running` has signalled before the loss was published, but not
/// necessarily before the kernel reaped the child: the wait that observes
/// the loss runs outside this lock, so a signal that takes the lock between
/// that reap and the publication still names the stored pid, which the
/// kernel may have recycled. Closing that window needs a pidfd taken at
/// spawn. `Ok(false)` means nothing was sent because the row is no longer
/// running.
pub(super) fn signal_running(
    core: &Arc<Mutex<ProcessCore>>,
    os_pid: u32,
    sig: HostSignal,
) -> Result<bool, ErrorCode> {
    signal_running_with(core, os_pid, sig, send_signal)
}

/// [`signal_running`] with the signal function named, so a test can observe
/// the lock it runs under.
pub(super) fn signal_running_with(
    core: &Arc<Mutex<ProcessCore>>,
    os_pid: u32,
    sig: HostSignal,
    signal: impl FnOnce(u32, HostSignal) -> Result<(), ErrorCode>,
) -> Result<bool, ErrorCode> {
    let state = core
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.phase != Phase::Running {
        return Ok(false);
    }
    signal(os_pid, sig).map(|()| true)
}

/// Retire a child the monitor still holds.
///
/// A wait fails when something else reaped the child, which frees its pid for
/// reuse. `try_wait` asks the kernel immediately before any signal: an exit
/// that is already observable is reaped, an error means this process no longer
/// owns the child and its pid is never signalled, and only `Ok(None)` leaves a
/// running child to kill.
pub(super) async fn retire_child(
    child: &mut tokio::process::Child,
) -> std::io::Result<std::process::ExitStatus> {
    match child.try_wait() {
        Ok(Some(status)) => Ok(status),
        Err(error) => Err(error),
        Ok(None) => {
            if let Some(pid) = child.id() {
                let _ = send_signal(pid, HostSignal::Kill);
                let _ = child.start_kill();
            }
            child.wait().await
        },
    }
}

/// Await the next non-`None` exit value on a watch receiver.
pub(super) async fn wait_for_exit(
    rx: &mut watch::Receiver<Option<ExitRecord>>,
) -> Option<ExitRecord> {
    if let Some(e) = *rx.borrow() {
        return Some(e);
    }
    loop {
        if rx.changed().await.is_err() {
            return None;
        }
        if let Some(e) = *rx.borrow() {
            return Some(e);
        }
    }
}

pub(super) struct ExitCleanup {
    pub(super) injection: Option<super::super::inject::InjectionGuard>,
    pub(super) storage_mount: Option<crate::context::ProcessStorageMount>,
}

/// Own the child until its exit is observed, including on retirement.
pub(super) fn spawn_monitor(
    tasks: &TaskTracker,
    runtime: &tokio::runtime::Handle,
    mut child: tokio::process::Child,
    core: Arc<Mutex<ProcessCore>>,
    exit_tx: watch::Sender<Option<ExitRecord>>,
    terminate: CancellationToken,
    cleanup: ExitCleanup,
) {
    tasks.spawn_on(
        async move {
            let os_pid = child.id();
            // A finished wait wins a tie with retirement: an exit that is
            // already observable is reported, never replaced by a kill.
            let status = tokio::select! {
                biased;
                status = child.wait() => status,
                () = terminate.cancelled() => retire_child(&mut child).await,
            };
            let record = match status {
                Ok(status) => ExitRecord {
                    exit_code: status.code(),
                    signal: exit_signal(&status),
                },
                Err(error) => {
                    {
                        // Hold the lock from the store through the release of
                        // the child. A host call signals a stored pid only under
                        // this lock and only while the phase is `Running`, so no
                        // signal can land after the loss is published.
                        let mut state = core
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        state.phase = Phase::Unobserved;
                        state.exit = None;
                        state.exited_at = Some(Instant::now());
                        state.stdin = None;
                        state.stdin_open = false;
                        // `wait` failed, so this pid may already have been
                        // reaped and recycled. Dropping `child` would run
                        // `kill_on_drop` and SIGKILL whatever now owns it, and
                        // the pinned Tokio release cannot disarm that on a live
                        // `Child`. Forget the handle instead; its descriptor
                        // stays open for the life of the daemon.
                        std::mem::forget(child);
                    }
                    // Wake existing waiters after publishing the loss. The monitor
                    // still owns cleanup until the retained row is released.
                    drop(exit_tx);
                    tracing::warn!(?os_pid, %error, "Failed to observe persistent child exit");
                    // Nothing is signalled from here. The row keeps its resources
                    // until it is released or swept: that cancels `terminate`, and
                    // this task then finishes the cleanup it owns.
                    terminate.cancelled().await;
                    if let Some(mount) = cleanup.storage_mount {
                        mount.close_async().await;
                    }
                    drop(cleanup.injection);
                    return;
                },
            };
            if let Ok(mut c) = core.lock() {
                c.phase = Phase::Exited;
                c.exit = Some(record);
                c.exited_at = Some(Instant::now());
                c.stdin = None;
                c.stdin_open = false;
            }
            let _ = exit_tx.send(Some(record));
            if let Some(mount) = cleanup.storage_mount {
                mount.close_async().await;
            }
            drop(cleanup.injection);
        },
        runtime,
    );
}

#[cfg(unix)]
fn exit_signal(st: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    st.signal()
}

#[cfg(not(unix))]
fn exit_signal(_st: &std::process::ExitStatus) -> Option<i32> {
    None
}

/// Reader read size. MUST be `<=` the minimum ring capacity
/// (`config::MIN_LOG_RING_BYTES` = 4096) so a full chunk always fits in an
/// *empty* `backpressure` ring — otherwise an over-cap chunk could never be
/// accepted (all-or-nothing) and the reader would spin forever.
pub(super) const READER_CHUNK_BYTES: usize = 4096;

/// Spawn a reader task draining a child pipe into the in-core ring. Honors
/// `backpressure` by parking (not reading) when the ring is full — the OS
/// pipe fills and the child blocks on write; the WASM task is never parked.
pub(super) fn spawn_ring_reader<R>(
    runtime: &tokio::runtime::Handle,
    mut pipe: R,
    core: Arc<Mutex<ProcessCore>>,
    which: Stream,
) where
    R: tokio::io::AsyncReadExt + Unpin + Send + 'static,
{
    runtime.spawn(async move {
        let mut chunk = vec![0u8; READER_CHUNK_BYTES];
        loop {
            match pipe.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    let mut accepted = false;
                    while !accepted {
                        {
                            let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
                            let ring = match which {
                                Stream::Out => &mut c.stdout,
                                Stream::Err => &mut c.stderr,
                            };
                            accepted = ring.push(&chunk[..n]);
                        }
                        if !accepted {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                },
                Err(_) => break,
            }
        }
    });
}

/// Request termination while the monitor retains the child through exit.
///
/// A row whose monitor lost the child is not signalled once the loss is
/// published: that monitor has left its wait, so the token only tells it to
/// finish the cleanup it owns.
pub(super) fn reap_entry(entry: PersistentEntry) {
    entry.terminate.cancel();
}

/// Platform-neutral signal understood by the persistent-process registry.
#[derive(Clone, Copy, Debug)]
pub(super) enum HostSignal {
    Term,
    Hup,
    Usr1,
    Usr2,
    Int,
    Stop,
    Cont,
    Kill,
}

/// Map the WIT `process-signal` to an internal signal.
pub(super) fn map_signal(sig: ProcessSignal) -> HostSignal {
    match sig {
        ProcessSignal::Term => HostSignal::Term,
        ProcessSignal::Hup => HostSignal::Hup,
        ProcessSignal::Usr1 => HostSignal::Usr1,
        ProcessSignal::Usr2 => HostSignal::Usr2,
        ProcessSignal::Int => HostSignal::Int,
        ProcessSignal::Stop => HostSignal::Stop,
        ProcessSignal::Cont => HostSignal::Cont,
    }
}

/// Send a signal to the child's PROCESS GROUP (it is spawned with
/// `process_group(0)`, so descendants are signalled too), falling back to
/// the bare pid if the group send fails.
pub(super) fn send_signal(pid: u32, sig: HostSignal) -> Result<(), ErrorCode> {
    // Refuse pid 0: `killpg(0)` / `kill(0)` target the CALLER's (daemon's) own
    // process group — never the child. A reaped child surfaces pid `None`
    // (stored as 0); guard here as defense-in-depth (spawn also rejects it).
    if pid == 0 {
        return Err(ErrorCode::Closed);
    }
    #[cfg(unix)]
    {
        use nix::sys::signal::Signal;

        let raw = i32::try_from(pid).map_err(|_| ErrorCode::InvalidInput)?;
        let target = nix::unistd::Pid::from_raw(raw);
        let native = match sig {
            HostSignal::Term => Signal::SIGTERM,
            HostSignal::Hup => Signal::SIGHUP,
            HostSignal::Usr1 => Signal::SIGUSR1,
            HostSignal::Usr2 => Signal::SIGUSR2,
            HostSignal::Int => Signal::SIGINT,
            HostSignal::Stop => Signal::SIGSTOP,
            HostSignal::Cont => Signal::SIGCONT,
            HostSignal::Kill => Signal::SIGKILL,
        };
        if nix::sys::signal::killpg(target, native).is_err() {
            nix::sys::signal::kill(target, native)
                .map_err(|e| ErrorCode::Unknown(format!("signal {sig:?}: {e}")))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, sig);
        Err(ErrorCode::Unknown(
            "process signals unsupported on this platform".to_string(),
        ))
    }
}
