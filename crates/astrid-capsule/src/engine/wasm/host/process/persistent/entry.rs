//! Per-process state, the monitor / reader tasks, and reaping primitives.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use astrid_core::principal::PrincipalId;
use tokio::sync::watch;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
    ErrorCode, ExitInfo, ProcessInfo, ProcessPhase, ProcessSignal,
};

use super::ring::{LogRing, Stream};
pub(super) use super::snapshot::Phase;
use super::stdin_custody::Stdin;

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
    pub(super) stdin: Stdin<tokio::process::ChildStdin>,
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
    pub(super) fn owned_by(&self, principal: &PrincipalId, capsule_id: &str) -> bool {
        super::selection::matches(
            principal.as_str().as_bytes(),
            capsule_id.as_bytes(),
            self.creator.as_str().as_bytes(),
            self.capsule_id.as_bytes(),
        )
    }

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
        let snapshot = super::snapshot::observe(
            c.phase,
            self.os_pid,
            c.exit,
            c.stdout.overflow_dropped,
            c.stderr.overflow_dropped,
        );
        let (id, label, command) = super::snapshot::identity(&self.id, &self.label, &self.command);
        let (age_ms, idle_ms) =
            super::snapshot::elapsed(&now, &self.spawned_at, &c.last_touch, |observed, since| {
                observed.saturating_duration_since(*since).as_millis()
            });
        ProcessInfo {
            id,
            label,
            command,
            os_pid: snapshot.pid,
            phase: snapshot.phase.into(),
            exit: snapshot.exit.map(Into::into),
            age_ms,
            idle_ms,
            buffered_bytes: (c.stdout.len() + c.stderr.len()) as u64,
            bytes_dropped: snapshot.bytes_dropped,
            stdin_open: c.stdin.is_open(),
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

/// Signal a stored pid's process group only while the row is `Running`.
///
/// The core lock is held across the phase check and the signal, and the
/// monitor takes the same lock to publish an exit or a lost child and to
/// release its handle. A caller that sees the exit or the loss therefore
/// never signals. A caller that saw `Running` has signalled before that was
/// published, but not necessarily before the kernel reaped the child: the
/// wait runs outside this lock, so a signal that takes the lock between the
/// reap and the publication still names the stored pid's group, and the
/// kernel may have recycled that pid. Closing that window needs the monitor
/// to learn of the exit before the child is reaped, for example through a
/// pidfd taken at spawn or a `waitid` that leaves the child unreaped.
/// `Ok(false)` means nothing was sent because the row is no longer running.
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
    super::signal_target::while_running(state.phase == Phase::Running, os_pid, sig, signal)
}

/// Whether a failed exit observation means the child is no longer this
/// process's.
///
/// Only the kernel's "no such child" does: another `waitpid` reaped the child,
/// so its pid is free and may have been recycled, and nothing may signal it.
/// Every other error leaves the child owned. The pinned standard library does
/// not retry an interrupted `waitpid`, so an interruption reaches this arm and
/// says nothing about the child.
#[cfg(unix)]
pub(super) fn observation_lost(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(nix::errno::Errno::ECHILD as i32)
}

/// A live `Child` owns its process handle on Windows, so a wait error cannot
/// mean another waiter reaped the child. The handle is dropped normally, which
/// runs `kill_on_drop` on a process this daemon still owns.
#[cfg(not(unix))]
pub(super) fn observation_lost(_error: &std::io::Error) -> bool {
    false
}

/// The exit observation the monitor awaits, named so a test can supply one.
type ExitWait<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<std::process::ExitStatus>> + Send + 'a>>;

/// Await the child's exit, or retire it when the monitor is cancelled.
///
/// A lost child returns its error. An interrupted observation is asked again:
/// it is not a loss, and retiring on it would kill a child that is still
/// running. Any other error leaves the child owned but unobserved, so the
/// monitor retires it: it asks once more, kills the child if it still runs,
/// and waits for that exit.
pub(super) async fn observe_exit(
    child: &mut tokio::process::Child,
    terminate: &CancellationToken,
    mut wait: impl FnMut(&mut tokio::process::Child) -> ExitWait<'_>,
) -> std::io::Result<std::process::ExitStatus> {
    'observe: loop {
        tokio::select! {
            biased;
            status = wait(child) => {
                use super::exit_confirmation::{MonitorObservation, monitor_observation};
                match monitor_observation(status, observation_lost, |error| {
                    error.kind() == std::io::ErrorKind::Interrupted
                }) {
                    MonitorObservation::Confirmed(status) => return Ok(status),
                    MonitorObservation::Lost(error) => return Err(error),
                    MonitorObservation::Retry => continue 'observe,
                    MonitorObservation::Retire => return retire_child(child).await,
                }
            },
            () = terminate.cancelled() => return retire_child(child).await,
        }
    }
}

/// Retire a child the monitor still holds.
///
/// `try_wait` asks the kernel immediately before any signal: an exit that is
/// already observable is reaped, `ECHILD` means this process no longer owns
/// the child and its pid is never signalled, an interrupted question is asked
/// again, and only `Ok(None)` leaves a running child to kill.
///
/// The question and the signal do not run under the core lock, so another
/// waiter can reap the child between them. A leader that has already exited
/// is reaped and reported; its group is not signalled, because that reap
/// frees the pid. A child that is reaped after `Ok(None)` and before the
/// signal leaves the same window that [`signal_running`] documents: the
/// kernel may have recycled that pid, and the signal then names whatever
/// owns it.
pub(super) async fn retire_child(
    child: &mut tokio::process::Child,
) -> std::io::Result<std::process::ExitStatus> {
    retire_child_with(child, tokio::process::Child::try_wait).await
}

/// [`retire_child`] with the observation named, so a test can interrupt it.
pub(super) async fn retire_child_with(
    child: &mut tokio::process::Child,
    mut try_wait: impl FnMut(
        &mut tokio::process::Child,
    ) -> std::io::Result<Option<std::process::ExitStatus>>,
) -> std::io::Result<std::process::ExitStatus> {
    loop {
        let observed = try_wait(child);
        match super::exit_confirmation::signal_after_probe(&mut *child, observed, |child| {
            if let Some(pid) = child.id() {
                let signalled = send_signal(pid, HostSignal::Kill).is_ok();
                let killed = child.start_kill().is_ok();
                if !signalled && !killed {
                    // Keep the monitor until exit is confirmed or custody is lost.
                    tracing::warn!(pid, "retirement could not signal a running child");
                }
            }
        }) {
            Ok(Some(status)) => return Ok(status),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
            Ok(None) => return wait_after_kill(child, |child| Box::pin(child.wait())).await,
        }
    }
}

/// Await the exit that follows the kill, with the wait named so a test can
/// fail it.
///
/// An interrupted wait is asked again. A lost child stays lost. Any other
/// failure is answered with one more `try_wait`: the kill has usually made
/// the exit observable, and a recorded exit is worth more than the error.
/// When that question says the child was reaped elsewhere, that is returned,
/// so a pid that may have been recycled is never released as still owned.
///
/// A child that is still running keeps its monitor. The kill has been sent,
/// but `start_kill` disarms `kill_on_drop`, so releasing the handle would
/// publish a loss and free the row's interlock and capacity while the child
/// could still run. This loop therefore asks again until the exit is
/// confirmed or the kernel says the child is no longer this process's.
pub(super) async fn wait_after_kill(
    child: &mut tokio::process::Child,
    mut wait: impl FnMut(&mut tokio::process::Child) -> ExitWait<'_>,
) -> std::io::Result<std::process::ExitStatus> {
    loop {
        match wait(child).await {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if observation_lost(&error) => return Err(error),
            Err(_) => {
                if let Some(done) = super::exit_confirmation::finish_retirement_probe(
                    child.try_wait(),
                    observation_lost,
                ) {
                    return done;
                }
                // The monitor still owns the child, so keep waiting.
            },
            status => return status,
        }
    }
}

/// Release the monitor's handle once a failed observation is published. The
/// caller holds the core lock.
///
/// A lost child is forgotten: another waiter reaped its pid, so the kernel may
/// have recycled it, and `kill_on_drop` must not signal whatever owns it now.
/// The pinned Tokio release cannot disarm that on a live `Child`, so the
/// handle and its descriptor stay open for the life of the daemon. Any other
/// child is still this process's, so the handle is dropped here. That runs
/// `kill_on_drop` under the lock and ends a child whose exit could not be
/// observed before the loss is published.
pub(super) fn release_unobserved(child: tokio::process::Child, lost: bool) {
    if lost {
        std::mem::forget(child);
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

pub(in crate::engine::wasm::host::process) struct ExitCleanup {
    pub(in crate::engine::wasm::host::process) injection:
        Option<super::super::inject::InjectionGuard>,
    pub(in crate::engine::wasm::host::process) storage_mount:
        Option<crate::context::ProcessStorageMount>,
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
            // already observable is reported, never replaced by a kill. Only
            // `ECHILD` is a lost child; any other wait error is retired while
            // this process still owns it.
            let status = observe_exit(&mut child, &terminate, |child| Box::pin(child.wait())).await;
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
                        state.stdin.close();
                        release_unobserved(child, observation_lost(&error));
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
                c.stdin.close();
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
                Ok(0) => {
                    let mut state = core
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let ProcessCore { stdout, stderr, .. } = &mut *state;
                    LogRing::mark_eof(stdout, stderr, which);
                    break;
                },
                Ok(n) => {
                    let Some((stdout, bytes)) =
                        super::log_window::route_prefix(&chunk, n, matches!(which, Stream::Out))
                    else {
                        break;
                    };
                    let mut accepted = false;
                    while !accepted {
                        {
                            let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
                            let ring = if stdout { &mut c.stdout } else { &mut c.stderr };
                            accepted = ring.push(bytes);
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

#[cfg(all(test, unix))]
pub(super) struct RejectedExitGate {
    pub(super) started: tokio::sync::oneshot::Sender<()>,
    pub(super) release: tokio::sync::oneshot::Receiver<()>,
}

/// Retain cleanup resources until the rejected child exits or custody is lost.
pub(super) async fn retire_rejected(
    mut child: tokio::process::Child,
    cleanup: ExitCleanup,
    reservation: tokio_util::task::task_tracker::TaskTrackerToken,
    #[cfg(all(test, unix))] mut exit_gate: Option<RejectedExitGate>,
) -> tokio_util::task::task_tracker::TaskTrackerToken {
    use super::exit_confirmation::{RejectedCleanup, admit_rejected_cleanup};

    let mut pending = cleanup;
    let cleanup = loop {
        #[cfg(all(test, unix))]
        if let Some(gate) = exit_gate.take() {
            let _ = gate.started.send(());
            let _ = gate.release.await;
        }
        match admit_rejected_cleanup(pending, retire_child(&mut child).await, observation_lost) {
            Ok(RejectedCleanup::Exited(cleanup)) => break cleanup,
            Ok(RejectedCleanup::Lost(cleanup)) => {
                release_unobserved(child, true);
                break cleanup;
            },
            Err((retained, error)) => {
                pending = retained;
                tracing::warn!(%error, "Failed to observe rejected persistent child exit");
                tokio::time::sleep(Duration::from_millis(25)).await;
            },
        }
    };
    if let Some(mount) = cleanup.storage_mount {
        mount.close_async().await;
    }
    super::cleanup::finish_rejected_cleanup(cleanup.injection, reservation, drop)
}

/// Request termination while the monitor retains the child through exit.
///
/// A row whose monitor lost the child is not signalled once the loss is
/// published: that monitor has left its wait, so the token only tells it to
/// finish the cleanup it owns.
pub(super) fn reap_entry(entry: PersistentEntry) {
    super::reap::request_termination(entry.terminate, |token| token.cancel());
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
    // Both platform paths refuse zero. On Unix zero would address the caller’s process group.
    #[cfg(unix)]
    {
        use nix::sys::signal::Signal;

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
        super::signal_target::deliver(
            pid,
            native,
            |target, signal| {
                nix::sys::signal::killpg(nix::unistd::Pid::from_raw(target), signal).is_ok()
            },
            |target, signal| nix::sys::signal::kill(nix::unistd::Pid::from_raw(target), signal),
        )
        .map_err(|error| match error {
            super::signal_target::DeliveryError::Closed => ErrorCode::Closed,
            super::signal_target::DeliveryError::InvalidPid => ErrorCode::InvalidInput,
            super::signal_target::DeliveryError::Send(e) => {
                ErrorCode::Unknown(format!("signal {sig:?}: {e}"))
            },
        })
    }
    #[cfg(not(unix))]
    {
        if pid == 0 {
            return Err(ErrorCode::Closed);
        }
        let _ = sig;
        Err(ErrorCode::Unknown(
            "process signals unsupported on this platform".to_string(),
        ))
    }
}
