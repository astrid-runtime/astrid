//! `PersistentProcessRegistry` — host-owned storage for the PERSISTENT tier
//! of `astrid:process@1.0.0`.
//!
//! # Why this exists
//!
//! The EPHEMERAL tier (`spawn-background`) stores its `ManagedProcess` inside
//! the spawning instance's wasmtime resource table, so the child is reaped
//! when that instance is reset on return to the dynamic pool. A background
//! process started in one tool invocation therefore cannot survive to the
//! next — the split `spawn → read-logs → stop` pattern is impossible on a
//! pooled, stateless instance.
//!
//! The persistent tier relocates ownership OFF the instance: the child, its
//! log rings, and its stdin pipe live in this registry, which is an `Arc`
//! cloned into every pooled `HostState` of a capsule exactly like
//! [`ProcessTracker`](super::ProcessTracker). The registry outlives any
//! single instance, so a `process-id` minted on instance A is reattachable
//! from instance B.
//!
//! # Lifetime & reaping
//!
//! Reaped by explicit [`stop`](Self::stop) / [`release`](Self::release); the
//! per-entry idle / max-lifetime / exit-retention TTLs (the
//! [`reap_sweep`](Self::reap_sweep) the engine drives on a timer); or capsule
//! unload / daemon graceful shutdown ([`shutdown`](Self::shutdown)). NOT by
//! instance reset.
//!
//! On Linux the child is spawned under `bwrap --unshare-all --die-with-parent`
//! so the kernel reaps it even on a daemon SIGKILL. macOS Seatbelt has no
//! die-with-parent, so a daemon *hard crash* can orphan a still-sandboxed
//! child; graceful shutdown and capsule unload reap correctly. A weaker
//! cleanup guarantee, not a containment gap — the orphan stays inside its
//! Seatbelt profile.
//!
//! # Security model
//!
//! The `process-id` is a 256-bit host-minted CSPRNG token (lowercase base32,
//! see [`ids`]). A keyed BLAKE3 digest indexes each entry. The entry retains
//! the token so its owner can recover it through status and list. Token
//! lookup requires both the token and the matching creator and capsule.
//! Possession of another capsule’s token grants no access. Release is idempotent
//! for an absent entry and refuses a foreign entry.

use super::{process_batch, registry_keys, spawn_admission};

mod admission;
mod cleanup;
mod config;
mod entry;
mod exit_confirmation;
mod ids;
pub(super) mod log_window;
mod publication;
mod quota;
mod reap;
#[cfg(test)]
mod registry_tests;
mod retirement;
mod ring;
mod selection;
pub(super) mod signal_target;
mod snapshot;
pub(super) mod stdin_custody;
pub(super) use admission::admit_and_prepare;
use selection::Selection;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use astrid_core::principal::PrincipalId;
use rand::{TryRng, rngs::SysRng};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
    ErrorCode, ExitInfo, LogChunk, LogCursor, LogStream, OverflowPolicy, ProcessInfo,
    ProcessSignal, ReadLogsResult,
};

use config::{
    DEFAULT_STOP_GRACE, MAX_READ_SINCE_BYTES, MAX_REGISTRY_ENTRIES, MAX_RETAINED_PER_PRINCIPAL,
    MAX_STDIN_WRITE, MAX_STOP_GRACE, clamp_label, clamp_log_ring, overflow_from_wit, resolve_ttls,
};
pub(super) use entry::ExitCleanup;
use entry::{
    HostSignal, PersistentEntry, Phase, ProcessCore, current_exit, is_unobserved, map_signal,
    reap_entry, signal_running, spawn_monitor, spawn_ring_reader, wait_for_exit,
};
use ids::mint_id;
use ring::{LogRing, Stream, decode_cursor, encode_cursor};
use stdin_custody::Stdin;

/// Keyed-hash map key derived from a `process-id` token.
type IdHash = [u8; 32];

impl From<quota::Refusal> for ErrorCode {
    fn from(refusal: quota::Refusal) -> Self {
        match refusal {
            quota::Refusal::Cancelled => Self::Cancelled,
            quota::Refusal::RegistryFull => Self::RegistryFull,
            quota::Refusal::Quota => Self::Quota,
        }
    }
}

/// A cancelled write must close the pipe it removed from `ProcessCore` and
/// publish the closed state. The host's cancellable block-on drops the write
/// future when retirement fires, including while `write_all` is pending.
struct CheckedOutStdin {
    core: Arc<Mutex<ProcessCore>>,
    pipe: Option<tokio::process::ChildStdin>,
}

impl Drop for CheckedOutStdin {
    fn drop(&mut self) {
        stdin_custody::cancel_checkout(
            &self.core,
            self.pipe.take(),
            |core| {
                core.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .stdin
                    .close();
            },
            drop,
        );
    }
}

/// Everything the registry needs to take ownership of a freshly-spawned
/// child. The caller (`spawn-persistent` host fn) has already run the
/// `host_process` capability gate and built the sandboxed `Child`; the
/// registry normalises the request knobs and enforces the caps.
pub(in crate::engine::wasm::host::process) struct SpawnParams {
    pub(in crate::engine::wasm::host::process) creator: PrincipalId,
    pub(in crate::engine::wasm::host::process) capsule_id: Arc<str>,
    /// cmd + args, as the capsule requested it (for display / label default).
    pub(in crate::engine::wasm::host::process) command: String,
    pub(in crate::engine::wasm::host::process) os_pid: u32,
    pub(in crate::engine::wasm::host::process) child: tokio::process::Child,
    pub(in crate::engine::wasm::host::process) stdout: tokio::process::ChildStdout,
    pub(in crate::engine::wasm::host::process) stderr: tokio::process::ChildStderr,
    pub(in crate::engine::wasm::host::process) stdin: Option<tokio::process::ChildStdin>,
    /// Per-principal CONCURRENT cap (the profile's `max_background_processes`).
    pub(in crate::engine::wasm::host::process) concurrent_cap: usize,
    // ---- raw request knobs (normalised inside `spawn`) ----
    pub(in crate::engine::wasm::host::process) label: Option<String>,
    pub(in crate::engine::wasm::host::process) overflow: Option<OverflowPolicy>,
    pub(in crate::engine::wasm::host::process) log_ring_bytes: Option<u32>,
    pub(in crate::engine::wasm::host::process) max_lifetime_ms: Option<u64>,
    pub(in crate::engine::wasm::host::process) idle_timeout_ms: Option<u64>,
    pub(in crate::engine::wasm::host::process) exit_retention_ms: Option<u64>,
    /// Cleanup guard for any read-only file injections wired into the child's
    /// sandbox. Held by the monitor until the child exits.
    pub(in crate::engine::wasm::host::process) injection_guard:
        Option<super::inject::InjectionGuard>,
    /// Kernel-issued native storage projection kept until process reap.
    pub(in crate::engine::wasm::host::process) process_storage_mount:
        Option<crate::context::ProcessStorageMount>,
}

/// Host-owned registry of a capsule's persistent processes. Cloned (`Arc`)
/// into every pooled `HostState` so an id survives instance churn.
pub struct PersistentProcessRegistry {
    entries: Mutex<HashMap<IdHash, PersistentEntry>>,
    monitors: TaskTracker,
    #[cfg(all(test, unix))]
    rejected_exit: Mutex<Option<entry::RejectedExitGate>>,
    /// Per-registry random key for the keyed BLAKE3 id hash, so the stored
    /// map keys are not a precomputable function of the token alone.
    hash_key: [u8; 32],
    /// The daemon runtime — children must NOT be owned by an instance's
    /// executor or they would die with the instance.
    runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for PersistentProcessRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.entries.lock().map(|e| e.len()).unwrap_or(0);
        f.debug_struct("PersistentProcessRegistry")
            .field("entries", &n)
            .finish()
    }
}

/// A pre-launch tracker reservation owned by this registry.
pub(super) struct LaunchReservation<'a> {
    registry: &'a PersistentProcessRegistry,
    token: tokio_util::task::task_tracker::TaskTrackerToken,
}

impl LaunchReservation<'_> {
    pub(super) fn publish(self, params: SpawnParams) -> Result<String, ErrorCode> {
        self.registry.publish(params, self.token)
    }

    pub(super) fn retire(self, child: tokio::process::Child, cleanup: ExitCleanup) {
        #[cfg(all(test, unix))]
        let exit_gate = self
            .registry
            .rejected_exit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        publication::start_rejected_retirement(
            self.token,
            child,
            cleanup,
            |reservation, child, cleanup| {
                self.registry.runtime.spawn(async move {
                    let finished = entry::retire_rejected(
                        child,
                        cleanup,
                        reservation,
                        #[cfg(all(test, unix))]
                        exit_gate,
                    )
                    .await;
                    drop(finished);
                });
            },
        );
    }
}

impl PersistentProcessRegistry {
    /// Construct a registry bound to a tokio runtime handle.
    #[must_use]
    pub fn new(runtime: tokio::runtime::Handle) -> Self {
        let mut hash_key = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut hash_key)
            .expect("OS CSPRNG unavailable while creating process registry hash key");
        Self {
            entries: Mutex::new(selection::empty_registry()),
            monitors: TaskTracker::new(),
            #[cfg(all(test, unix))]
            rejected_exit: Mutex::new(None),
            hash_key,
            runtime,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IdHash, PersistentEntry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn key_of(&self, id: &str) -> IdHash {
        *blake3::keyed_hash(&self.hash_key, id.as_bytes()).as_bytes()
    }

    /// Resolve a token to the shared handles needed to act WITHOUT holding
    /// the map lock, IF the caller owns it. Touches the idle clock.
    fn resolve(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
    ) -> Result<entry::Resolved, ErrorCode> {
        let key = self.key_of(id);
        let map = self.lock();
        let Selection::Owned(entry) =
            selection::select(&map, &key, |e| e.owned_by(principal, capsule_id))
        else {
            return Err(ErrorCode::NoSuchProcess);
        };
        if let Ok(mut core) = entry.core.lock() {
            core.last_touch = Instant::now();
        }
        Ok(entry::Resolved {
            key,
            core: Arc::clone(&entry.core),
            exit_rx: entry.exit_rx.clone(),
            os_pid: entry.os_pid,
        })
    }

    /// Reserve membership before creating a child. Shutdown seals this gate
    /// under the same lock and waits for every reservation to finish.
    pub(super) fn reserve_launch(&self) -> Result<LaunchReservation<'_>, ErrorCode> {
        let token = cleanup::reserve_while_open(
            self.lock(),
            &self.monitors,
            |_, tracker| tracker.is_closed(),
            |_, tracker| tracker.token(),
        )
        .ok_or(ErrorCode::Cancelled)?;
        Ok(LaunchReservation {
            registry: self,
            token,
        })
    }

    #[cfg(test)]
    pub(in crate::engine::wasm::host::process) fn spawn(
        &self,
        p: SpawnParams,
    ) -> Result<String, ErrorCode> {
        self.reserve_launch()?.publish(p)
    }

    /// Publish a child covered by a pre-launch reservation.
    fn publish(
        &self,
        p: SpawnParams,
        token: tokio_util::task::task_tracker::TaskTrackerToken,
    ) -> Result<String, ErrorCode> {
        let mut map = self.lock();
        if let Err(refusal) =
            quota::registry(self.monitors.is_closed(), map.len(), MAX_REGISTRY_ENTRIES)
        {
            drop(map);
            return self.reject_spawn(token, p, refusal.into());
        }
        let (retained, live) = quota::count(&map, |entry| {
            if !registry_keys::owned_by(
                p.creator.as_str().as_bytes(),
                entry.creator.as_str().as_bytes(),
            ) {
                quota::Charge::Foreign
            } else if entry.is_live() {
                quota::Charge::Live
            } else {
                quota::Charge::Retained
            }
        });
        if let Err(refusal) =
            quota::owner(retained, MAX_RETAINED_PER_PRINCIPAL, live, p.concurrent_cap)
        {
            drop(map);
            return self.reject_spawn(token, p, refusal.into());
        }

        let label = clamp_label(p.label, &p.command);
        let log_ring = clamp_log_ring(p.log_ring_bytes);
        let overflow = overflow_from_wit(p.overflow);
        let (max_lifetime, idle_timeout, exit_retention) =
            resolve_ttls(p.max_lifetime_ms, p.idle_timeout_ms, p.exit_retention_ms);

        let core = Arc::new(Mutex::new(ProcessCore {
            phase: Phase::Running,
            exit: None,
            exited_at: None,
            stdout: LogRing::new(log_ring, overflow),
            stderr: LogRing::new(log_ring, overflow),
            stdin: Stdin::new(p.stdin),
            last_touch: Instant::now(),
        }));
        log_window::start_readers(
            &core,
            (p.stdout, p.stderr),
            |core, stdout| {
                spawn_ring_reader(&self.runtime, stdout, Arc::clone(core), Stream::Out);
            },
            |core, stderr| {
                spawn_ring_reader(&self.runtime, stderr, Arc::clone(core), Stream::Err);
            },
        );
        let (exit_tx, exit_rx) = watch::channel::<Option<entry::ExitRecord>>(None);
        let terminate = publication::start_monitor(
            p.child,
            ExitCleanup {
                injection: p.injection_guard,
                storage_mount: p.process_storage_mount,
            },
            token,
            CancellationToken::new(),
            |child, cleanup, reservation, terminate| {
                spawn_monitor(
                    reservation,
                    &self.runtime,
                    child,
                    Arc::clone(&core),
                    exit_tx,
                    terminate.clone(),
                    cleanup,
                );
            },
        );

        publication::publish(
            &mut map,
            terminate,
            |_| mint_id(),
            |token| self.key_of(token),
            |id, terminate| PersistentEntry {
                id: id.clone(),
                creator: p.creator,
                capsule_id: p.capsule_id,
                label,
                command: p.command,
                os_pid: p.os_pid,
                spawned_at: Instant::now(),
                max_lifetime,
                idle_timeout,
                exit_retention,
                core,
                exit_rx,
                terminate,
            },
        )
        .map_err(|terminate| {
            reap::request_termination(terminate, |token| token.cancel());
            ErrorCode::Unknown("process-id collision space exhausted".to_string())
        })
    }

    fn reject_spawn(
        &self,
        token: tokio_util::task::task_tracker::TaskTrackerToken,
        params: SpawnParams,
        error: ErrorCode,
    ) -> Result<String, ErrorCode> {
        quota::reject(params, error, |params| {
            LaunchReservation {
                registry: self,
                token,
            }
            .retire(
                params.child,
                ExitCleanup {
                    injection: params.injection_guard,
                    storage_mount: params.process_storage_mount,
                },
            );
        })
    }

    /// Number of LIVE (not-yet-exited) persistent processes a principal owns.
    /// Lets the ephemeral `spawn-background` tier share the per-principal
    /// concurrent cap with the persistent tier (and vice-versa).
    pub(in crate::engine::wasm::host::process) fn live_count(
        &self,
        principal: &PrincipalId,
    ) -> usize {
        self.lock()
            .values()
            .filter(|e| &e.creator == principal && e.is_live())
            .count()
    }

    /// Total number of LIVE persistent processes across every principal.
    ///
    /// Consulted by the workspace copy-on-write promote/rollback interlock to
    /// refuse mutating the merged tree while a persistent child that outlived
    /// its spawning invocation may still be running in it.
    #[must_use]
    pub(crate) fn total_live(&self) -> usize {
        self.lock().values().filter(|e| e.is_live()).count()
    }

    /// Non-draining status snapshot of one process.
    pub(in crate::engine::wasm::host::process) fn status(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
    ) -> Result<ProcessInfo, ErrorCode> {
        let key = self.key_of(id);
        let map = self.lock();
        selection::disclose(
            &map,
            &key,
            |e| e.owned_by(principal, capsule_id),
            PersistentEntry::info,
        )
        .ok_or(ErrorCode::NoSuchProcess)
    }

    /// `status` for many ids in one pass; unknown / unowned ids are absent.
    pub(in crate::engine::wasm::host::process) fn status_many(
        &self,
        ids: &[String],
        principal: &PrincipalId,
        capsule_id: &str,
    ) -> Vec<ProcessInfo> {
        let map = self.lock();
        selection::disclose_many(ids, |id| {
            selection::disclose(
                &map,
                &self.key_of(id),
                |e| e.owned_by(principal, capsule_id),
                PersistentEntry::info,
            )
        })
    }

    /// List the caller `(capsule, principal)`'s processes, optional label
    /// substring filter.
    pub(in crate::engine::wasm::host::process) fn list(
        &self,
        principal: &PrincipalId,
        capsule_id: &str,
        label_filter: Option<&str>,
    ) -> Vec<ProcessInfo> {
        let map = self.lock();
        selection::list(
            &map,
            |entry| {
                entry.owned_by(principal, capsule_id)
                    && label_filter.is_none_or(|filter| entry.label.contains(filter))
            },
            PersistentEntry::info,
        )
    }

    /// Drain both rings (the `read-logs` semantics).
    pub(in crate::engine::wasm::host::process) fn read_logs(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
    ) -> Result<ReadLogsResult, ErrorCode> {
        let r = self.resolve(id, principal, capsule_id)?;
        let mut core = r.core.lock().unwrap_or_else(|e| e.into_inner());
        let ProcessCore { stdout, stderr, .. } = &mut *core;
        let (stdout, stderr) = LogRing::drain_pair(stdout, stderr);
        let stdout = String::from_utf8_lossy(&stdout).into_owned();
        let stderr = String::from_utf8_lossy(&stderr).into_owned();
        let running = core.phase == Phase::Running;
        let exit = core.exit.map(Into::into);
        Ok(ReadLogsResult {
            stdout,
            stderr,
            running,
            exit,
        })
    }

    /// Non-draining, cursor-addressed read over one stream.
    pub(in crate::engine::wasm::host::process) fn read_since(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
        which: LogStream,
        cursor: &LogCursor,
        max_bytes: u32,
    ) -> Result<LogChunk, ErrorCode> {
        let r = self.resolve(id, principal, capsule_id)?;
        let max = (max_bytes as usize).min(MAX_READ_SINCE_BYTES);
        let from = decode_cursor(cursor)?;
        let core = r.core.lock().unwrap_or_else(|e| e.into_inner());
        let ring = log_window::select(
            &core.stdout,
            &core.stderr,
            matches!(which, LogStream::Stdout),
        );
        // An unobserved row is never reported as drained: if its child is
        // still alive it still holds this pipe open.
        let exited = core.phase == Phase::Exited;
        let (data, next, dropped) = ring.read_since(from, max);
        let drained_eof = ring.drained_eof(exited, next);
        Ok(LogChunk {
            data,
            next: encode_cursor(next),
            bytes_dropped: dropped,
            drained_eof,
        })
    }

    /// Fire-and-forget signal to the child's process group. A signal to an
    /// already-exited (but unreaped) id is an idempotent success.
    ///
    /// The signal is sent under the core lock while the row is running, so it
    /// cannot name a pid after the monitor has published that it lost the
    /// child. The window before that publication is stated on
    /// `signal_running`.
    pub(in crate::engine::wasm::host::process) fn signal(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
        sig: ProcessSignal,
    ) -> Result<(), ErrorCode> {
        let r = self.resolve(id, principal, capsule_id)?;
        signal_running(&r.core, r.os_pid, map_signal(sig)).map(|_| ())
    }

    /// Write to stdin (requires `keep-stdin-open`).
    pub(in crate::engine::wasm::host::process) async fn write_stdin(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
        data: &[u8],
    ) -> Result<u32, ErrorCode> {
        let (selected, data) = stdin_custody::admit_write(
            id,
            principal,
            capsule_id,
            data,
            MAX_STDIN_WRITE,
            |id, principal, capsule| self.resolve(id, principal, capsule),
            || ErrorCode::TooLarge,
        )?;
        let core = selected.core;
        // Take the pipe out under the lock, write outside it, restore it.
        let pipe = {
            let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
            c.stdin.checkout().ok_or(ErrorCode::Closed)?
        };
        let mut checkout = CheckedOutStdin {
            core: Arc::clone(&core),
            pipe: Some(pipe),
        };
        let Some(pipe) = checkout.pipe.as_mut() else {
            return Err(ErrorCode::Closed);
        };
        let result = pipe.write_all(data).await;
        let pipe = checkout.pipe.take().ok_or(ErrorCode::Closed)?;
        let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
        stdin_custody::complete_write(&mut c.stdin, pipe, result, data)
            .map(|written| written as u32)
            .map_err(|_| ErrorCode::Closed)
    }

    /// Close stdin (child sees EOF). Idempotent.
    pub(in crate::engine::wasm::host::process) fn close_stdin(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
    ) -> Result<(), ErrorCode> {
        let core = self.resolve(id, principal, capsule_id)?.core;
        let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
        c.stdin.close();
        Ok(())
    }

    /// Await exit up to a bounded timeout. Does NOT reap.
    pub(in crate::engine::wasm::host::process) async fn wait(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
        timeout: Duration,
    ) -> Result<ExitInfo, ErrorCode> {
        let r = self.resolve(id, principal, capsule_id)?;
        if is_unobserved(&r.core) {
            return Err(lost_monitor());
        }
        if let Some(e) = current_exit(&r.core) {
            return Ok(e.into());
        }
        let mut rx = r.exit_rx;
        let observed = tokio::time::timeout(timeout, wait_for_exit(&mut rx)).await;
        // The monitor may have failed while this wait was pending. That is an
        // error with no exit record, not a closed-channel observation.
        if is_unobserved(&r.core) {
            return Err(lost_monitor());
        }
        confirmed_exit(observed, r.os_pid).map(|exit| exit.into_record().into())
    }

    /// Graceful terminal stop: SIGTERM → grace → SIGKILL, then remove the id
    /// (frees the concurrent + retained slot) only after the monitor confirms
    /// an exit.
    ///
    /// `wait-timeout` while the monitor is still open but never confirms an
    /// exit; the entry stays. `unknown` when the monitor lost the child:
    /// nothing is signalled once the loss is published, no exit is invented,
    /// and [`release`](Self::release) accepts the row. A signal that takes the
    /// core lock before that publication can still name the stored pid's
    /// group; [`signal_running`] states that window. Should a monitor end without
    /// recording anything, its row stays running: `stop` reports `unknown`
    /// because its exit channel is closed, `release` refuses it, and the idle
    /// sweep removes it. After a confirmed exit, `stop` removes the row and
    /// waits up to `MAX_STOP_GRACE` for the monitor's cleanup before returning
    /// the confirmed exit. The monitor retains cleanup ownership on timeout.
    /// Every signal is sent under the core lock while the row is running.
    pub(in crate::engine::wasm::host::process) async fn stop(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
        grace: Option<Duration>,
    ) -> Result<ExitInfo, ErrorCode> {
        let r = self.resolve(id, principal, capsule_id)?;
        if is_unobserved(&r.core) {
            return Err(lost_monitor());
        }
        let grace = grace.unwrap_or(DEFAULT_STOP_GRACE).min(MAX_STOP_GRACE);

        let recorded = current_exit(&r.core).or_else(|| *r.exit_rx.borrow());
        let exit = if recorded.is_some() {
            confirmed_exit(Ok(recorded), r.os_pid)?
        } else {
            // A clone: the receiver on the row is read again for the cleanup
            // wait after the removal below.
            let mut rx = r.exit_rx.clone();
            // has_changed returns Err when all senders are gone. The pinned
            // Tokio release does not expose Receiver::is_closed.
            if rx.has_changed().is_err() {
                if is_unobserved(&r.core) {
                    return Err(lost_monitor());
                }
                confirmed_exit(Ok(*rx.borrow()), r.os_pid)?
            } else {
                if !stop_signal(&r.core, r.os_pid, HostSignal::Term)? {
                    refuse_if_unobserved(&r.core)?;
                }
                match tokio::time::timeout(grace, wait_for_exit(&mut rx)).await {
                    Err(_) => {
                        refuse_if_unobserved(&r.core)?;
                        let monitor_open = rx.has_changed().is_ok();
                        // Same sources as the check before SIGTERM. The monitor
                        // may already have stored an exit this wait did not see.
                        let recorded = current_exit(&r.core).or_else(|| *rx.borrow());
                        if recorded.is_some() || !monitor_open {
                            confirmed_exit(Ok(recorded), r.os_pid)?
                        } else {
                            if !stop_signal(&r.core, r.os_pid, HostSignal::Kill)? {
                                refuse_if_unobserved(&r.core)?;
                            }
                            let observation =
                                tokio::time::timeout(MAX_STOP_GRACE, wait_for_exit(&mut rx)).await;
                            refuse_if_unobserved(&r.core)?;
                            confirmed_exit(observation, r.os_pid)?
                        }
                    },
                    observation => {
                        if is_unobserved(&r.core) {
                            return Err(lost_monitor());
                        }
                        confirmed_exit(observation, r.os_pid)?
                    },
                }
            }
        };
        // Remove under the lock and let the monitor finish cleanup outside it.
        let (exit, mut exit_rx) = exit_confirmation::retire_confirmed(
            r.key,
            exit,
            r.exit_rx,
            |key| self.remove_stopped_entry(&key, &r.core),
            reap_entry,
        );
        // The monitor publishes exit before closing the projection, then
        // drops the sole sender when cleanup is finished.
        if tokio::time::timeout(MAX_STOP_GRACE, async {
            while exit_rx.changed().await.is_ok() {}
        })
        .await
        .is_err()
        {
            tracing::warn!("persistent process cleanup outlasted the confirmed exit wait");
        }
        Ok(exit.into())
    }

    /// Remove only the process that supplied the confirmed exit record.
    fn remove_stopped_entry(
        &self,
        key: &IdHash,
        core: &Arc<Mutex<ProcessCore>>,
    ) -> Option<PersistentEntry> {
        selection::remove_if_same(&mut self.lock(), key, |entry| {
            Arc::ptr_eq(&entry.core, core)
        })
    }

    /// Drop retention of an ALREADY-EXITED process. `invalid-input` if still
    /// running. Idempotent (an unknown id is success — already gone).
    pub(in crate::engine::wasm::host::process) fn release(
        &self,
        id: &str,
        principal: &PrincipalId,
        capsule_id: &str,
    ) -> Result<(), ErrorCode> {
        let key = self.key_of(id);
        let outcome = selection::release(
            &mut self.lock(),
            &key,
            |entry| entry.owned_by(principal, capsule_id),
            PersistentEntry::is_live,
        );
        selection::finish_release(
            outcome,
            ErrorCode::NoSuchProcess,
            ErrorCode::InvalidInput,
            reap_entry,
        )
    }

    /// Sweep idle / over-lifetime / exit-retention-elapsed entries. The
    /// engine drives this on a timer. Returns the count reaped.
    pub fn reap_sweep(&self) -> usize {
        let now = Instant::now();
        let mut to_remove: Vec<IdHash> = Vec::new();
        {
            let map = self.lock();
            for (key, e) in map.iter() {
                let (phase, exited_at, idle) = {
                    let c = e.core.lock().unwrap_or_else(|p| p.into_inner());
                    (
                        c.phase,
                        c.exited_at,
                        now.saturating_duration_since(c.last_touch),
                    )
                };
                let reap = match phase {
                    Phase::Exited | Phase::Unobserved => exited_at
                        .map(|t| now.saturating_duration_since(t) >= e.exit_retention)
                        .unwrap_or(true),
                    Phase::Running => {
                        now.saturating_duration_since(e.spawned_at) >= e.max_lifetime
                            || idle >= e.idle_timeout
                    },
                };
                if reap {
                    to_remove.push(*key);
                }
            }
        }
        let mut reaped = Vec::new();
        {
            let mut map = self.lock();
            for key in to_remove {
                if let Some(entry) = map.remove(&key) {
                    reaped.push(entry);
                }
            }
        }
        // Request termination outside the map lock.
        let n = reaped.len();
        process_batch::reap_batch(reaped, &mut NativeReaper);
        n
    }

    /// Request termination and clear the current entries.
    pub fn shutdown(&self) {
        let drained = cleanup::take_all(&mut self.lock());
        cleanup::reap_all(drained, &mut NativeReaper);
    }

    /// Seal registration and wait for every monitor, including those whose
    /// entries were already removed by a principal or the idle reaper.
    pub(crate) async fn shutdown_and_wait(&self) {
        cleanup::seal_sweep_wait(
            self,
            |registry| {
                let _entries = registry.lock();
                registry.monitors.close();
            },
            Self::shutdown,
            |registry| registry.monitors.wait(),
        )
        .await;
    }

    /// Kill and remove entries owned by one retiring principal only.
    pub fn shutdown_for(&self, principal: &PrincipalId) {
        let removed = retirement::drain_for(&mut self.lock(), |entry| {
            registry_keys::owned_by(
                principal.as_str().as_bytes(),
                entry.creator.as_str().as_bytes(),
            )
        });
        process_batch::reap_batch(removed, &mut NativeReaper);
    }
}

struct NativeReaper;

impl process_batch::Reaper<PersistentEntry> for NativeReaper {
    fn reap(&mut self, entry: PersistentEntry) {
        reap_entry(entry);
    }
}

fn lost_monitor() -> ErrorCode {
    ErrorCode::Unknown("persistent process monitor lost the child".to_string())
}

fn refuse_if_unobserved(core: &Arc<Mutex<ProcessCore>>) -> Result<(), ErrorCode> {
    if is_unobserved(core) {
        Err(lost_monitor())
    } else {
        Ok(())
    }
}

/// Send a stop signal under the core lock. `Ok(false)` means the row is no
/// longer running. A signal the kernel refuses is not an error here: the wait
/// that follows is what confirms the exit.
fn stop_signal(
    core: &Arc<Mutex<ProcessCore>>,
    os_pid: u32,
    sig: HostSignal,
) -> Result<bool, ErrorCode> {
    signal_running(core, os_pid, sig).or(Ok(true))
}

fn confirmed_exit(
    observation: Result<Option<entry::ExitRecord>, tokio::time::error::Elapsed>,
    os_pid: u32,
) -> Result<exit_confirmation::ConfirmedExit<entry::ExitRecord>, ErrorCode> {
    exit_confirmation::confirm(observation).map_err(|error| match error {
        exit_confirmation::ExitRefusal::ChannelClosed => {
            ErrorCode::Unknown(format!("process {os_pid} exit channel closed"))
        },
        exit_confirmation::ExitRefusal::Timeout => ErrorCode::WaitTimeout,
    })
}
