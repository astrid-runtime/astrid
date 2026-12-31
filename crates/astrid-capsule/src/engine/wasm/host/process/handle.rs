//! `HostProcessHandle` impl — methods on the `Resource<ProcessHandle>`.
//!
//! Live: `read-logs`, `wait`, `kill`, `os-pid`.
//! Stubbed (return Unknown / CapabilityDenied): `write-stdin`,
//! `close-stdin`, `signal`, `wait-with-output`, `subscribe-exit`,
//! `subscribe-logs`. These need:
//! - stdin pipe storage in ManagedProcess (write-stdin / close-stdin)
//! - real signal mapping (signal — currently only the SIGKILL fast path
//!   is exposed via kill())
//! - pollable wiring (subscribe-*)
//! - wait_with_output requires re-architecting around the streaming
//!   reader threads (the captured output is already drained piecemeal
//!   into the ring buffer; reassembling a one-shot final output across
//!   the wait/drain race is non-trivial)
//!
//! These are tracked for follow-up commits.

use wasmtime::component::Resource;
use wasmtime_wasi::p2::DynPollable;

use super::managed::{ManagedProcess, drain_buffer, kill_and_reap};
use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
    ErrorCode, ExitInfo, HostProcessHandle, KillResult, ProcessHandle, ProcessResult,
    ProcessSignal, ReadLogsResult,
};
use crate::engine::wasm::host_state::HostState;

/// Both process handle versions refuse a borrowed handle: a destructor
/// consumes an owned resource.
pub(super) const BORROWED_HANDLE_DROP: &str = "cannot drop a borrowed process handle";

fn owned_handle<T>(
    entry: Option<T>,
    principal: &astrid_core::PrincipalId,
    creator: impl FnOnce(&T) -> &astrid_core::PrincipalId,
) -> Result<T, ErrorCode> {
    use super::spawn_admission::HandleAdmission;
    match super::spawn_admission::admit_handle(entry, principal.as_str(), |row, principal| {
        creator(row).as_str() == principal
    }) {
        HandleAdmission::Closed => Err(ErrorCode::Closed),
        HandleAdmission::Foreign => Err(ErrorCode::CapabilityDenied),
        HandleAdmission::Owned(row) => Ok(row),
    }
}

fn observed_child_pid(process: &ManagedProcess) -> Option<u32> {
    super::spawn_admission::observe_child_pid(
        process,
        |row| row.child.as_ref(),
        tokio::process::Child::id,
    )
}

fn read_admitted_logs(process: &ManagedProcess) -> (String, String) {
    super::spawn_admission::read_log_pair(
        process,
        |row| drain_buffer(&row.stdout_buf),
        |row| drain_buffer(&row.stderr_buf),
    )
}

impl HostProcessHandle for HostState {
    fn read_logs(&mut self, self_: Resource<ProcessHandle>) -> Result<ReadLogsResult, ErrorCode> {
        let _authority = self.begin_process_operation()?;
        let principal = self.effective_principal();
        let (running, exit_code, stdout, stderr, process_mount, retired_pid) = {
            let proc = owned_handle(
                self.resource_table
                    .get_mut::<ManagedProcess>(&Resource::new_borrow(self_.rep()))
                    .ok(),
                &principal,
                |row| &row.creator,
            )?;

            // `tokio::process::Child::try_wait` is non-blocking and returns the
            // exit status if the child has exited.
            let pid = observed_child_pid(proc);
            let (running, exit_code) = match proc.child.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(status)) => (false, status.code()),
                    Ok(None) => (true, None),
                    Err(error) => {
                        return Err(ErrorCode::Unknown(format!("read-logs: {error}")));
                    },
                },
                None => (false, None),
            };
            let (process_mount, retired_pid) = super::spawn_admission::complete_wait(
                !running,
                &mut proc.child,
                &mut proc.process_storage_mount,
                pid,
            );
            let (stdout, stderr) = read_admitted_logs(proc);
            (
                running,
                exit_code,
                stdout,
                stderr,
                process_mount,
                retired_pid,
            )
        };
        if let Some(pid) = retired_pid {
            self.process_tracker.unregister(pid);
        }
        if let Some(mount) = process_mount {
            crate::engine::wasm::host::util::bounded_block_on(
                &self.runtime_handle,
                &self.io_semaphore,
                mount.close_async(),
            );
        }

        Ok(ReadLogsResult {
            stdout,
            stderr,
            running,
            exit: if running {
                None
            } else {
                Some(ExitInfo {
                    exit_code,
                    signal: None,
                })
            },
        })
    }

    fn write_stdin(
        &mut self,
        _self_: Resource<ProcessHandle>,
        _data: Vec<u8>,
    ) -> Result<u32, ErrorCode> {
        Err(ErrorCode::Unknown(
            "ProcessHandle.write-stdin: stdin pipe storage port pending".to_string(),
        ))
    }

    fn close_stdin(&mut self, _self_: Resource<ProcessHandle>) -> Result<(), ErrorCode> {
        Err(ErrorCode::Unknown(
            "ProcessHandle.close-stdin: stdin pipe storage port pending".to_string(),
        ))
    }

    fn signal(
        &mut self,
        self_: Resource<ProcessHandle>,
        sig: ProcessSignal,
    ) -> Result<(), ErrorCode> {
        let _authority = self.begin_process_operation()?;
        let principal = self.effective_principal();
        #[cfg(unix)]
        {
            let proc = owned_handle(
                self.resource_table
                    .get::<ManagedProcess>(&Resource::new_borrow(self_.rep()))
                    .ok(),
                &principal,
                |row| &row.creator,
            )?;
            // `tokio::process::Child::id()` returns `Option<u32>` —
            // `None` once the child has been polled and reaped, which
            // we treat as Closed here. The std variant returned `u32`
            // unconditionally.
            let pid = observed_child_pid(proc).ok_or(ErrorCode::Closed)?;
            let nix_sig = match sig {
                ProcessSignal::Term => nix::sys::signal::Signal::SIGTERM,
                ProcessSignal::Hup => nix::sys::signal::Signal::SIGHUP,
                ProcessSignal::Usr1 => nix::sys::signal::Signal::SIGUSR1,
                ProcessSignal::Usr2 => nix::sys::signal::Signal::SIGUSR2,
                ProcessSignal::Int => nix::sys::signal::Signal::SIGINT,
                ProcessSignal::Stop => nix::sys::signal::Signal::SIGSTOP,
                ProcessSignal::Cont => nix::sys::signal::Signal::SIGCONT,
            };
            use super::persistent::signal_target::{DeliveryError, deliver};
            deliver(
                pid,
                nix_sig,
                |_, _| false,
                |raw, signal| nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), signal),
            )
            .map_err(|error| match error {
                DeliveryError::Closed => ErrorCode::Closed,
                DeliveryError::InvalidPid => ErrorCode::InvalidInput,
                DeliveryError::Send(error) => ErrorCode::Unknown(format!("kill({sig:?}): {error}")),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (self_, sig, principal);
            Err(ErrorCode::Unknown(
                "ProcessHandle.signal: not supported on this platform".to_string(),
            ))
        }
    }

    fn kill(&mut self, self_: Resource<ProcessHandle>) -> Result<KillResult, ErrorCode> {
        let _authority = self.begin_process_operation()?;
        let principal = self.effective_principal();
        let (killed, exit_code, process_mount, stdout, stderr) = {
            let proc = owned_handle(
                self.resource_table
                    .get_mut::<ManagedProcess>(&Resource::new_borrow(self_.rep()))
                    .ok(),
                &principal,
                |row| &row.creator,
            )?;
            let (killed, exit_code) = match proc.child.as_mut() {
                Some(child) => {
                    let pid = child.id();
                    if let Some(pid) = pid {
                        self.process_tracker.unregister(pid);
                    }
                    kill_and_reap(child);
                    let code = crate::engine::wasm::host::util::bounded_block_on(
                        &self.runtime_handle,
                        &self.io_semaphore,
                        child.wait(),
                    )
                    .map_err(|error| ErrorCode::Unknown(format!("kill: {error}")))?
                    .code();
                    (true, code)
                },
                None => (false, None),
            };
            let (process_mount, _) = super::spawn_admission::complete_wait(
                true,
                &mut proc.child,
                &mut proc.process_storage_mount,
                None,
            );
            let (stdout, stderr) = read_admitted_logs(proc);
            (killed, exit_code, process_mount, stdout, stderr)
        };
        if let Some(mount) = process_mount {
            crate::engine::wasm::host::util::bounded_block_on(
                &self.runtime_handle,
                &self.io_semaphore,
                mount.close_async(),
            );
        }
        Ok(KillResult {
            killed,
            exit: Some(ExitInfo {
                exit_code,
                signal: None,
            }),
            stdout,
            stderr,
        })
    }

    fn wait(
        &mut self,
        self_: Resource<ProcessHandle>,
        timeout_ms: Option<u64>,
    ) -> Result<ExitInfo, ErrorCode> {
        let _authority = self.begin_process_operation()?;
        let principal = self.effective_principal();
        let rt = self.runtime_handle.clone();
        let sem = self.blocking_semaphore.clone();
        let tok = self.effective_cancel_token();
        // Borrow the child from the resource table directly — no
        // `take()`. `tokio::process::Child::wait` is `&mut self`, so
        // we race it against the timeout without ever transferring
        // ownership. On timeout / cancel the child stays in the slot
        // and `kill` / `read-logs` / Drop continue to work; the
        // previous std::Child + spawn_blocking pattern stranded the
        // handle inside the blocking task (Gemini #752 finding).
        let (result, process_mount, retired_pid) = {
            let proc = owned_handle(
                self.resource_table
                    .get_mut::<ManagedProcess>(&Resource::new_borrow(self_.rep()))
                    .ok(),
                &principal,
                |row| &row.creator,
            )?;
            let child = match proc.child.as_mut() {
                Some(c) => c,
                None => return Err(ErrorCode::Closed),
            };
            let pid = child.id();

            let result = crate::engine::wasm::host::util::bounded_block_on_cancellable(
                &rt,
                &sem,
                &tok,
                async move {
                    match timeout_ms {
                        Some(ms) => match tokio::time::timeout(
                            std::time::Duration::from_millis(ms),
                            child.wait(),
                        )
                        .await
                        {
                            Ok(Ok(status)) => Ok(status.code()),
                            Ok(Err(e)) => Err(ErrorCode::Unknown(format!("wait: {e}"))),
                            Err(_) => Err(ErrorCode::WaitTimeout),
                        },
                        None => match child.wait().await {
                            Ok(status) => Ok(status.code()),
                            Err(e) => Err(ErrorCode::Unknown(format!("wait: {e}"))),
                        },
                    }
                },
            );

            // On a successful wait, the child has been reaped — clear the
            // slot so a subsequent `wait` doesn't observe a stale Child
            // that the OS no longer knows about.
            let (process_mount, retired_pid) = super::spawn_admission::complete_wait(
                matches!(result, Some(Ok(_))),
                &mut proc.child,
                &mut proc.process_storage_mount,
                pid,
            );
            (result, process_mount, retired_pid)
        };
        if let Some(pid) = retired_pid {
            self.process_tracker.unregister(pid);
        }
        if let Some(mount) = process_mount {
            crate::engine::wasm::host::util::bounded_block_on(
                &self.runtime_handle,
                &self.io_semaphore,
                mount.close_async(),
            );
        }

        match result {
            Some(Ok(code)) => Ok(ExitInfo {
                exit_code: code,
                signal: None,
            }),
            Some(Err(e)) => Err(e),
            None => Err(ErrorCode::Cancelled),
        }
    }

    fn wait_with_output(
        &mut self,
        _self_: Resource<ProcessHandle>,
        _timeout_ms: Option<u64>,
    ) -> Result<ProcessResult, ErrorCode> {
        Err(ErrorCode::Unknown(
            "ProcessHandle.wait-with-output: atomic drain port pending".to_string(),
        ))
    }

    fn os_pid(&mut self, self_: Resource<ProcessHandle>) -> Result<u32, ErrorCode> {
        let _authority = self.begin_process_operation()?;
        let principal = self.effective_principal();
        let proc = owned_handle(
            self.resource_table
                .get::<ManagedProcess>(&Resource::new_borrow(self_.rep()))
                .ok(),
            &principal,
            |row| &row.creator,
        )?;
        observed_child_pid(proc).ok_or(ErrorCode::Closed)
    }

    fn subscribe_exit(
        &mut self,
        _self_: Resource<ProcessHandle>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        // Real wiring (sourced from try_wait readiness on the child)
        // lands with the pollable commit. Always-ready sentinel until
        // then — guests poll, then `wait` blocks on the actual exit.
        super::super::stubs::always_ready_pollable(&mut self.resource_table)
    }

    fn subscribe_logs(
        &mut self,
        _self_: Resource<ProcessHandle>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        // Same pattern — guests poll, then `read-logs` drains whatever
        // the reader thread has buffered (or returns empty if nothing
        // is available yet, which is honest non-blocking semantics).
        super::super::stubs::always_ready_pollable(&mut self.resource_table)
    }

    fn drop(&mut self, rep: Resource<ProcessHandle>) -> wasmtime::Result<()> {
        if !rep.owned() {
            return Err(wasmtime::Error::msg(BORROWED_HANDLE_DROP));
        }
        // A destructor only removes its creator's already-owned resource.
        // Keep cleanup available after retirement so the child is reaped and
        // an active PID is removed from the cancellation tracker.
        let principal = match self
            .caller_context
            .as_ref()
            .and_then(|m| m.principal.as_deref())
        {
            Some(raw) => astrid_core::PrincipalId::new(raw)
                .map_err(|_| wasmtime::Error::msg("invalid process handle caller"))?,
            None => self.principal.clone(),
        };
        let resource = Resource::new_borrow(rep.rep());
        let managed = self
            .resource_table
            .get::<ManagedProcess>(&resource)
            .map_err(|_| wasmtime::Error::msg("process handle closed"))?;
        let slot =
            super::super::io::release::owned_target(resource.rep(), principal == managed.creator)
                .ok_or_else(|| {
                wasmtime::Error::msg("process handle belongs to a different principal")
            })?;
        // Pull the entry out of the table first so the cancellation
        // tracker can be updated *before* `ManagedProcess::Drop` kills
        // the child — otherwise a `tool.v1.request.cancel` event
        // landing simultaneously would chase a freshly-reused PID.
        if let Ok(Ok(mut managed)) = super::super::io::release::from_table(
            &mut self.resource_table,
            Resource::<ManagedProcess>::new_own(slot),
            wasmtime::component::ResourceTable::delete,
        ) {
            if let Some(pid) = observed_child_pid(&managed) {
                self.process_tracker.unregister(pid);
            }
            self.process_count_total =
                super::super::io::release::remaining_count(self.process_count_total, true);
            if let Some(count) = self.process_count_by_principal.get_mut(&managed.creator) {
                *count = super::super::io::release::remaining_count(*count, true);
                if *count == 0 {
                    self.process_count_by_principal.remove(&managed.creator);
                }
            }
            let process_mount = if managed.child.is_none() {
                managed.process_storage_mount.take()
            } else {
                None
            };
            // Keep the projection with a live child until its reaper finishes.
            drop(managed);
            if let Some(mount) = process_mount {
                crate::engine::wasm::host::util::bounded_block_on(
                    &self.runtime_handle,
                    &self.io_semaphore,
                    mount.close_async(),
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[tokio::test]
    async fn retired_principal_cannot_observe_a_process_handle() {
        let mut state = crate::engine::wasm::test_fixtures::minimal_host_state(
            tokio::runtime::Handle::current(),
        );
        let principal = state.effective_principal();
        let tracker = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
        state.principal_invocations = Some(Arc::clone(&tracker));
        let resource = state
            .resource_table
            .push(ManagedProcess {
                child: None,
                retirement: None,
                stdout_buf: Arc::new(Mutex::new(VecDeque::new())),
                stderr_buf: Arc::new(Mutex::new(VecDeque::new())),
                command: "fixture".into(),
                creator: principal.clone(),
                injection_guard: None,
                process_storage_mount: None,
            })
            .expect("process resource");

        tracker.retire(&principal);
        assert!(matches!(
            HostProcessHandle::os_pid(
                &mut state,
                Resource::<ProcessHandle>::new_borrow(resource.rep()),
            ),
            Err(ErrorCode::CapabilityDenied)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_creator_can_drop_and_reap_their_process() {
        let mut state = crate::engine::wasm::test_fixtures::minimal_host_state(
            tokio::runtime::Handle::current(),
        );
        let principal = state.effective_principal();
        let tracker = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
        state.principal_invocations = Some(Arc::clone(&tracker));
        let mut command = tokio::process::Command::new("sleep");
        command.arg("30").kill_on_drop(true);
        let child = command.spawn().expect("test child");
        let pid = child.id().expect("test child pid");
        let resource = state
            .resource_table
            .push(ManagedProcess {
                child: Some(child),
                retirement: None,
                stdout_buf: Arc::new(Mutex::new(VecDeque::new())),
                stderr_buf: Arc::new(Mutex::new(VecDeque::new())),
                command: "sleep 30".into(),
                creator: principal.clone(),
                injection_guard: None,
                process_storage_mount: None,
            })
            .expect("process resource");
        state
            .process_tracker
            .register_for_principal(pid, principal.clone(), None);
        state.process_count_total = 1;
        state
            .process_count_by_principal
            .insert(principal.clone(), 1);
        tracker.retire(&principal);

        let error = HostProcessHandle::drop(
            &mut state,
            Resource::<ProcessHandle>::new_borrow(resource.rep()),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "cannot drop a borrowed process handle");
        let legacy =
            crate::engine::wasm::bindings::astrid::process1_0_0::host::HostProcessHandle::drop(
                &mut state,
                Resource::new_borrow(resource.rep()),
            )
            .unwrap_err();
        assert_eq!(legacy.to_string(), "cannot drop a borrowed process handle");
        assert_eq!(state.process_tracker.active_pids_snapshot(), [pid]);
        assert_eq!(state.process_count_total, 1);
        assert_eq!(state.process_count_by_principal.get(&principal), Some(&1));
        assert!(state.resource_table.get(&resource).is_ok());

        crate::engine::wasm::bindings::astrid::process1_0_0::host::HostProcessHandle::drop(
            &mut state,
            Resource::new_own(resource.rep()),
        )
        .expect("creator may clean up through the legacy adapter after retirement");
        assert!(state.process_tracker.active_pids_snapshot().is_empty());
        assert_eq!(state.process_count_total, 0);
        assert!(!state.process_count_by_principal.contains_key(&principal));
        assert!(
            state
                .resource_table
                .get::<ManagedProcess>(&Resource::new_borrow(resource.rep()))
                .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn killing_a_handle_removes_its_pid_before_later_drop() {
        let mut state = crate::engine::wasm::test_fixtures::minimal_host_state(
            tokio::runtime::Handle::current(),
        );
        let principal = state.effective_principal();
        let mut command = tokio::process::Command::new("sleep");
        command.arg("30").kill_on_drop(true);
        let child = command.spawn().expect("test child");
        let pid = child.id().expect("test child pid");
        let resource = state
            .resource_table
            .push(ManagedProcess {
                child: Some(child),
                retirement: None,
                stdout_buf: Arc::new(Mutex::new(VecDeque::new())),
                stderr_buf: Arc::new(Mutex::new(VecDeque::new())),
                command: "sleep 30".into(),
                creator: principal.clone(),
                injection_guard: None,
                process_storage_mount: None,
            })
            .expect("process resource");
        state
            .process_tracker
            .register_for_principal(pid, principal, None);

        HostProcessHandle::kill(
            &mut state,
            Resource::<ProcessHandle>::new_borrow(resource.rep()),
        )
        .expect("kill admitted");
        assert!(state.process_tracker.active_pids_snapshot().is_empty());
        HostProcessHandle::drop(
            &mut state,
            Resource::<ProcessHandle>::new_own(resource.rep()),
        )
        .expect("later destructor succeeds");
    }

    #[tokio::test]
    async fn malformed_caller_cannot_drop_the_capsule_owners_handle() {
        let mut state = crate::engine::wasm::test_fixtures::minimal_host_state(
            tokio::runtime::Handle::current(),
        );
        let resource = state
            .resource_table
            .push(ManagedProcess {
                child: None,
                retirement: None,
                stdout_buf: Arc::new(Mutex::new(VecDeque::new())),
                stderr_buf: Arc::new(Mutex::new(VecDeque::new())),
                command: "fixture".into(),
                creator: state.principal.clone(),
                injection_guard: None,
                process_storage_mount: None,
            })
            .expect("process resource");
        state.caller_context = Some(
            astrid_events::ipc::IpcMessage::new(
                astrid_events::ipc::Topic::from_raw("test"),
                astrid_events::ipc::IpcPayload::Connect,
                uuid::Uuid::nil(),
            )
            .with_principal("invalid@caller"),
        );

        assert!(
            HostProcessHandle::drop(
                &mut state,
                Resource::<ProcessHandle>::new_own(resource.rep()),
            )
            .is_err()
        );
        assert!(
            state
                .resource_table
                .get::<ManagedProcess>(&Resource::new_borrow(resource.rep()))
                .is_ok()
        );
    }

    #[tokio::test]
    async fn process_handle_rejects_a_different_principal() {
        let mut state = crate::engine::wasm::test_fixtures::minimal_host_state(
            tokio::runtime::Handle::current(),
        );
        let alice = astrid_core::PrincipalId::new("alice").unwrap();
        state.principal = astrid_core::PrincipalId::new("bob").unwrap();
        let resource = state
            .resource_table
            .push(ManagedProcess {
                child: None,
                retirement: None,
                stdout_buf: Arc::new(Mutex::new(VecDeque::new())),
                stderr_buf: Arc::new(Mutex::new(VecDeque::new())),
                command: "fixture".into(),
                creator: alice,
                injection_guard: None,
                process_storage_mount: None,
            })
            .expect("process resource");
        let handle = Resource::<ProcessHandle>::new_borrow(resource.rep());

        assert!(matches!(
            HostProcessHandle::os_pid(&mut state, handle),
            Err(ErrorCode::CapabilityDenied)
        ));
        assert!(
            HostProcessHandle::drop(
                &mut state,
                Resource::<ProcessHandle>::new_own(resource.rep()),
            )
            .is_err(),
            "a peer must not be able to drop and kill the creator's process",
        );
    }
}
