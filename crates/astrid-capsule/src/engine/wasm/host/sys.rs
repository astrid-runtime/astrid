//! `astrid:sys@1.0.0` host implementation.
//!
//! `trigger_hook` was removed from the kernel ABI when the
//! `astrid:capsule@0.1.0` world was split into per-domain packages —
//! capsule-to-capsule fan-out lives on the IPC bus
//! (`astrid-bus:hook@1.0.0`), not as a sys host call. Capsules that
//! need to dispatch hooks now publish `hook.trigger.v1` and aggregate
//! responses via subscriptions.

use crate::engine::wasm::native_logs::dispatch as log_dispatch;

use crate::engine::wasm::bindings::astrid::sys::host::{
    self as sys, CallerContext, CapabilityCheckRequest, CapabilityCheckResponse, ErrorCode,
    LogLevel,
};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;

/// Cap on a single `random-bytes` request, per the WIT contract.
const RANDOM_BYTES_CAP: u64 = 4096;

/// Cap on a single `sleep-ns` request (60 seconds in nanoseconds).
const SLEEP_NS_CAP: u64 = 60_000_000_000;

#[cfg(test)]
std::thread_local! {
    static LOG_ADMITTED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
    static CAPABILITY_LOOKUP_ADMITTED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
}

impl sys::Host for HostState {
    fn get_config(&mut self, key: String) -> Result<Option<String>, ErrorCode> {
        let _operation = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        // Manifest-declared secrets route through the host-only SecretStore
        // projections at invocation time, never through `self.config` or the
        // guest's ordinary KV namespace. Lookup precedence is the effective
        // principal scope followed by the host/system scope.
        if self.secret_env.contains(&key) {
            let value = resolve_secret(self, &key);
            // Remember the value host-side so outbound HTTP audit
            // commitments can redact it (see `host::http::audit`).
            self.revealed_secrets.note(&value);
            return Ok(if value.is_empty() { None } else { Some(value) });
        }

        // Per-invocation env overlay: operator-written values for the
        // invoking principal, loaded from the host-only typed KV projection.
        // Wins over `self.config` (manifest/load-time defaults) so the
        // gateway's env route takes effect without requiring a capsule reload.
        if let Some(overlay) = self.invocation_env_overlay.as_ref()
            && let Some(value) = overlay.get(&key)
        {
            return Ok(Some(value.clone()));
        }

        match self.config.get(&key) {
            None => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
            Some(v) => Ok(Some(serde_json::to_string(v).unwrap_or_default())),
        }
    }

    fn get_caller(&mut self) -> Result<CallerContext, ErrorCode> {
        let _operation = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        if let Some(ref msg) = self.caller_context {
            Ok(CallerContext {
                principal: msg.principal.clone(),
                source_id: msg.source_id.to_string(),
                timestamp: msg.timestamp.to_rfc3339(),
            })
        } else {
            Ok(CallerContext {
                principal: None,
                source_id: String::new(),
                timestamp: String::new(),
            })
        }
    }

    fn log(&mut self, level: LogLevel, message: String) {
        let Ok(operation) = self.begin_host_operation() else {
            return;
        };
        let Ok(_device) = self.begin_device_operation() else {
            return;
        };
        #[cfg(test)]
        LOG_ADMITTED.with(|hook| {
            if let Some(entered) = hook.borrow_mut().take() {
                entered.send(()).expect("log admission observer is alive");
            }
        });
        let capsule_id = self.capsule_id.as_str().to_owned();
        let resolved = crate::engine::wasm::native_logs::resolve(self, operation.as_ref());
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or_else(|_| "0".to_string(), |d| format!("{:.3}", d.as_secs_f64()));

        let record = GuestLogRecord {
            timestamp: &timestamp,
            capsule_id: &capsule_id,
            message: &message,
            level,
        };
        log_dispatch::dispatch(
            &mut GuestLogOutput,
            &resolved,
            &record,
            daemon_policy(level),
        );
    }

    fn signal_ready(&mut self) {
        let Ok(_operation) = self.begin_host_operation() else {
            return;
        };
        let Ok(_device) = self.begin_device_operation() else {
            return;
        };
        if let Some(tx) = &self.ready_tx {
            let _ = tx.send(true);
            tracing::debug!(capsule = %self.capsule_id, "Capsule signaled ready");
        }
    }

    fn clock_ms(&mut self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    fn clock_monotonic_ns(&mut self) -> u64 {
        // Use std::time::Instant via a process-anchor stored in HostState
        // (initialised at first call so the absolute value monotonically
        // increases from then on; differences are what matters).
        use std::sync::OnceLock;
        use std::time::Instant;
        static ANCHOR: OnceLock<Instant> = OnceLock::new();
        let anchor = *ANCHOR.get_or_init(Instant::now);
        u64::try_from(anchor.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn sleep_ns(&mut self, duration_ns: u64) -> Result<(), ErrorCode> {
        if duration_ns > SLEEP_NS_CAP {
            return Err(ErrorCode::TooLarge);
        }
        let cancel = self.effective_cancel_token();
        let rt = self.runtime_handle.clone();
        let sem = self.blocking_semaphore.clone();
        let duration = std::time::Duration::from_nanos(duration_ns);
        let cancelled = util::bounded_block_on(&rt, &sem, async move {
            tokio::select! {
                () = tokio::time::sleep(duration) => false,
                () = cancel.cancelled() => true,
            }
        });
        if cancelled {
            Err(ErrorCode::Cancelled)
        } else {
            if duration_ns > 0 {
                self.recv_yielded = true;
            }
            Ok(())
        }
    }

    fn random_bytes(&mut self, length: u64) -> Result<Vec<u8>, ErrorCode> {
        if length > RANDOM_BYTES_CAP {
            return Err(ErrorCode::TooLarge);
        }
        let len = usize::try_from(length).map_err(|_| ErrorCode::TooLarge)?;
        // Pull straight from the OS CSPRNG so the bytes match the WIT
        // contract's "OS-level CSPRNG" guarantee. `try_fill_bytes` (not
        // `fill_bytes`) so a practically-impossible entropy-source failure
        // fails secure as an error rather than panicking inside a host call.
        use rand::{TryRng, rngs::SysRng};
        let mut buf = vec![0u8; len];
        SysRng
            .try_fill_bytes(&mut buf)
            .map_err(|e| ErrorCode::Unknown(format!("entropy source unavailable: {e}")))?;
        Ok(buf)
    }

    fn check_capsule_capability(
        &mut self,
        request: CapabilityCheckRequest,
    ) -> Result<CapabilityCheckResponse, ErrorCode> {
        let _operation = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        #[cfg(test)]
        CAPABILITY_LOOKUP_ADMITTED.with(|hook| {
            if let Some(entered) = hook.borrow_mut().take() {
                entered
                    .send(())
                    .expect("capability lookup observer is alive");
            }
        });
        let registry = self.capsule_registry.clone();
        let rt_handle = self.runtime_handle.clone();
        let blocking_semaphore = self.blocking_semaphore.clone();

        let registry = registry.ok_or(ErrorCode::RegistryUnavailable)?;
        let Ok(source_uuid) = uuid::Uuid::parse_str(&request.source_uuid) else {
            // Fail-closed per the WIT contract.
            return Ok(CapabilityCheckResponse { allowed: false });
        };

        let allowed = util::bounded_block_on(&rt_handle, &blocking_semaphore, async {
            let reg = registry.read().await;
            let Some(capsule) =
                reg.find_instance_by_uuid_for(&self.effective_principal(), &source_uuid)
            else {
                return false;
            };
            // The full capability namespace, not just `allow_prompt_injection`:
            // `CapabilitiesDef::has` is the per-name dual of the snapshot
            // `enumerate-capabilities` returns, so the two host fns agree on
            // what "held" means. Unknown names fail closed inside `has`.
            capsule.manifest().capabilities.has(&request.capability)
        });

        Ok(CapabilityCheckResponse { allowed })
    }

    fn enumerate_capabilities(&mut self) -> Vec<String> {
        let Ok(_operation) = self.begin_host_operation() else {
            return Vec::new();
        };
        let Ok(_device) = self.begin_device_operation() else {
            return Vec::new();
        };
        // Infallible self-introspection (the WIT returns a bare `list<string>`,
        // no `result`). The held-capability snapshot is taken once at load
        // (`CapabilitiesDef::held_names`) and stored on `HostState`, so this
        // never consults `capsule_registry` — there is no `registry-
        // unavailable` failure mode to surface, and an empty list is the valid
        // "no capabilities" answer. The set is the list dual of a self
        // `check-capsule-capability`.
        self.capability_names.clone()
    }
}

#[cfg(test)]
#[path = "sys/capability_device_tests.rs"]
mod capability_device_tests;

#[cfg(test)]
#[path = "sys/caller_device_tests.rs"]
mod caller_device_tests;

#[cfg(test)]
#[path = "sys/ready_device_tests.rs"]
mod ready_device_tests;

/// Resolve a secret-typed env value through host-only KV SecretStore scopes.
///
/// Precedence (operator-controlled at `astrid secret set --scope` time;
/// the kernel just follows the chain):
///
/// 1. Principal control scope for the effective principal.
/// 2. Host/system control scope for the capsule.
pub(crate) fn resolve_secret(state: &HostState, key: &str) -> String {
    use astrid_storage::{KvSecretStore, ScopedKvStore, SecretStore};

    let capsule = state.capsule_id.as_str();
    let principal = state.effective_principal();
    if let Some(store) = Some(state.effective_secret_store()) {
        match store.get(key) {
            Ok(Some(value)) => return value,
            Ok(None) => {},
            Err(error) => tracing::warn!(
                security_event = true,
                %principal,
                capsule,
                key,
                error = %error,
                "principal secret-store read failed for secret-typed env key"
            ),
        }
    }

    let Ok(scope) = ScopedKvStore::new(
        state.kv_backend.clone(),
        astrid_storage::env::system_secret_namespace(capsule),
    ) else {
        return String::new();
    };
    let host_store = KvSecretStore::new(scope, state.runtime_handle.clone());
    match host_store.get(key) {
        Ok(Some(value)) => value,
        Ok(None) => String::new(),
        Err(error) => {
            tracing::warn!(
                security_event = true,
                %principal,
                capsule,
                key,
                error = %error,
                "system secret-store read failed for secret-typed env key"
            );
            String::new()
        },
    }
}

struct GuestLogRecord<'a> {
    timestamp: &'a str,
    capsule_id: &'a str,
    message: &'a str,
    level: LogLevel,
}

struct GuestLogOutput;

/// Surface run-loop failures to daemon operators even when a file captured the record.
fn daemon_policy(level: LogLevel) -> log_dispatch::DaemonPolicy {
    match level {
        LogLevel::Error => log_dispatch::DaemonPolicy::Always,
        LogLevel::Trace | LogLevel::Debug | LogLevel::Info | LogLevel::Warn => {
            log_dispatch::DaemonPolicy::OnFailure
        },
    }
}

impl<G> log_dispatch::Output<std::sync::Arc<std::sync::Mutex<std::fs::File>>, G, GuestLogRecord<'_>>
    for GuestLogOutput
{
    fn write(
        &mut self,
        log_file: &std::sync::Arc<std::sync::Mutex<std::fs::File>>,
        _guard: Option<&G>,
        record: &GuestLogRecord<'_>,
    ) -> bool {
        let GuestLogRecord {
            timestamp,
            capsule_id,
            message,
            level,
        } = record;
        let level_str = match level {
            LogLevel::Trace => "TRACE",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        };
        use std::io::Write;
        match log_file.lock() {
            Ok(mut f) => {
                match writeln!(f, "{timestamp} {level_str} [{capsule_id}] {message}") {
                    Ok(()) => true,
                    Err(e) => {
                        // Write failed (e.g. disk full). Fall through to the
                        // tracing subscriber rather than dropping the line.
                        tracing::warn!(
                            capsule = %capsule_id,
                            error = %e,
                            "capsule log write failed; falling back to tracing subscriber"
                        );
                        false
                    },
                }
            },
            Err(e) => {
                tracing::warn!(
                    capsule = %capsule_id,
                    error = %e,
                    "capsule log mutex poisoned; falling back to tracing subscriber"
                );
                false
            },
        }
    }

    fn daemon(&mut self, record: &GuestLogRecord<'_>) {
        let GuestLogRecord {
            capsule_id,
            message,
            level,
            ..
        } = record;
        match level {
            LogLevel::Trace => tracing::trace!(plugin = %capsule_id, "{message}"),
            LogLevel::Debug => tracing::debug!(plugin = %capsule_id, "{message}"),
            LogLevel::Info => tracing::info!(plugin = %capsule_id, "{message}"),
            LogLevel::Warn => tracing::warn!(plugin = %capsule_id, "{message}"),
            LogLevel::Error => tracing::error!(plugin = %capsule_id, "{message}"),
        }
    }
}

#[cfg(test)]
mod retirement_secret_tests {
    use std::fmt;
    use std::sync::Arc;
    use std::sync::mpsc::{Receiver, Sender};

    use super::*;
    use crate::engine::wasm::PrincipalInvocationTracker;
    use crate::engine::wasm::test_fixtures::minimal_host_state;
    use astrid_storage::secret::{SecretStore, SecretStoreError};

    /// Synchronous secret backend used to hold one admitted host read at the
    /// authority boundary. This deliberately models the SecretStore contract
    /// rather than the retired native FIFO fallback.
    struct BlockingSecretStore {
        entered: Sender<()>,
        release: std::sync::Mutex<Receiver<()>>,
    }

    impl fmt::Debug for BlockingSecretStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("BlockingSecretStore")
                .finish_non_exhaustive()
        }
    }

    impl SecretStore for BlockingSecretStore {
        fn set(&self, _key: &str, _value: &str) -> Result<(), SecretStoreError> {
            Err(SecretStoreError::Internal(
                "test backend is read-only".into(),
            ))
        }

        fn exists(&self, _key: &str) -> Result<bool, SecretStoreError> {
            Ok(true)
        }

        fn get(&self, _key: &str) -> Result<Option<String>, SecretStoreError> {
            self.entered.send(()).expect("reader observer is alive");
            self.release
                .lock()
                .expect("release lock")
                .recv()
                .expect("reader release");
            Ok(Some("secret-value".to_owned()))
        }

        fn delete(&self, _key: &str) -> Result<bool, SecretStoreError> {
            Ok(false)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retirement_waits_for_inflight_secret_config_read_and_rejects_late_read() {
        let principal = astrid_core::PrincipalId::new("secret-reader").unwrap();

        let tracker = Arc::new(PrincipalInvocationTracker::default());
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.principal = principal.clone();
        state.principal_invocations = Some(Arc::clone(&tracker));
        state.secret_env.insert("API_KEY".to_string());

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        state.secret_store = Arc::new(BlockingSecretStore {
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        });
        let reader = std::thread::spawn(move || {
            let result = sys::Host::get_config(&mut state, "API_KEY".to_string());
            (state, result)
        });
        entered_rx.recv().unwrap();

        tracker.retire(&principal);
        let draining = {
            let tracker = Arc::clone(&tracker);
            let principal = principal.clone();
            tokio::spawn(async move { tracker.wait_for_quiescence(&principal).await })
        };
        tokio::task::yield_now().await;
        assert!(
            !draining.is_finished(),
            "retirement must wait for the admitted secret read"
        );

        release_tx.send(()).unwrap();
        let (mut state, result) = reader.join().unwrap();
        assert_eq!(result.unwrap().as_deref(), Some("secret-value"));
        draining.await.unwrap();
        assert!(matches!(
            sys::Host::get_config(&mut state, "API_KEY".to_string()),
            Err(ErrorCode::CapabilityDenied)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn device_retirement_waits_for_secret_config_read_and_rejects_late_read() {
        let home = tempfile::tempdir().unwrap();
        let principal = astrid_core::PrincipalId::new("device-secret-reader").unwrap();
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.principal = principal.clone();
        let key =
            crate::engine::wasm::test_fixtures::register_stream_caller(&mut state, home.path());
        let sessions = state.device_sessions.clone();
        let cache = state.profile_cache.clone().unwrap();
        state.secret_env.insert("API_KEY".to_string());

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        state.secret_store = Arc::new(BlockingSecretStore {
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        });
        state.invocation_secret_store = Some(Arc::clone(&state.secret_store));
        let reader = std::thread::spawn(move || {
            let result = sys::Host::get_config(&mut state, "API_KEY".to_string());
            (state, result)
        });
        entered_rx.recv().unwrap();

        assert!(matches!(
            cache.remove_paired_device(&principal, &key).unwrap(),
            crate::profile_cache::DeviceRemoval::Removed(_)
        ));

        let mut retirement = tokio::spawn(async move { sessions.retire(&principal, &key).await });
        let completed_before_read =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut retirement)
                .await
                .ok();
        release_tx.send(()).unwrap();
        let (mut state, result) = reader.join().unwrap();
        assert_eq!(result.unwrap().as_deref(), Some("secret-value"));
        if completed_before_read.is_none() {
            retirement.await.unwrap().unwrap();
        }
        assert!(
            completed_before_read.is_none(),
            "device retirement acknowledged while the secret read was active"
        );

        state.secret_env.clear();
        assert!(matches!(
            sys::Host::get_config(&mut state, "API_KEY".to_string()),
            Err(ErrorCode::CapabilityDenied)
        ));
    }
}

#[cfg(test)]
mod sleep_watchdog_tests {
    use super::*;
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn completed_sleep_marks_progress() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        assert!(sys::Host::sleep_ns(&mut state, 1_000_000).is_ok());
        assert!(state.recv_yielded);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_sleep_does_not_mark_or_erase_progress() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        assert!(sys::Host::sleep_ns(&mut state, 0).is_ok());
        assert!(!state.recv_yielded);
        state.recv_yielded = true;
        assert!(sys::Host::sleep_ns(&mut state, 0).is_ok());
        assert!(state.recv_yielded);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_sleep_does_not_mark_progress() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        assert!(matches!(
            sys::Host::sleep_ns(&mut state, SLEEP_NS_CAP + 1),
            Err(ErrorCode::TooLarge)
        ));
        assert!(!state.recv_yielded);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_sleep_does_not_mark_progress() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.cancel_token.cancel();
        assert!(matches!(
            sys::Host::sleep_ns(&mut state, SLEEP_NS_CAP),
            Err(ErrorCode::Cancelled)
        ));
        assert!(!state.recv_yielded);
    }
}

#[cfg(test)]
mod ready_signal_tests {
    use std::sync::Arc;

    use super::*;
    use crate::engine::wasm::PrincipalInvocationTracker;
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    #[tokio::test]
    async fn retired_principal_cannot_signal_run_loop_ready() {
        let principal = astrid_core::PrincipalId::new("ready-owner").unwrap();
        let tracker = Arc::new(PrincipalInvocationTracker::default());
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.principal = principal.clone();
        state.principal_invocations = Some(Arc::clone(&tracker));

        let (live_tx, live_rx) = tokio::sync::watch::channel(false);
        state.ready_tx = Some(live_tx);
        sys::Host::signal_ready(&mut state);
        assert!(*live_rx.borrow(), "live run loop must signal readiness");

        let (retired_tx, retired_rx) = tokio::sync::watch::channel(false);
        state.ready_tx = Some(retired_tx);
        tracker.retire(&principal);
        sys::Host::signal_ready(&mut state);
        assert!(
            !*retired_rx.borrow(),
            "retired run loop must not signal readiness"
        );
    }
}

#[cfg(test)]
mod log_chain_tests {
    use std::sync::Arc;

    use super::*;
    use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
    use crate::engine::wasm::test_fixtures::{minimal_host_state, open_log};

    fn make_host_state() -> crate::engine::wasm::host_state::HostState {
        minimal_host_state(tokio::runtime::Handle::current())
    }

    #[tokio::test]
    async fn log_routes_to_invocation_file_when_installed() {
        let tmp = tempfile::tempdir().unwrap();
        let owner_log_path = tmp.path().join("owner.log");
        let alice_log_path = tmp.path().join("alice.log");
        let owner_log = open_log(&owner_log_path);
        let alice_log = open_log(&alice_log_path);

        let mut state = make_host_state();
        state.capsule_log = Some(owner_log);
        state.invocation_capsule_log = Some(alice_log);

        state.log(LogLevel::Info, "hello from alice".into());

        let alice_contents = std::fs::read_to_string(&alice_log_path).unwrap();
        let owner_contents = std::fs::read_to_string(&owner_log_path).unwrap();
        assert!(alice_contents.contains("hello from alice"));
        assert!(!owner_contents.contains("hello from alice"));
    }

    #[tokio::test]
    async fn log_falls_back_to_load_time_file_when_no_invocation() {
        let tmp = tempfile::tempdir().unwrap();
        let owner_log_path = tmp.path().join("owner.log");
        let owner_log = open_log(&owner_log_path);

        let mut state = make_host_state();
        state.capsule_log = Some(owner_log);

        state.log(LogLevel::Warn, "single-tenant line".into());

        let contents = std::fs::read_to_string(&owner_log_path).unwrap();
        assert!(contents.contains("single-tenant line"));
        assert!(contents.contains("WARN"));
    }

    #[tokio::test]
    async fn log_isolates_writes_across_sequential_invocations() {
        let tmp = tempfile::tempdir().unwrap();
        let alice_path = tmp.path().join("alice.log");
        let bob_path = tmp.path().join("bob.log");

        let mut state = make_host_state();

        state.invocation_capsule_log = Some(open_log(&alice_path));
        state.log(LogLevel::Info, "alice-msg".into());
        state.invocation_capsule_log = None;

        state.invocation_capsule_log = Some(open_log(&bob_path));
        state.log(LogLevel::Info, "bob-msg".into());
        state.invocation_capsule_log = None;

        let alice = std::fs::read_to_string(&alice_path).unwrap();
        let bob = std::fs::read_to_string(&bob_path).unwrap();
        assert!(alice.contains("alice-msg") && !alice.contains("bob-msg"));
        assert!(bob.contains("bob-msg") && !bob.contains("alice-msg"));
    }

    #[tokio::test]
    async fn log_survives_poisoned_mutex_without_dropping_message() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("poisoned.log");
        let log_file = open_log(&log_path);

        let poisoner = Arc::clone(&log_file);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock().unwrap();
            panic!("intentional panic to poison mutex");
        })
        .join();
        assert!(log_file.is_poisoned(), "precondition: mutex is poisoned");

        let mut state = make_host_state();
        state.capsule_log = Some(log_file);

        state.log(LogLevel::Error, "post-poison line".into());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn device_retirement_waits_for_guest_log_write() {
        use std::sync::Arc;

        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("device.log");
        let file = open_log(&path);
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let locked_file = Arc::clone(&file);
        let holder = std::thread::spawn(move || {
            let _held = locked_file.lock().unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        held_rx.recv().unwrap();

        let principal = astrid_core::PrincipalId::new("device-logger").unwrap();
        let mut state = make_host_state();
        state.principal = principal.clone();
        let key =
            crate::engine::wasm::test_fixtures::register_stream_caller(&mut state, home.path());
        let sessions = state.device_sessions.clone();
        let cache = state.profile_cache.clone().unwrap();
        state.invocation_capsule_log = Some(file);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let logger = std::thread::spawn(move || {
            LOG_ADMITTED.with(|hook| *hook.borrow_mut() = Some(entered_tx));
            state.log(LogLevel::Info, "admitted device log".into());
            state
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("guest log reaches the file write");
        assert!(
            !logger.is_finished(),
            "log write must wait for the held file"
        );
        assert!(matches!(
            cache.remove_paired_device(&principal, &key).unwrap(),
            crate::profile_cache::DeviceRemoval::Removed(_)
        ));
        let mut retirement = tokio::spawn(async move { sessions.retire(&principal, &key).await });
        let completed_before_log =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut retirement)
                .await
                .ok();
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        let mut state = logger.join().unwrap();
        if completed_before_log.is_none() {
            retirement.await.unwrap().unwrap();
        }
        assert!(
            completed_before_log.is_none(),
            "device retirement acknowledged before the log write"
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("admitted device log")
        );
        state.log(LogLevel::Info, "retired device log".into());
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("retired device log")
        );
    }

    #[test]
    fn error_logs_always_surface_to_daemon_log() {
        // The silent-run-loop-crash fix: an ERROR line surfaces to the daemon
        // log even when also captured by a per-capsule file, so a run loop
        // exiting via `log::error` is visible where operators look.
        assert!(daemon_policy(LogLevel::Error).emit(true));
        assert!(daemon_policy(LogLevel::Error).emit(false));
        // Lower levels stay file-only when a per-capsule file captured them.
        assert!(!daemon_policy(LogLevel::Warn).emit(true));
        assert!(!daemon_policy(LogLevel::Info).emit(true));
        // With no per-capsule file, everything still goes to the daemon log.
        assert!(daemon_policy(LogLevel::Warn).emit(false));
        assert!(daemon_policy(LogLevel::Info).emit(false));
    }
}

#[cfg(test)]
mod capability_introspection_tests {
    use std::sync::Arc;

    use super::*;
    use crate::engine::wasm::PrincipalInvocationTracker;
    use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    /// `enumerate-capabilities` returns the load-time snapshot and never
    /// fails: the empty default is the valid "no capabilities" answer, and a
    /// populated snapshot (what `make_state` stores from
    /// `CapabilitiesDef::held_names`) round-trips verbatim and in order.
    #[tokio::test]
    async fn enumerate_returns_load_time_snapshot() {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        assert!(
            state.enumerate_capabilities().is_empty(),
            "fail-closed default holds nothing"
        );

        state.capability_names = vec!["host_process".to_string(), "net_connect".to_string()];
        assert_eq!(
            state.enumerate_capabilities(),
            vec!["host_process".to_string(), "net_connect".to_string()],
        );
    }

    #[tokio::test]
    async fn retired_principal_cannot_disclose_capabilities() {
        let principal = astrid_core::PrincipalId::new("capability-owner").unwrap();
        let tracker = Arc::new(PrincipalInvocationTracker::default());
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.principal = principal.clone();
        state.principal_invocations = Some(Arc::clone(&tracker));
        state.capability_names = vec!["host_process".to_owned()];
        state.capsule_registry = Some(Arc::new(tokio::sync::RwLock::new(
            crate::registry::CapsuleRegistry::new(),
        )));
        tracker.retire(&principal);

        assert!(state.enumerate_capabilities().is_empty());
        let result = state.check_capsule_capability(CapabilityCheckRequest {
            source_uuid: uuid::Uuid::new_v4().to_string(),
            capability: "host_process".to_owned(),
        });
        assert!(matches!(result, Err(ErrorCode::CapabilityDenied)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn principal_retirement_waits_for_capability_lookup() {
        let principal = astrid_core::PrincipalId::new("capability-reader").unwrap();
        let tracker = Arc::new(PrincipalInvocationTracker::default());
        let registry = Arc::new(tokio::sync::RwLock::new(
            crate::registry::CapsuleRegistry::new(),
        ));
        let held = registry.write().await;
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.principal = principal.clone();
        state.principal_invocations = Some(Arc::clone(&tracker));
        state.capsule_registry = Some(Arc::clone(&registry));
        let reader = tokio::task::spawn_blocking(move || {
            state.check_capsule_capability(CapabilityCheckRequest {
                source_uuid: uuid::Uuid::new_v4().to_string(),
                capability: "host_process".to_owned(),
            })
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while tracker.active(&principal) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("capability lookup must enter principal admission");
        tracker.retire(&principal);
        let draining = tokio::spawn(async move { tracker.wait_for_quiescence(&principal).await });
        tokio::task::yield_now().await;
        assert!(
            !draining.is_finished(),
            "retirement must wait for the lookup"
        );
        drop(held);
        assert!(!reader.await.unwrap().unwrap().allowed);
        draining.await.unwrap();
    }
}

#[cfg(test)]
mod get_config_tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use astrid_storage::build_secret_store;

    use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    fn make_host_state() -> crate::engine::wasm::host_state::HostState {
        minimal_host_state(tokio::runtime::Handle::current())
    }

    /// Regression for the v0.7 smoke-test gap: the gateway's
    /// `POST /api/capsules/{id}/env/{field}` route writes overrides
    /// to the host-only typed control namespace, but the kernel's
    /// `get_config` host-fn used to only consult the manifest
    /// defaults loaded into `self.config` at capsule boot — so the
    /// route was effectively write-only for any principal other
    /// than the load-time owner. The smoking gun was openai-compat:
    /// `base_url` overridden to `http://localhost:1234` (LM Studio)
    /// for a gateway-minted bearer still hit `api.openai.com` (the
    /// manifest default). With the per-invocation overlay wired in,
    /// the override now wins.
    #[tokio::test]
    async fn overlay_value_wins_over_manifest_default() {
        let mut state = make_host_state();
        state.config.insert(
            "base_url".into(),
            serde_json::Value::String("https://api.openai.com".into()),
        );

        let mut overlay = HashMap::new();
        overlay.insert("base_url".into(), "http://localhost:1234".into());
        state.invocation_env_overlay = Some(overlay);

        let value = state.get_config("base_url".into()).expect("host call");
        assert_eq!(value.as_deref(), Some("http://localhost:1234"));
    }

    #[tokio::test]
    async fn manifest_default_used_when_overlay_missing_key() {
        let mut state = make_host_state();
        state.config.insert(
            "base_url".into(),
            serde_json::Value::String("https://api.openai.com".into()),
        );

        // Overlay installed but missing `base_url` — must fall
        // through to manifest defaults rather than returning None.
        let mut overlay = HashMap::new();
        overlay.insert("model".into(), "qwen3.5".into());
        state.invocation_env_overlay = Some(overlay);

        let value = state.get_config("base_url".into()).expect("host call");
        assert_eq!(value.as_deref(), Some("https://api.openai.com"));
    }

    #[tokio::test]
    async fn no_overlay_falls_back_to_manifest_default() {
        let mut state = make_host_state();
        state
            .config
            .insert("model".into(), serde_json::Value::String("gpt-5.4".into()));

        // No overlay installed at all — single-tenant capsule load.
        assert!(state.invocation_env_overlay.is_none());

        let value = state.get_config("model".into()).expect("host call");
        assert_eq!(value.as_deref(), Some("gpt-5.4"));
    }

    #[tokio::test]
    async fn secret_env_uses_principal_control_scope() {
        let principal = astrid_core::PrincipalId::new("agent-alice").unwrap();
        let principal_uid = astrid_core::PrincipalUid::from_bytes([0xA1; 32]);
        let backend = Arc::new(astrid_storage::MemoryKvStore::new());
        let scope = astrid_storage::ScopedKvStore::new(
            backend,
            astrid_storage::env::principal_secret_namespace(principal_uid, "test"),
        )
        .unwrap();
        let store = build_secret_store("test", scope, tokio::runtime::Handle::current());
        store.set("API_KEY", "control-scope-secret").unwrap();

        let mut state = make_host_state();
        state.principal = principal;
        state.capsule_id = crate::capsule::CapsuleId::new("test").unwrap();
        state.secret_env.insert("API_KEY".into());
        state.secret_store = store;

        assert_eq!(
            state.get_config("API_KEY".into()).expect("host call"),
            Some("control-scope-secret".into())
        );
        assert!(state.file_secret_root.is_none());
    }
}
