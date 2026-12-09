//! Shared test fixtures for `engine::wasm` tests.
//!
//! Replaces several near-identical ~90-line `HostState { ... }` literals
//! across `host_state_tests.rs`, `host/sys.rs`, and `host/elicit.rs` with
//! one parameterised builder. Tests fill in only the fields that matter
//! to them via post-construction mutation.
//!
//! Not exported: `pub(crate)` only. Anything exposed here is test-only
//! scaffolding and must not be depended on from production code paths.

#![cfg(test)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use astrid_storage::ScopedKvStore;
use astrid_storage::secret::SecretStore;

use super::host::process::ProcessTracker;
use super::host_state::HostState;
use crate::capsule::CapsuleId;

/// Fresh in-memory [`ScopedKvStore`] for the given namespace.
///
/// Each call returns an independent store — callers that want two stores
/// sharing a backing KV should construct one and derive the other via
/// [`ScopedKvStore::with_namespace`].
pub(crate) fn mem_kv(namespace: &str) -> ScopedKvStore {
    let store = Arc::new(astrid_storage::MemoryKvStore::new());
    ScopedKvStore::new(store, namespace).expect("valid namespace")
}

/// Fresh KV-backed [`SecretStore`] over an independent in-memory KV.
///
/// Bypasses `build_secret_store` (and thus `FallbackSecretStore`'s keychain
/// probe) — tests never want to hit the real OS keychain.
pub(crate) fn mem_secret_store(
    namespace: &str,
    rt: tokio::runtime::Handle,
) -> Arc<dyn SecretStore> {
    Arc::new(astrid_storage::KvSecretStore::new(mem_kv(namespace), rt))
}

/// Open (or create) an append-mode log file at `path`, wrapped in the
/// `Arc<Mutex<File>>` shape `HostState.capsule_log` / `invocation_capsule_log`
/// expect.
pub(crate) fn open_log(path: &std::path::Path) -> Arc<std::sync::Mutex<std::fs::File>> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open log file");
    Arc::new(std::sync::Mutex::new(f))
}

/// Build a minimal [`HostState`] suitable for host-function unit tests.
///
/// Every field is a neutral default (`None`, `Vec::new()`, `HashMap::new()`,
/// empty pattern lists). Tests should mutate the specific fields they care
/// about on the returned state rather than add parameters here.
///
/// Passes a tokio [`Handle`](tokio::runtime::Handle) explicitly so callers
/// can run inside a `#[tokio::test]` or own their own `Builder`-created
/// runtime (sync `#[test]`s do the latter).
pub(crate) fn minimal_host_state(rt: tokio::runtime::Handle) -> HostState {
    // Deliberately storage-light test context. Production principal and
    // SystemResident runtimes receive concrete owner/system namespaces. The
    // synthetic directory bindings let overlay tests exercise the same
    // immutable-UID admission gate as production without opening a durable
    // volume for every small host-state fixture.
    let kv_backend: Arc<dyn astrid_storage::KvStore> =
        Arc::new(astrid_storage::MemoryKvStore::new());
    let kv = HostState::neutral_kv();
    let secret_store: Arc<dyn SecretStore> = HostState::neutral_secret_store();
    let principal_directory = astrid_storage::PrincipalDirectory::default();
    for alias in [
        "default",
        "alice",
        "bob",
        "agent-alice",
        "agent-bob",
        "agent-bob-barrier",
        "retired-worker",
        "secret-reader",
    ] {
        let principal = astrid_core::PrincipalId::new(alias).expect("fixture principal");
        let uid = astrid_core::PrincipalUid::from_bytes(*blake3::hash(alias.as_bytes()).as_bytes());
        principal_directory
            .register(principal, uid)
            .expect("fixture identity binding");
    }

    let (event_bus, client_lifecycle, _registration) =
        astrid_events::EventBus::with_client_lifecycle(128);
    HostState {
        wasi_ctx: wasmtime_wasi::WasiCtxBuilder::new().build(),
        resource_table: wasmtime::component::ResourceTable::new(),
        store_meter: crate::memory_ledger::StoreMemoryMeter::new(
            usize::MAX,
            astrid_core::PrincipalId::default(),
            crate::MemoryLedger::default(),
        ),
        principal: astrid_core::PrincipalId::default(),
        system_runtime: false,
        runtime_owner_uid: None,
        capsule_uuid: uuid::Uuid::new_v4(),
        runtime_generation: None,
        poll_caller: super::host_state::PollCallerStamp::fresh(
            astrid_core::PrincipalId::default(),
            None,
        ),
        caller_context: None,
        interceptor_active: false,
        invocation_kv: None,
        capsule_log: None,
        deferred_logs: super::native_logs::DeferredBindings::default(),
        capsule_id: CapsuleId::from_static("test"),
        workspace_root: PathBuf::from("/tmp"),
        hosted_workspace_root: PathBuf::from("/tmp"),
        spawn_mask_paths: Vec::new(),
        vfs: Arc::new(astrid_vfs::HostVfs::new()),
        vfs_root_handle: astrid_capabilities::DirHandle::new(),
        workspace: None,
        workspace_mount_resolver: None,
        #[cfg(not(target_family = "wasm"))]
        process_storage_mount_broker: None,
        home: None,
        principal_directory,
        principal_store: None,
        tmp: None,
        invocation_home: None,
        invocation_storage_uid: None,
        invocation_workspace: None,
        invocation_tmp: None,
        invocation_secret_store: None,
        invocation_capsule_log: None,
        invocation_profile: None,
        invocation_profile_authorized: true,
        principal_invocations: None,
        profile_cache: None,
        invocation_env_overlay: None,
        kv,
        kv_backend,
        event_bus,
        client_lifecycle: Some(client_lifecycle),
        route_admission_gate: astrid_events::RouteAdmissionGate::default(),
        ipc_limiter: Arc::new(astrid_events::ipc::IpcRateLimiter::new()),
        config: HashMap::new(),
        secret_env: std::collections::HashSet::new(),
        revealed_secrets: crate::engine::wasm::host::http::RevealedSecrets::default(),
        tool_result: None,
        file_secret_root: None,
        ipc_publish_patterns: Vec::new(),
        ipc_subscribe_patterns: Vec::new(),
        security: None,
        hook_manager: None,
        capsule_registry: None,
        runtime_handle: rt.clone(),
        has_uplink_capability: false,
        capability_names: Vec::new(),
        local_egress: Vec::new(),
        http_limits: super::limits::HttpLimits::default(),
        audit_firehose: false,
        inbound_tx: None,
        registered_uplinks: Vec::new(),
        cli_socket_listener: None,
        active_http_streams: HashMap::new(),
        next_http_stream_id: 1,
        lifecycle_phase: None,
        secret_store,
        ready_tx: None,
        blocking_semaphore: Arc::new(Semaphore::new(2)),
        secret_elicits: None,
        io_semaphore: Arc::new(Semaphore::new(2)),
        cancel_token: CancellationToken::new(),
        principal_cancel_tokens: HostState::new_principal_cancel_tokens(),
        invocation_cancel_token: None,
        session_token: None,
        device_sessions: Default::default(),
        interceptor_handles: Vec::new(),
        allowance_store: None,
        identity_store: None,
        process_tracker: Arc::new(ProcessTracker::new()),
        persistent_processes: Arc::new(
            crate::engine::wasm::host::process::PersistentProcessRegistry::new(rt),
        ),
        net_stream_count: 0,
        capsule_net_stream_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        local_net_stream_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        tcp_listener_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        subscription_count: 0,
        process_count_total: 0,
        process_count_by_principal: HashMap::new(),
        connection_principals: HostState::new_connection_principals(),
        client_connections: HostState::new_client_connections(),
        shared_listeners: Arc::new(dashmap::DashMap::new()),
        share_tcp_listeners: false,
        ingress_publication: None,
        ingress_principal: None,
        ingress_device_key_id: None,
        ingress_device_registration_id: None,
        ingress_request_owner: None,
        ingress_origin: None,
        ingress_socket: None,
        recv_yielded: false,
        no_yield_windows: 0,
        audit_sink: None,
    }
}

/// Persist one signed device and install it as the current caller.
pub(crate) fn register_stream_caller(
    state: &mut HostState,
    path: &std::path::Path,
) -> astrid_core::profile::DeviceKeyId {
    use astrid_core::dirs::AstridHome;
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile};
    use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
    let principal = state.effective_principal();
    let home = AstridHome::from_path(path);
    let key = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let key_id = DeviceKeyId::new(key.key_id.clone()).expect("derived key id");
    let mut profile = PrincipalProfile::default();
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.add_device(key.clone());
    profile
        .save(&home, &principal)
        .expect("save signed profile");
    state.profile_cache = Some(std::sync::Arc::new(
        crate::profile_cache::PrincipalProfileCache::with_home(home),
    ));
    let mut message = IpcMessage::new(
        Topic::from_raw("stream.test"),
        IpcPayload::RawJson(serde_json::Value::Null),
        uuid::Uuid::new_v4(),
    )
    .with_principal(principal.to_string());
    message.device_key_id = Some(key.key_id);
    message.device_registration_id = key.registration_id.map(uuid::Uuid::from);
    state.caller_context = Some(message);
    key_id
}
