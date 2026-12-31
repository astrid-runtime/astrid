#![deny(unreachable_pub)]

//! Core runtime management for User-Space Capsules in Astrid OS.
//!
//! Core capsule runtime implementing the "Manifest-First" architecture.
//! It provides the definition for `Capsule.toml`
//! manifests, handles discovery, and routes execution to the appropriate
//! environments (WASM sandboxes or legacy host processes).

pub mod access;
pub mod audit_sink;
pub mod capsule;
pub mod context;
// Manifest discovery is std::fs-heavy and native-only; an alternate host
// (e.g. a browser WebAssembly build) supplies capsules by other means.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub mod discovery;
pub mod dispatcher;
pub mod elicitation;
pub mod engine;
// The loader constructs the Wasmtime/process-backed engines, so it is
// native-only. An alternate host wires its own engines into `CompositeCapsule`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub mod loader;
pub mod memory_ledger;

// Engine-agnostic capsule types live in `astrid-capsule-types` so the browser
// WebAssembly host can share them without pulling Wasmtime. Re-exported here at
// their original paths so kernel and every other consumer compile unchanged.
pub use astrid_capsule_types::error;
pub use astrid_capsule_types::fuel_ledger;
pub use astrid_capsule_types::manifest;
pub mod principal_class;
pub mod profile_cache;
pub mod readiness;
pub mod registry;
mod registry_keys;
pub mod schema_catalog;
pub mod security;
pub mod tool_discovery;
pub mod topic;
pub mod toposort;
pub mod user_cpu;
// The manifest watcher drives hot-reload via the native `notify` crate; an
// alternate host has no OS filesystem-watch facility.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) mod watcher;

pub use access::CapsuleAccessResolver;
pub use astrid_capsule_types::limits::{CapsuleRuntimeLimits, HttpLimits};
pub use audit_sink::{
    DetachedHttpCompletion, HostApprovalDecision, HostApprovalScope, HostAuditActor,
    HostAuditEvent, HostAuditOutcome, HostAuditReceipt, HostAuditRefusal, HostAuditSink,
    HostHttpRequest, HostHttpRequestIdentity, HostHttpResponse, attribute_sink,
};
pub use fuel_ledger::{FuelLedger, FuelRateLimiter, invocation_fuel_share};
pub use memory_ledger::MemoryLedger;
// `StoreMemoryMeter` is the Wasmtime `ResourceLimiter`; native-only.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use memory_ledger::StoreMemoryMeter;
pub use tool_discovery::{
    ToolDescriptor, describe_loaded_capsule, describe_loaded_capsule_status,
    describe_loaded_capsule_status_for, tools_missing_execute_route,
};

/// Test-only access to security boundaries that integration tests must drive
/// through real operating-system transports.
#[cfg(all(
    feature = "test-support",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
#[doc(hidden)]
pub mod test_support {
    use astrid_core::PrincipalUid;
    use astrid_core::local_transport::LocalStream;
    use astrid_core::principal::PrincipalId;
    use astrid_core::profile::device_sessions::{DeviceSession, DeviceSessions};
    use astrid_core::session_token::SessionToken;
    use astrid_storage::PrincipalDirectory;

    /// Run the production inbound session-token and signed-principal validator.
    ///
    /// `sessions` is the same retirement registry the listener passes to the
    /// production handshake. The returned session stays live until that
    /// registry retires the device.
    pub async fn validate_local_handshake(
        stream: &mut LocalStream,
        expected_token: &SessionToken,
        home: &astrid_core::dirs::AstridHome,
        sessions: &DeviceSessions,
        directory: &PrincipalDirectory,
    ) -> Result<Option<(PrincipalId, PrincipalUid, String, DeviceSession)>, String> {
        crate::engine::wasm::host::net::handshake::validate_handshake(
            stream,
            expected_token,
            home,
            sessions,
            directory,
        )
        .await
        .map(|verified| {
            verified.map(|signed| (signed.principal, signed.uid, signed.key_id, signed.session))
        })
    }

    /// Publish a host socket adapter connect through the production lifecycle helper.
    ///
    /// Returns whether the bus accepted the publisher.
    #[must_use]
    pub fn publish_host_adapter_opened(
        publisher: &astrid_events::ClientLifecyclePublisher,
        bus: &astrid_events::EventBus,
        principal: &PrincipalId,
    ) -> bool {
        publish_host_adapter_lifecycle(publisher, bus, principal, true)
    }

    /// Publish a host socket adapter disconnect through the production lifecycle helper.
    ///
    /// Returns whether the bus accepted the publisher.
    #[must_use]
    pub fn publish_host_adapter_closed(
        publisher: &astrid_events::ClientLifecyclePublisher,
        bus: &astrid_events::EventBus,
        principal: &PrincipalId,
    ) -> bool {
        publish_host_adapter_lifecycle(publisher, bus, principal, false)
    }

    fn publish_host_adapter_lifecycle(
        publisher: &astrid_events::ClientLifecyclePublisher,
        bus: &astrid_events::EventBus,
        principal: &PrincipalId,
        opened: bool,
    ) -> bool {
        let (topic, payload) = if opened {
            (
                astrid_events::ipc::Topic::client_connect(),
                astrid_events::ipc::IpcPayload::RawJson(serde_json::json!({})),
            )
        } else {
            (
                astrid_events::ipc::Topic::client_disconnect(),
                astrid_events::ipc::IpcPayload::RawJson(
                    serde_json::json!({ "reason": "socket closed" }),
                ),
            )
        };
        crate::engine::wasm::host::net::client_lifecycle::publish_lifecycle(
            publisher,
            bus,
            uuid::Uuid::nil(),
            topic,
            payload,
            principal,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl context::CapsuleContext {
    /// Listener lifecycle publisher installed on this context, if any.
    #[must_use]
    pub fn client_lifecycle_publisher(
        &self,
    ) -> Option<&std::sync::Arc<astrid_events::ClientLifecyclePublisher>> {
        self.client_lifecycle.as_ref()
    }
}
