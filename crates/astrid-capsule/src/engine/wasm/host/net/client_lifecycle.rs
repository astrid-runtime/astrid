//! Host-emitted client-connection lifecycle events for the kernel connection
//! tracker.
//!
//! The kernel keeps a per-principal active-connection count: `+1` on a
//! `client.v1.connect` bus event, `-1` on `client.v1.disconnect`, keyed by the
//! event's `principal` (see `astrid-kernel`'s connection lifecycle tracker).
//!
//! These two events are emitted HERE — by the host that owns the inbound uplink
//! socket — rather than by the uplink (capsule-cli) proxy. The proxy used to
//! emit them via `ipc::publish-as`, but the host's `publish-as` deliberately
//! ignores the guest-supplied principal and derives the effective principal
//! from the connection's verified identity (issues #45/#852). That identity is
//! recorded at the handshake and CLEARED on close, so the proxy's
//! `client.v1.disconnect` — published after the connection was already torn
//! down — lost its principal and was stamped `anonymous`. Connect incremented
//! the real principal, disconnect decremented `anonymous` (a saturating no-op),
//! and the real principal's counter leaked `+1` per connection, unbounded.
//!
//! For a signed peer, the live transport owns the handshake principal through
//! disconnect. The Store tracks unsigned inbound peers in its lifecycle map
//! under the reserved anonymous principal. Both events use the same identity.
//!
//! SECURITY INVARIANT: the stamped principal is ALWAYS the host-verified one
//! recorded at the handshake — never a value supplied by guest/capsule code.
//! Only INBOUND connections accepted on the uplink listener reach this path;
//! outbound TCP streams a capsule dials never do.

use std::sync::Arc;

use astrid_core::principal::PrincipalId;
use astrid_events::ClientLifecyclePublisher;
use astrid_events::EventMetadata;
use astrid_events::ipc::{IpcMessage as InternalIpcMessage, IpcPayload, Topic};

use crate::engine::wasm::host_state::HostState;

/// `source` tag on the emitted event metadata, for audit/trace attribution.
const EVENT_SOURCE: &str = "net_client_lifecycle";

/// Record `principal` as the lifecycle identity of the inbound connection at
/// stream resource `rep` and emit `client.v1.connect` stamped with it.
///
/// Called from the `net.unix-listener.{accept, poll-accept}` path the moment a
/// verified (or `anonymous`) inbound connection is exposed as a stream
/// resource. The recorded principal survives until [`emit_client_disconnect`]
/// removes it at stream drop, guaranteeing the connect/disconnect pair balances
/// on the identical host-verified principal.
pub(super) fn register_and_emit_connect(state: &HostState, rep: u32, principal: PrincipalId) {
    let Some(publisher) = state.client_lifecycle.as_ref() else {
        return;
    };
    let published = publish_lifecycle(
        publisher,
        &state.event_bus,
        state.capsule_uuid,
        Topic::client_connect(),
        IpcPayload::RawJson(serde_json::json!({})),
        &principal,
    );
    if !published {
        tracing::warn!(
            principal = %principal,
            "client lifecycle connect was not published"
        );
    }
    // Record only a connect the bus accepted. A later disconnect is emitted
    // from this map, so a refused publish must not leave an entry behind.
    if published {
        state.client_connections.insert(rep, principal);
    }
}

/// Emit `client.v1.disconnect` for the inbound connection at stream resource
/// `rep`, stamped with the SAME host-verified principal recorded by
/// [`register_and_emit_connect`], and drop the registry entry.
///
/// A no-op for any rep that was never registered as an inbound client
/// connection — outbound TCP streams (`connect-tcp`) and non-net resources —
/// so a capsule-dialed socket dropping never moves the client counter.
pub(super) fn emit_client_disconnect(state: &HostState, rep: u32) {
    let Some((_, principal)) = state.client_connections.remove(&rep) else {
        return;
    };
    publish_disconnect(state, &principal);
}

fn publish_disconnect(state: &HostState, principal: &PrincipalId) {
    let Some(publisher) = state.client_lifecycle.as_ref() else {
        return;
    };
    if !publish_lifecycle(
        publisher,
        &state.event_bus,
        state.capsule_uuid,
        Topic::client_disconnect(),
        IpcPayload::RawJson(serde_json::json!({ "reason": "socket closed" })),
        principal,
    ) {
        tracing::warn!(
            principal = %principal,
            "client lifecycle disconnect was not published"
        );
    }
}

/// Pair outstanding accepts with disconnects when the Store discards its table.
pub(crate) fn disconnect_remaining_clients(state: &mut HostState) {
    let connections = std::mem::take(&mut state.client_connections);
    for (_, principal) in connections {
        publish_disconnect(state, &principal);
    }
}

/// Balance a signed connection on transport retirement even when its guest
/// retains the resource handle. This owner travels with the OS socket.
#[derive(Debug)]
pub(crate) struct SignedLifecycle {
    publisher: Arc<ClientLifecyclePublisher>,
    bus: astrid_events::EventBus,
    capsule: uuid::Uuid,
    principal: PrincipalId,
}

impl SignedLifecycle {
    /// Returns `None` when this store has no publisher or the bus refused it.
    ///
    /// The owner is built only after a successful publish, so `Drop` cannot
    /// emit a disconnect for a connect the bus never accepted.
    #[must_use]
    pub(crate) fn connect(state: &HostState, principal: PrincipalId) -> Option<Self> {
        let publisher = Arc::clone(state.client_lifecycle.as_ref()?);
        let bus = state.event_bus.clone();
        let capsule = state.capsule_uuid;
        let accepted = publish_lifecycle(
            &publisher,
            &bus,
            capsule,
            Topic::client_connect(),
            IpcPayload::RawJson(serde_json::json!({})),
            &principal,
        );
        // `then`, not `then_some`: the owner is built only after acceptance.
        // `then_some` builds it first, and a refusal drops it, which emits a
        // disconnect for a connect the bus never accepted.
        accepted.then(|| Self {
            publisher,
            bus,
            capsule,
            principal,
        })
    }
}

impl Drop for SignedLifecycle {
    fn drop(&mut self) {
        if !publish_lifecycle(
            &self.publisher,
            &self.bus,
            self.capsule,
            Topic::client_disconnect(),
            IpcPayload::RawJson(serde_json::json!({ "reason": "socket closed" })),
            &self.principal,
        ) {
            tracing::warn!(
                principal = %self.principal,
                "signed client lifecycle disconnect was not published"
            );
        }
    }
}

/// Publish a lifecycle event on the kernel event bus stamped with the
/// host-verified `principal`. The host is trusted, so this bypasses the
/// guest-facing publish capability/quota gates — but the principal is never
/// guest-controlled, so the anti-forge boundary is preserved.
///
/// Return value of [`ClientLifecyclePublisher::publish`].
///
/// `true` means the bus accepted the publisher and `publish_authorized` ran.
/// The lifecycle observer is notified only for lifecycle topics, which are the
/// only topics production callers send. A private-prompt or audit-topic event
/// can still return `true` without notifying that observer.
#[must_use]
pub(crate) fn publish_lifecycle(
    publisher: &ClientLifecyclePublisher,
    bus: &astrid_events::EventBus,
    capsule: uuid::Uuid,
    topic: Topic,
    payload: IpcPayload,
    principal: &PrincipalId,
) -> bool {
    let message =
        InternalIpcMessage::new(topic, payload, capsule).with_principal(principal.as_str());
    publisher.publish(
        bus,
        EventMetadata::new(EVENT_SOURCE).with_session_id(capsule),
        message,
    )
}

#[cfg(test)]
#[path = "client_lifecycle_tests.rs"]
mod tests;
