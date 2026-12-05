//! In-process admin client that talks to the kernel via the
//! shared `EventBus` instead of going over the Unix socket and
//! through the `astrid-capsule-cli` proxy capsule.
//!
//! The socket path (the `astrid_uplink::AdminClient` family) was
//! built for **external** uplinks — the CLI, future remote
//! dashboards talking to a different daemon. The HTTP gateway is
//! co-located with the daemon: it gets `Arc<EventBus>` injected at
//! boot and shares the same in-process bus the kernel reads from.
//! Routing admin requests through the socket means three extra
//! hops (gateway → socket → proxy → bus) and bottlenecks on the
//! proxy's accept loop / `MAX_ACTIVE_STREAMS = 8` budget. For a
//! deployment hosting thousands of agents that's a hard wall at
//! ~19 admin RPS per daemon.
//!
//! This client publishes the admin request straight onto the
//! kernel's bus and subscribes to the response topic in-process —
//! same envelope shape as `AdminClient`, but with no proxy in the
//! middle. The kernel's admin dispatcher does not distinguish
//! between bus-direct and proxy-relayed requests: both arrive as
//! `IpcMessage`s with the same topic/payload/principal shape.
//!
//! ## Correlation
//!
//! Each request carries a fresh UUID `request_id` in the payload.
//! The kernel's response handler echoes it back. We subscribe to
//! the response topic **before** publishing (avoids a race where a
//! fast response lands before the subscription is open) and filter
//! incoming responses by `request_id` so concurrent in-flight
//! calls don't pick up each other's responses.
//!
//! ## Trust
//!
//! The gateway has already cryptographically verified the inbound bearer and
//! resolved `caller: PrincipalId`. We stamp that on the outgoing message; the
//! kernel's `resolve_caller` reads the IPC envelope's `principal` field for
//! cap-gating. On the response side, request-id correlation is not enough:
//! responses are accepted only when `source_id` matches the live kernel session
//! id captured by [`GatewayState`](crate::state::GatewayState), so another
//! publisher cannot satisfy an admin route with a forged same-correlation reply.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use astrid_core::PrincipalId;
use astrid_core::kernel_api::{
    AdminKernelRequest, AdminKernelResponse, AdminRequestKind, AdminResponseBody,
};
use astrid_events::ipc::{IpcMessage, IpcPayload, RequestOwnerId};
use astrid_events::{AstridEvent, EventBus, EventMetadata};
use astrid_uplink::{request_topic, response_topic};
use serde_json::Value;
use uuid::Uuid;

/// Match the socket client's default so timeouts behave the same
/// from the operator's perspective.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Bus-direct admin client.
pub struct BusAdminClient {
    bus: Arc<EventBus>,
    caller: PrincipalId,
    expected_source_id: Uuid,
    /// The device `key_id` the inbound bearer was scoped to, if any. Stamped
    /// onto every outbound admin request so the kernel cap-gate can apply this
    /// device's scope as an attenuation floor on `caller`'s authority. `None`
    /// for a legacy full-authority bearer or a bootstrap (`default`) caller.
    device_key_id: Option<String>,
    /// Registration captured with `device_key_id`. Cleared whenever the key changes.
    device_registration_id: Option<uuid::Uuid>,
    request_owner: RequestOwnerId,
    timeout: Duration,
}

impl BusAdminClient {
    /// Build a client bound to `caller`. Cloning `Arc<EventBus>` is
    /// cheap — every gateway request can mint one.
    ///
    /// The client is unscoped (no device key); use
    /// [`with_device_key_id`](Self::with_device_key_id) for a request that must
    /// carry a scoped caller's device id to the kernel cap-gate.
    #[must_use]
    pub fn new(bus: Arc<EventBus>, caller: PrincipalId, expected_source_id: Uuid) -> Self {
        Self {
            bus,
            caller,
            expected_source_id,
            device_key_id: None,
            device_registration_id: None,
            request_owner: RequestOwnerId::generate(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Bind the device `key_id` this caller's bearer was scoped to, so the
    /// kernel cap-gate attenuates the request to that device's scope. `None`
    /// leaves the request unattenuated (full principal authority).
    #[must_use]
    pub fn with_device_key_id(mut self, device_key_id: Option<String>) -> Self {
        self.device_registration_id = None;
        self.device_key_id = device_key_id;
        self
    }

    /// Bind the registration captured with the device key.
    ///
    /// A registration without a key is not stamped. Call this after
    /// [`with_device_key_id`](Self::with_device_key_id), which clears it.
    #[must_use]
    pub fn with_device_registration_id(mut self, registration: Option<uuid::Uuid>) -> Self {
        self.device_registration_id = registration.filter(|_| self.device_key_id.is_some());
        self
    }

    /// Bind the reply to one bearer, including bootstrap redemption clients.
    #[must_use]
    pub(crate) fn with_request_owner(mut self, request_owner: RequestOwnerId) -> Self {
        self.request_owner = request_owner;
        self
    }

    /// Override the response timeout (used in tests).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Send an admin request and await the matching response.
    ///
    /// # Errors
    /// Returns an error on serialisation failure, timeout, or a
    /// response shape the dispatcher refuses to deserialise.
    pub async fn request(&self, kind: AdminRequestKind) -> Result<AdminResponseBody> {
        let request_id = Uuid::new_v4().to_string();
        let want_response = response_topic(&kind);
        let topic = request_topic(&kind);

        // Subscribe FIRST. A fast kernel handler can publish the
        // response on the same tokio task that processes the
        // request — subscribing afterwards would miss it.
        let mut receiver = self.bus.subscribe_topic(want_response.as_str());

        let req = AdminKernelRequest::with_request_id(request_id.clone(), kind);
        let payload = serde_json::to_value(&req).context("serialize AdminKernelRequest")?;
        let mut msg = IpcMessage::new(topic, IpcPayload::RawJson(payload), Uuid::nil())
            .with_principal(self.caller.to_string())
            .with_request_owner(self.request_owner)
            // Host-stamp the gateway transport origin so no message published by
            // a gateway route inherits the `System` default; an admin op from
            // a remote bearer is `RemoteGateway`, never a local operator.
            .with_origin(astrid_events::ipc::MessageOrigin::RemoteGateway);
        // Carry the caller's device scope to the kernel cap-gate. A scoped
        // bearer's key_id rides on every admin op so a paired device cannot
        // exceed its scope (e.g. a use-only device's PairDeviceIssue is denied
        // even though its principal holds `self:auth:pair`).
        if let Some(key_id) = &self.device_key_id {
            msg = msg.with_device_key_id(key_id.clone());
            msg.device_registration_id = self.device_registration_id;
        }
        self.bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("astrid-gateway::bus_admin"),
            message: msg,
        });

        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(tokio::time::Instant::now);

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!(
                    "bus admin request timed out after {:?} waiting for {want_response}",
                    self.timeout
                ));
            }
            let event = match tokio::time::timeout(remaining, receiver.recv()).await {
                Ok(Some(ev)) => ev,
                Ok(None) => {
                    return Err(anyhow!(
                        "event bus closed before response on {want_response}"
                    ));
                },
                Err(_) => {
                    return Err(anyhow!(
                        "bus admin request timed out after {:?} waiting for {want_response}",
                        self.timeout
                    ));
                },
            };

            let AstridEvent::Ipc { message, .. } = &*event else {
                continue;
            };
            if message.source_id != self.expected_source_id {
                continue;
            }
            // The kernel's `publish_response` wraps the
            // `AdminKernelResponse` in `IpcPayload::RawJson`, with
            // an explicit `request_id` for correlation.
            let value: Value = match &message.payload {
                IpcPayload::RawJson(v) => v.clone(),
                other => match serde_json::to_value(other) {
                    Ok(v) => v,
                    Err(_) => continue,
                },
            };
            if let Some(req_id) = value.get("request_id").and_then(Value::as_str) {
                if req_id != request_id {
                    continue;
                }
            } else {
                // No request_id on the envelope — older shape or
                // foreign payload. Skip rather than mis-assign.
                continue;
            }

            let resp: AdminKernelResponse = match serde_json::from_value(value) {
                Ok(r) => r,
                Err(_) => continue,
            };
            return Ok(resp.body);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn request_ignores_wrong_source_admin_response() {
        let bus = Arc::new(EventBus::new());
        let expected_source = Uuid::from_u128(0x1111);
        let caller = PrincipalId::new("alice").expect("valid principal");
        let client = BusAdminClient::new(Arc::clone(&bus), caller, expected_source)
            .with_timeout(Duration::from_millis(150));
        let owner = client.request_owner;

        let mut request_rx = bus.subscribe_topic_as("astrid.v1.admin.agent.list", "test");
        let bus_bg = Arc::clone(&bus);
        tokio::spawn(async move {
            let event = request_rx.recv().await.expect("request published");
            let AstridEvent::Ipc { message, .. } = &*event else {
                panic!("expected IPC request");
            };
            assert_eq!(message.request_owner, Some(owner));
            let value: Value = match &message.payload {
                IpcPayload::RawJson(v) => v.clone(),
                other => serde_json::to_value(other).expect("request payload serializes"),
            };
            let request_id = value
                .get("request_id")
                .and_then(Value::as_str)
                .expect("gateway stamps admin request id")
                .to_string();
            let forged_body = AdminKernelResponse::for_request(
                Some(request_id),
                AdminResponseBody::AgentList(Vec::new()),
            );
            let payload = serde_json::to_value(forged_body).expect("response serializes");
            let forged = IpcMessage::new(
                response_topic(&AdminRequestKind::AgentList),
                IpcPayload::RawJson(payload),
                Uuid::from_u128(0x2222),
            );
            bus_bg.publish(AstridEvent::Ipc {
                metadata: EventMetadata::new("test::forged-admin"),
                message: forged,
            });
        });

        let err = client
            .request(AdminRequestKind::AgentList)
            .await
            .expect_err("wrong-source admin response must be ignored");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
    }
}
