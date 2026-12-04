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
//! reply selection requires the bus-issued kernel publisher stamp, the live
//! kernel session ID captured by [`GatewayState`](crate::state::GatewayState),
//! the exact operation's response
//! topic, and the request ID in the same envelope as the decoded body.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use astrid_core::PrincipalId;
use astrid_core::kernel_api::{
    AdminKernelRequest, AdminKernelResponse, AdminRequestKind, AdminResponseBody,
    AdminRetirementReply,
};
use astrid_events::ipc::{IpcMessage, IpcPayload, RequestOwnerId};
use astrid_events::{AstridEvent, EventBus, EventMetadata};
use astrid_uplink::{request_topic, response_topic};
use serde_json::Value;
use uuid::Uuid;

use crate::kernel_reply::ExpectedReply;

/// Match the socket client's default so timeouts behave the same
/// from the operator's perspective.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Bus-direct admin client.
pub struct BusAdminClient {
    bus: Arc<EventBus>,
    caller: PrincipalId,
    principal_uid: Option<[u8; 32]>,
    expected_source_id: Uuid,
    /// The device `key_id` the inbound bearer was scoped to, if any. Stamped
    /// onto every outbound admin request so the kernel cap-gate can apply this
    /// device's scope as an attenuation floor on `caller`'s authority. `None`
    /// for a legacy full-authority bearer or a bootstrap (`default`) caller.
    device_key_id: Option<String>,
    registration: Option<Uuid>,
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
            principal_uid: None,
            expected_source_id,
            device_key_id: None,
            registration: None,
            request_owner: RequestOwnerId::generate(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Bind the device `key_id` this caller's bearer was scoped to, so the
    /// kernel cap-gate attenuates the request to that device's scope. `None`
    /// leaves the request unattenuated (full principal authority).
    #[must_use]
    pub fn with_device_key_id(mut self, device_key_id: Option<String>) -> Self {
        self.registration = None;
        self.device_key_id = device_key_id;
        self
    }

    pub(crate) fn with_authenticated_caller(mut self, caller: &crate::auth::CallerContext) -> Self {
        self.principal_uid = caller.principal_uid.map(|uid| *uid.as_bytes());
        self.device_key_id.clone_from(&caller.device_key_id);
        self.registration = caller.registration_id.map(Into::into);
        self.request_owner = caller.request_owner;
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
        self.request_with(kind, decode_admin_body).await
    }

    pub(crate) async fn revoke_device(
        &self,
        principal: PrincipalId,
        key_id: String,
    ) -> Result<AdminRetirementReply> {
        self.request_with(
            AdminRequestKind::PairDeviceRevoke { principal, key_id },
            |payload| serde_json::from_value(payload.clone()).ok(),
        )
        .await
    }

    async fn request_with<T>(
        &self,
        kind: AdminRequestKind,
        decode: impl Fn(&Value) -> Option<T>,
    ) -> Result<T> {
        let request_id = Uuid::new_v4().to_string();
        let want_response = response_topic(&kind);
        let topic = request_topic(&kind);
        let expected_reply = ExpectedReply {
            source: self.expected_source_id.as_u128(),
            topic: want_response.as_str(),
            request_id: &request_id,
        };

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
        }
        msg.device_registration_id = self.registration;
        msg.transport_principal_uid = self.principal_uid;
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
            if let Some(response) = select_admin_response(
                &expected_reply,
                self.bus.is_kernel_reply(&event),
                message,
                &decode,
            ) {
                return Ok(response);
            }
        }
    }
}

fn select_admin_response<T>(
    expected: &ExpectedReply<'_>,
    native: bool,
    message: &IpcMessage,
    decode: impl FnOnce(&Value) -> Option<T>,
) -> Option<T> {
    // publish_response emits the typed management envelope as RawJson.
    let IpcPayload::RawJson(value) = &message.payload else {
        return None;
    };
    expected.select(
        native,
        message.source_id.as_u128(),
        message.topic.as_str(),
        value,
        |payload| payload.get("request_id").and_then(Value::as_str),
        decode,
    )
}

fn decode_admin_body(payload: &Value) -> Option<AdminResponseBody> {
    serde_json::from_value::<AdminKernelResponse>(payload.clone())
        .ok()
        .map(|response| response.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_selection_binds_source_operation_and_request() {
        let source = Uuid::from_u128(17);
        let topic = response_topic(&AdminRequestKind::AgentList);
        let request_id = "current-request";
        let expected = ExpectedReply {
            source: source.as_u128(),
            topic: topic.as_str(),
            request_id,
        };
        let make_message = |source, topic, id: Option<&str>| {
            let response = AdminKernelResponse::for_request(
                id.map(str::to_owned),
                AdminResponseBody::AgentList(Vec::new()),
            );
            IpcMessage::new(
                topic,
                IpcPayload::RawJson(serde_json::to_value(response).expect("serializable envelope")),
                source,
            )
        };

        let current = make_message(source, topic.clone(), Some(request_id));
        assert!(matches!(
            select_admin_response(&expected, true, &current, decode_admin_body),
            Some(AdminResponseBody::AgentList(agents)) if agents.is_empty()
        ));
        let wrong_source = make_message(Uuid::from_u128(18), topic.clone(), Some(request_id));
        let wrong_topic = make_message(
            source,
            request_topic(&AdminRequestKind::AgentList),
            Some(request_id),
        );
        let wrong_request = make_message(source, topic.clone(), Some("other-request"));
        let missing_request = make_message(source, topic.clone(), None);
        let malformed = IpcMessage::new(
            topic.clone(),
            IpcPayload::RawJson(serde_json::json!({ "request_id": request_id })),
            source,
        );
        for message in [
            wrong_source,
            wrong_topic,
            wrong_request,
            missing_request,
            malformed,
        ] {
            assert!(select_admin_response(&expected, true, &message, decode_admin_body).is_none());
        }
    }

    #[tokio::test]
    async fn concurrent_requests_keep_their_replies_when_delivered_in_reverse() {
        let (bus, kernel_replies) = EventBus::new_kernel();
        let bus = Arc::new(bus);
        let source = Uuid::from_u128(17);
        let kind = AdminRequestKind::AgentList;
        let mut requests = bus.subscribe_topic(request_topic(&kind).as_str());
        let alice = BusAdminClient::new(
            Arc::clone(&bus),
            PrincipalId::new("alice").expect("valid principal"),
            source,
        );
        let bob = BusAdminClient::new(
            Arc::clone(&bus),
            PrincipalId::new("bob").expect("valid principal"),
            source,
        );

        let respond = async {
            let first = requests.recv().await.expect("first request");
            let second = requests.recv().await.expect("second request");
            for event in [second, first] {
                let AstridEvent::Ipc { message, .. } = &*event else {
                    panic!("expected IPC request");
                };
                let IpcPayload::RawJson(value) = &message.payload else {
                    panic!("expected management envelope");
                };
                let request_id = value["request_id"].as_str().expect("request ID");
                let principal = message.principal.as_deref().expect("request principal");
                let response = AdminKernelResponse::for_request(
                    Some(request_id.to_owned()),
                    AdminResponseBody::Error(principal.to_owned()),
                );
                let _ = kernel_replies.publish(
                    &bus,
                    AstridEvent::Ipc {
                        metadata: EventMetadata::new("test::admin-response"),
                        message: IpcMessage::new(
                            response_topic(&kind),
                            IpcPayload::RawJson(
                                serde_json::to_value(response).expect("serializable envelope"),
                            ),
                            source,
                        ),
                    },
                );
            }
        };
        let (alice_reply, bob_reply, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                alice.request(kind.clone()),
                bob.request(kind.clone()),
                respond
            )
        })
        .await
        .expect("both requests and replies complete");
        assert!(matches!(alice_reply, Ok(AdminResponseBody::Error(owner)) if owner == "alice"));
        assert!(matches!(bob_reply, Ok(AdminResponseBody::Error(owner)) if owner == "bob"));
    }

    #[tokio::test]
    async fn request_requires_native_publisher_and_admin_source() {
        let (bus, kernel_replies) = EventBus::new_kernel();
        let bus = Arc::new(bus);
        let expected_source = Uuid::from_u128(0x1111);
        let caller = PrincipalId::new("alice").expect("valid principal");
        let client = BusAdminClient::new(Arc::clone(&bus), caller, expected_source)
            .with_timeout(Duration::from_millis(150));
        let request_owner = client.request_owner;

        let mut request_rx = bus.subscribe_topic_as("astrid.v1.admin.agent.list", "test");
        let bus_bg = Arc::clone(&bus);
        tokio::spawn(async move {
            let event = request_rx.recv().await.expect("request published");
            let AstridEvent::Ipc { message, .. } = &*event else {
                panic!("expected IPC request");
            };
            assert_eq!(message.request_owner, Some(request_owner));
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
            let mut foreign = IpcMessage::new(
                response_topic(&AdminRequestKind::AgentList),
                IpcPayload::RawJson(payload),
                Uuid::from_u128(0x2222),
            );
            let _ = kernel_replies.publish(
                &bus_bg,
                AstridEvent::Ipc {
                    metadata: EventMetadata::new("test::foreign-admin"),
                    message: foreign.clone(),
                },
            );
            foreign.source_id = expected_source;
            bus_bg.publish(AstridEvent::Ipc {
                metadata: EventMetadata::new("test::ordinary-reply"),
                message: foreign,
            });
        });

        let err = client
            .request(AdminRequestKind::AgentList)
            .await
            .expect_err("a reply must carry the publisher stamp and expected source");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
    }
}
