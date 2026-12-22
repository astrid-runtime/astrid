//! Layer 6 admin IPC client.
//!
//! Wraps [`SocketClient`] with the request/response correlation
//! pattern introduced by issue #672. Each call generates a UUID v4
//! `request_id`, sends an [`AdminKernelRequest`] on
//! `astrid.v1.admin.<suffix>`, and reads messages from the daemon
//! until one arrives on `astrid.v1.admin.response.<suffix>` whose
//! echoed `request_id` matches.
//!
//! Messages on other topics or with a non-matching `request_id` are
//! dropped — the admin client does not consume the chat event stream,
//! so unrelated broadcasts (capsule-loaded notices, agent responses)
//! are safe to discard while we wait.
//!
//! Trust shape: the caller passes `PrincipalId` explicitly. The CLI
//! resolves it from its `context::active_agent()` file; the HTTP
//! gateway resolves it from a verified bearer token. Both stamp the
//! outbound `IpcMessage.principal` so the kernel's `resolve_caller`
//! reads the right principal for Layer 5/6 capability checks.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use astrid_core::PrincipalId;
use astrid_core::kernel_api::{
    AGENT_DERIVE_TOPIC_SUFFIX, AdminKernelRequest, AdminKernelResponse, AdminRequestKind,
    AdminResponseBody, AgentDeriveKernelRequest, AgentDeriveRequest,
};
use astrid_types::Topic;
use astrid_types::ipc::{IpcMessage, IpcPayload};
use serde_json::Value;
use uuid::Uuid;

use crate::socket_client::SocketClient;

/// A request was sent, but no correlated outcome was received.
///
/// The receive-side failure is the [`source`](std::error::Error::source): the
/// deadline elapsed, the daemon closed the connection, or a reply frame was
/// truncated or unreadable. Callers that render the error chain, such as
/// `{:#}` on an `anyhow::Error`, report it. The message here leaves it out so
/// those renderers do not print the cause twice.
#[derive(Debug, thiserror::Error)]
#[error("Admin request was sent, but its outcome is unknown. Check its result before retrying.")]
pub struct AdminOutcomeUnknown {
    #[source]
    source: anyhow::Error,
}

pub use astrid_core::kernel_api::admin_topic_suffix as topic_suffix;

/// Build the request topic for an [`AdminRequestKind`].
#[must_use]
pub fn request_topic(req: &AdminRequestKind) -> Topic {
    Topic::admin_request(topic_suffix(req))
}

/// Build the response topic for an [`AdminRequestKind`].
#[must_use]
pub fn response_topic(req: &AdminRequestKind) -> Topic {
    Topic::admin_response(topic_suffix(req))
}

/// A connected admin client. Sends [`AdminRequestKind`] requests and
/// awaits the matching [`AdminResponseBody`].
pub struct AdminClient {
    inner: SocketClient,
    caller: PrincipalId,
    timeout: Duration,
}

impl AdminClient {
    /// Connect to the running daemon, authenticate via the existing
    /// handshake, and bind the client to `caller`. Every outbound
    /// request stamps `IpcMessage.principal = caller` so the kernel's
    /// `resolve_caller` reads it for Layer 5/6 capability checks.
    ///
    /// # Errors
    /// Returns an error if the socket file is missing (no daemon),
    /// connection fails, the handshake is rejected, or client configuration is invalid.
    pub async fn connect(caller: PrincipalId) -> Result<Self> {
        let timeout = Duration::from_secs(astrid_config::client::production_admin_timeout()?);
        let session_id = astrid_core::SessionId::from_uuid(Uuid::new_v4());
        let inner = SocketClient::connect(session_id, caller.clone())
            .await
            .context("Failed to connect to Astrid daemon. Run `astrid start` to launch it.")?;
        Ok(Self {
            inner,
            caller,
            timeout,
        })
    }

    /// Override the response read timeout. Used by tests.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Borrow the principal this client stamps on outbound messages.
    #[must_use]
    pub const fn caller(&self) -> &PrincipalId {
        &self.caller
    }

    /// Send an admin request and await the matching response.
    ///
    /// The `request_id` is generated as a fresh UUID v4 and echoed
    /// back on the response. Messages with a different topic or a
    /// non-matching `request_id` are dropped while we wait.
    ///
    /// # Errors
    /// Returns an error if the request fails to serialize, the send
    /// fails, the response is not received within the timeout, or
    /// the connection drops before a matching response arrives.
    ///
    /// Once the request has been written to the socket, a lost reply is
    /// reported as [`AdminOutcomeUnknown`]. Downcast for that type to tell a
    /// request that may have reached the daemon from one that was never sent.
    pub async fn request(&mut self, kind: AdminRequestKind) -> Result<AdminResponseBody> {
        let request_id = Uuid::new_v4().to_string();
        let topic = request_topic(&kind);
        let want_response = response_topic(&kind);

        let req = AdminKernelRequest::with_request_id(request_id.clone(), kind);
        let payload =
            serde_json::to_value(&req).context("Failed to serialize AdminKernelRequest")?;
        self.send_and_wait(topic, want_response, request_id, payload)
            .await
    }

    async fn send_and_wait(
        &mut self,
        topic: Topic,
        want_response: Topic,
        request_id: String,
        payload: Value,
    ) -> Result<AdminResponseBody> {
        let msg = IpcMessage::new(topic, IpcPayload::RawJson(payload), Uuid::nil())
            .with_principal(self.caller.to_string());
        self.inner.send_message(msg).await?;
        self.wait_for_response(want_response, request_id)
            .await
            .map_err(|source| AdminOutcomeUnknown { source }.into())
    }

    async fn wait_for_response(
        &mut self,
        want_response: Topic,
        request_id: String,
    ) -> Result<AdminResponseBody> {
        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                anyhow::bail!(
                    "Admin request timed out after {:?} waiting for {want_response}",
                    self.timeout
                );
            }
            let read = tokio::time::timeout(remaining, self.inner.read_raw_frame()).await;
            let frame = match read {
                Ok(Ok(Some(bytes))) => bytes,
                Ok(Ok(None)) => {
                    anyhow::bail!("Daemon closed the connection before responding");
                },
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    anyhow::bail!(
                        "Admin request timed out after {:?} waiting for {want_response}",
                        self.timeout
                    );
                },
            };

            // Native RawJson replies embed the typed response directly in
            // payload. Check the topic before decoding the admin response.
            let raw =
                match crate::admin_reply::decode_frame(&frame, serde_json::from_slice::<Value>) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!(error = %e, "frame is not JSON, skipping");
                        continue;
                    },
                };
            let (topic, payload) = crate::admin_reply::frame_parts(
                &raw,
                |frame| frame.get("topic").and_then(Value::as_str),
                |frame| frame.get("payload"),
            );
            let Some(payload) =
                crate::admin_reply::matching_payload(want_response.as_str(), topic, payload)
            else {
                if topic == Some(want_response.as_str()) {
                    tracing::warn!(topic = %want_response, "matched response missing payload");
                } else {
                    tracing::debug!(topic = ?topic, "ignoring non-matching message");
                }
                continue;
            };
            // Decode the bare native payload or its compatibility value.
            let wrapped = crate::admin_reply::compatibility_value(
                payload,
                |payload| {
                    payload
                        .as_object()
                        .is_some_and(|object| object.contains_key("type"))
                },
                |payload| payload.get("value"),
            )
            .cloned();
            match crate::admin_reply::decode_payload_parts(
                payload.clone(),
                wrapped,
                serde_json::from_value::<AdminKernelResponse>,
                |response| (response.request_id, response.body),
            ) {
                Ok((echoed, body)) => {
                    if let Some(body) =
                        crate::admin_reply::select_body(&request_id, echoed.as_deref(), body)
                    {
                        return Ok(body);
                    }
                    tracing::debug!(
                        echoed = ?echoed,
                        expected = %request_id,
                        "ignoring response with non-matching request_id"
                    );
                },
                Err(e) => {
                    tracing::warn!(error = %e, "failed to deserialize admin response");
                },
            }
        }
    }

    /// Atomically create a restricted derived principal through the additive
    /// derive endpoint without widening the exhaustive admin request enum.
    ///
    /// # Errors
    /// Returns an error when serialization, transport, response decoding, or
    /// the response deadline fails.
    ///
    /// A reply lost after the request was written is reported as
    /// [`AdminOutcomeUnknown`], exactly as for [`Self::request`].
    pub async fn request_agent_derive(
        &mut self,
        request: AgentDeriveRequest,
    ) -> Result<AdminResponseBody> {
        let request_id = Uuid::new_v4().to_string();
        let topic = Topic::admin_request(AGENT_DERIVE_TOPIC_SUFFIX);
        let want_response = Topic::admin_response(AGENT_DERIVE_TOPIC_SUFFIX);
        let payload = serde_json::to_value(AgentDeriveKernelRequest {
            request_id: Some(request_id.clone()),
            request,
        })
        .context("Failed to serialize AgentDeriveKernelRequest")?;
        self.send_and_wait(topic, want_response, request_id, payload)
            .await
    }
}

/// Convert an [`AdminResponseBody`] into a `Result`, lifting `Error`
/// variants into `Err` so the caller can use `?` for cross-tenant
/// permission denials and validation failures.
///
/// # Errors
/// Returns an error wrapping the kernel's error message when the
/// response body is [`AdminResponseBody::Error`].
pub fn into_result(body: AdminResponseBody) -> Result<AdminResponseBody> {
    match body {
        AdminResponseBody::Error(msg) => Err(anyhow!("kernel rejected request: {msg}")),
        other => Ok(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_core::PrincipalId;

    #[cfg(unix)]
    fn socket_client(timeout: Duration) -> (AdminClient, tokio::net::UnixStream) {
        let (stream, peer) = tokio::net::UnixStream::pair().unwrap();
        let caller = PrincipalId::new("alice").unwrap();
        let client = AdminClient {
            inner: SocketClient::from_stream_for_test(
                stream,
                astrid_core::SessionId::new(),
                caller.clone(),
            ),
            caller,
            timeout,
        };
        (client, peer)
    }

    #[cfg(unix)]
    async fn read_list_request(peer: &mut tokio::net::UnixStream) -> String {
        use tokio::io::AsyncReadExt;

        let len = peer.read_u32().await.unwrap() as usize;
        let mut bytes = vec![0; len];
        peer.read_exact(&mut bytes).await.unwrap();
        let request: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(request["topic"], "astrid.v1.admin.agent.list");
        request["payload"]["request_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[cfg(unix)]
    async fn write_list_reply(
        peer: &mut tokio::net::UnixStream,
        request_id: &str,
        body: &AdminResponseBody,
    ) {
        use tokio::io::AsyncWriteExt;

        let frame = serde_json::to_vec(&serde_json::json!({
            "topic": "astrid.v1.admin.response.agent.list",
            "payload": AdminKernelResponse {
                request_id: Some(request_id.to_string()),
                body: body.clone(),
            },
        }))
        .unwrap();
        peer.write_u32(u32::try_from(frame.len()).unwrap())
            .await
            .unwrap();
        peer.write_all(&frame).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unknown_admin_outcome_preserves_the_receive_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, mut peer) = socket_client(Duration::from_secs(5));
        let server = tokio::spawn(async move {
            let len = peer.read_u32().await.unwrap() as usize;
            let mut bytes = vec![0; len];
            peer.read_exact(&mut bytes).await.unwrap();
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(request["topic"], "astrid.v1.admin.agent.list");

            peer.write_u32(2).await.unwrap();
            peer.write_all(b"{").await.unwrap();
            peer.shutdown().await.unwrap();
        });
        let error = client
            .request(AdminRequestKind::AgentList)
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(error.downcast_ref::<AdminOutcomeUnknown>().is_some());
        assert!(
            error
                .to_string()
                .contains("Check its result before retrying")
        );
        assert!(error.chain().any(|source| {
            source
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::UnexpectedEof)
        }));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn peer_closed_before_the_send_is_not_an_unknown_outcome() {
        let (mut client, peer) = socket_client(Duration::from_secs(5));
        drop(peer);

        let error = client
            .request(AdminRequestKind::AgentList)
            .await
            .unwrap_err();

        assert!(
            error.downcast_ref::<AdminOutcomeUnknown>().is_none(),
            "{error:#}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn lost_reply_keeps_its_cause_in_the_rendered_chain() {
        // A silent peer must outlive the deadline. A closing peer only needs
        // to be read, so it gets the same generous budget as the other tests.
        for (peer_closes, cause, timeout) in [
            (true, "closed the connection", Duration::from_secs(5)),
            (false, "timed out", Duration::from_millis(200)),
        ] {
            let (mut client, mut peer) = socket_client(timeout);
            let server = tokio::spawn(async move {
                let request_id = read_list_request(&mut peer).await;
                if peer_closes {
                    request_id
                } else {
                    std::future::pending::<()>().await;
                    request_id
                }
            });

            let error = client
                .request(AdminRequestKind::AgentList)
                .await
                .unwrap_err();

            assert!(
                error.downcast_ref::<AdminOutcomeUnknown>().is_some(),
                "{error:#}"
            );
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("Check its result before retrying"),
                "{rendered}"
            );
            assert_eq!(rendered.matches(cause).count(), 1, "{rendered}");
            if peer_closes {
                server.await.unwrap();
            } else {
                server.abort();
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_retirement_reply_reaches_only_the_matching_admin_request() {
        use astrid_core::kernel_api::AdminRetirementReply;
        use astrid_core::storage_provider::StorageMountId;
        use tokio::io::AsyncReadExt;

        let (mut client, mut peer) = socket_client(Duration::from_secs(5));
        let retired = StorageMountId::new();
        let server = tokio::spawn(async move {
            let len = peer.read_u32().await.unwrap() as usize;
            let mut bytes = vec![0; len];
            peer.read_exact(&mut bytes).await.unwrap();
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(request["topic"], "astrid.v1.admin.storage.mount.revoke");
            let request_id = request["payload"]["request_id"].as_str().unwrap();
            let expected_topic =
                response_topic(&AdminRequestKind::StorageMountRevoke { mount_id: retired });

            for (topic, id, mount_id) in [
                (
                    response_topic(&AdminRequestKind::StorageMountSync { mount_id: retired }),
                    Some(request_id),
                    StorageMountId::new(),
                ),
                (
                    expected_topic.clone(),
                    Some("stale-request"),
                    StorageMountId::new(),
                ),
                (expected_topic.clone(), None, StorageMountId::new()),
                (expected_topic, Some(request_id), retired),
            ] {
                let response = AdminRetirementReply {
                    response: AdminKernelResponse::for_request(
                        id.map(str::to_owned),
                        AdminResponseBody::Success(serde_json::json!({ "mount_id": mount_id })),
                    ),
                    self_retirement: None,
                };
                let message = IpcMessage::new(
                    topic,
                    IpcPayload::RawJson(serde_json::to_value(response).unwrap()),
                    Uuid::nil(),
                );
                crate::native::write_message(&mut peer, &message)
                    .await
                    .unwrap();
            }
        });

        let reply = client
            .request(AdminRequestKind::StorageMountRevoke { mount_id: retired })
            .await
            .unwrap();
        server.await.unwrap();
        assert!(matches!(reply, AdminResponseBody::Success(value)
            if value["mount_id"] == serde_json::json!(retired)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_revoke_reply_waits_for_every_fragment_before_decoding() {
        use astrid_core::kernel_api::AdminRetirementReply;
        use astrid_core::storage_provider::StorageMountId;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, mut peer) = socket_client(Duration::from_secs(5));
        let mount_id = StorageMountId::new();
        let request = AdminRequestKind::StorageMountRevoke { mount_id };
        let topic = response_topic(&request);
        let mut reply = std::pin::pin!(client.request(request));
        let requested = {
            let read_request = async {
                let len = peer.read_u32().await.unwrap() as usize;
                let mut bytes = vec![0; len];
                peer.read_exact(&mut bytes).await.unwrap();
                bytes
            };
            tokio::select! {
                result = &mut reply => panic!("reply completed before the request reached the peer: {result:?}"),
                bytes = read_request => bytes,
            }
        };
        let requested: Value = serde_json::from_slice(&requested).unwrap();
        let id = requested["payload"]["request_id"].as_str().unwrap();
        let payload = AdminRetirementReply {
            response: AdminKernelResponse::for_request(
                Some(id.to_owned()),
                AdminResponseBody::Success(serde_json::json!({ "mount_id": mount_id })),
            ),
            self_retirement: None,
        };
        let message = IpcMessage::new(
            topic,
            IpcPayload::RawJson(serde_json::to_value(payload).unwrap()),
            Uuid::nil(),
        );
        let mut bytes = Vec::new();
        crate::native::write_message(&mut bytes, &message)
            .await
            .unwrap();

        let (last, fragments) = bytes.split_last().unwrap();
        for byte in fragments {
            peer.write_all(std::slice::from_ref(byte)).await.unwrap();
            std::future::poll_fn(|cx| {
                assert!(reply.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        peer.write_all(std::slice::from_ref(last)).await.unwrap();
        let result = reply.await.unwrap();
        assert!(matches!(result, AdminResponseBody::Success(value)
            if value["mount_id"] == serde_json::json!(mount_id)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_retired_mount_refusal_reaches_only_the_matching_request() {
        use astrid_core::kernel_api::AdminRetirementReply;
        use astrid_core::storage_provider::StorageMountId;
        use tokio::io::AsyncReadExt;

        let retired = StorageMountId::new();
        for request in [
            AdminRequestKind::StorageMountStatus { mount_id: retired },
            AdminRequestKind::StorageMountSync { mount_id: retired },
            AdminRequestKind::StorageMountRevoke { mount_id: retired },
        ] {
            let wrapped_refusal = matches!(request, AdminRequestKind::StorageMountSync { .. });
            let topic = request_topic(&request);
            let expected_topic = response_topic(&request);
            let missing = format!("storage mount lease {retired} was not found");
            let refusal = missing.clone();
            let (mut client, mut peer) = socket_client(Duration::from_secs(5));
            let server = tokio::spawn(async move {
                let len = peer.read_u32().await.unwrap() as usize;
                let mut bytes = vec![0; len];
                peer.read_exact(&mut bytes).await.unwrap();
                let request: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(request["topic"], topic.as_str());
                let request_id = request["payload"]["request_id"].as_str().unwrap();
                if wrapped_refusal {
                    // The compatibility envelope can carry incidental fields.
                    // Correlation must still come from the selected inner reply.
                    let wrapped_stale = serde_json::json!({
                        "type": "raw_json",
                        "request_id": request_id,
                        "status": "Success",
                        "data": null,
                        "value": AdminKernelResponse::for_request(
                            Some("stale-inner-request".to_owned()),
                            AdminResponseBody::Success(Value::Null),
                        ),
                    });
                    let message = IpcMessage::new(
                        expected_topic.clone(),
                        IpcPayload::RawJson(wrapped_stale),
                        Uuid::nil(),
                    );
                    crate::native::write_message(&mut peer, &message)
                        .await
                        .unwrap();
                }
                // A syntactically valid frame with this request's routing
                // fields still cannot supply an invalid typed response body.
                let malformed = IpcMessage::new(
                    expected_topic.clone(),
                    IpcPayload::RawJson(serde_json::json!({
                        "request_id": request_id,
                        "status": "Error",
                        "data": { "reason": "not the wire error type" },
                    })),
                    Uuid::nil(),
                );
                crate::native::write_message(&mut peer, &malformed)
                    .await
                    .unwrap();
                for (topic, id, body) in [
                    (
                        response_topic(&AdminRequestKind::AgentList),
                        Some(request_id),
                        AdminResponseBody::Success(Value::Null),
                    ),
                    (
                        expected_topic.clone(),
                        Some("stale-request"),
                        AdminResponseBody::Success(Value::Null),
                    ),
                    (
                        expected_topic.clone(),
                        None,
                        AdminResponseBody::Success(Value::Null),
                    ),
                    (
                        expected_topic,
                        Some(request_id),
                        AdminResponseBody::Error(refusal),
                    ),
                ] {
                    let response = AdminRetirementReply {
                        response: AdminKernelResponse::for_request(id.map(str::to_owned), body),
                        self_retirement: None,
                    };
                    let wrap = wrapped_refusal
                        && matches!(response.response.body, AdminResponseBody::Error(_));
                    let mut payload = serde_json::to_value(response).unwrap();
                    if wrap {
                        payload = serde_json::json!({"type": "raw_json", "value": payload});
                    }
                    let message = IpcMessage::new(topic, IpcPayload::RawJson(payload), Uuid::nil());
                    crate::native::write_message(&mut peer, &message)
                        .await
                        .unwrap();
                }
            });

            let reply = client.request(request).await.unwrap();
            server.await.unwrap();
            assert!(matches!(reply, AdminResponseBody::Error(error) if error == missing));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn correlated_replies_stay_on_their_own_paths() {
        let denied = AdminResponseBody::Error("permission denied".into());
        let listed = AdminResponseBody::AgentList(vec![]);
        for (body, denial) in [(&listed, None), (&denied, Some("permission denied"))] {
            let (mut client, mut peer) = socket_client(Duration::from_secs(5));
            let body = body.clone();
            let server = tokio::spawn(async move {
                let request_id = read_list_request(&mut peer).await;
                write_list_reply(&mut peer, &request_id, &body).await;
            });

            let response = client.request(AdminRequestKind::AgentList).await;
            server.await.unwrap();
            let response = response.unwrap();

            match denial {
                None => assert!(
                    matches!(response, AdminResponseBody::AgentList(_)),
                    "{response:?}"
                ),
                Some(message) => {
                    assert!(
                        matches!(response, AdminResponseBody::Error(_)),
                        "{response:?}"
                    );
                    let error = into_result(response).unwrap_err();
                    assert!(error.to_string().contains(message), "{error:#}");
                },
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mount_issue_accepts_only_the_correlated_typed_lease() {
        use astrid_core::storage_filesystem::StorageMountLeaseV1;
        use astrid_core::storage_provider::{
            StorageMountId, StorageProviderAccessV1, StorageProviderViewV1,
        };
        use tokio::io::AsyncReadExt;

        let (mut client, mut peer) = socket_client(Duration::from_secs(5));
        let request = AdminRequestKind::StorageMountIssue {
            view: StorageProviderViewV1::Admin,
            access: StorageProviderAccessV1::ReadOnly,
            provider: "fixture-provider".to_owned(),
            mountpoint: "/fixture-mount".into(),
        };
        let topic = response_topic(&request);
        let expected = StorageMountLeaseV1 {
            mount_id: StorageMountId::new(),
            view: StorageProviderViewV1::Admin,
            access: StorageProviderAccessV1::ReadOnly,
            resource_path: "fixture-mount".into(),
            callback_path: "fixture-callback".into(),
            lease_token: "fixture-token".to_owned(),
            expires_at_epoch_secs: 100,
        };
        let issued = expected.clone();
        let server = tokio::spawn(async move {
            let len = peer.read_u32().await.unwrap() as usize;
            let mut bytes = vec![0; len];
            peer.read_exact(&mut bytes).await.unwrap();
            let wire: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(wire["topic"], "astrid.v1.admin.storage.mount.issue");
            let request_id = wire["payload"]["request_id"].as_str().unwrap().to_owned();

            let mut unrelated = issued.clone();
            unrelated.lease_token = "unrelated-token".to_owned();
            for (id, lease) in [
                ("unrelated-request".to_owned(), unrelated),
                (request_id, issued),
            ] {
                let frame = serde_json::to_vec(&serde_json::json!({
                    "topic": &topic,
                    "payload": AdminKernelResponse {
                        request_id: Some(id),
                        body: AdminResponseBody::StorageMountLease(Box::new(lease)),
                    },
                }))
                .unwrap();
                crate::frame_writer::write_frame(&mut peer, &frame)
                    .await
                    .unwrap();
            }
        });
        let response = client.request(request).await.unwrap();
        server.await.unwrap();
        let AdminResponseBody::StorageMountLease(lease) = response else {
            panic!("expected a typed mount lease");
        };
        assert_eq!(
            serde_json::to_value(lease).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }

    #[test]
    fn topic_suffixes_match_kernel_constants() {
        assert_eq!(
            topic_suffix(&AdminRequestKind::AgentCreate {
                name: "x".into(),
                groups: vec![],
                grants: vec![],
                inherit_from: None,
                clone_from: None,
                allow_admin_clone: false,
            }),
            "agent.create"
        );
        assert_eq!(topic_suffix(&AdminRequestKind::AgentList), "agent.list");
        assert_eq!(
            topic_suffix(&AdminRequestKind::UserPrincipalList),
            "user.principals"
        );
        assert_eq!(
            topic_suffix(&AdminRequestKind::UserPrincipalClaim {
                principal: PrincipalId::default(),
            }),
            "user.principal.claim"
        );
        assert_eq!(topic_suffix(&AdminRequestKind::GroupList), "group.list");
        assert_eq!(
            topic_suffix(&AdminRequestKind::QuotaUserList),
            "quota.user_list"
        );
        let p = PrincipalId::default();
        assert_eq!(
            topic_suffix(&AdminRequestKind::QuotaGet { principal: p }),
            "quota.get"
        );
    }

    #[test]
    fn request_topic_uses_admin_prefix() {
        let req = AdminRequestKind::AgentList;
        assert_eq!(request_topic(&req), "astrid.v1.admin.agent.list");
        assert_eq!(response_topic(&req), "astrid.v1.admin.response.agent.list");
    }

    #[test]
    fn invite_topic_suffixes() {
        assert_eq!(
            topic_suffix(&AdminRequestKind::InviteIssue {
                group: "agent".into(),
                expires_secs: Some(3600),
                max_uses: 1,
                metadata: None,
            }),
            "invite.issue"
        );
        assert_eq!(
            topic_suffix(&AdminRequestKind::InviteRedeem {
                token: "x".into(),
                public_key: String::new(),
                display_name: None,
            }),
            "invite.redeem"
        );
        assert_eq!(topic_suffix(&AdminRequestKind::InviteList), "invite.list");
    }

    #[test]
    fn into_result_lifts_error_variant() {
        let err = AdminResponseBody::Error("permission denied".into());
        let res = into_result(err);
        assert!(res.is_err());
        let msg = res.unwrap_err().to_string();
        assert!(msg.contains("permission denied"), "got: {msg}");
    }

    #[test]
    fn into_result_passes_through_success() {
        let ok = AdminResponseBody::AgentList(vec![]);
        let res = into_result(ok);
        assert!(matches!(res, Ok(AdminResponseBody::AgentList(_))));
    }
}
