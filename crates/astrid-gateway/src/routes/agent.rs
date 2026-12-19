//! `POST /api/agent/prompt` — invoke the agent and stream the response.
//!
//! Submits a user prompt to the runtime and returns a Server-Sent
//! Events stream of the agent's incremental + final output. The
//! gateway publishes directly onto the in-process kernel event bus
//! (the same bus the SSE handler subscribes from) — no socket
//! round-trip via the CLI proxy. That dodges any proxy back-pressure
//! and gives the dashboard the lowest-latency path to the agent.
//!
//! ## Topic wiring
//!
//! * Outbound (published): `user.v1.prompt` with `IpcPayload::UserInput
//!   { text, session_id, context }`. Subscribed by
//!   `astrid-capsule-react`, which fans out through the session +
//!   identity + LLM router capsules and produces:
//! * Inbound (subscribed):
//!   * `agent.v1.stream.delta` — incremental token chunks while the
//!     LLM is generating.
//!   * `agent.v1.response` — final, complete reply (also fires once
//!     for non-streaming providers).
//!   * `agent.v1.session_changed` — session metadata updates the
//!     dashboard may want to render.
//!   * `astrid.v1.elicit.*` — agent requests for follow-up user
//!     input. Dashboard rendering is out of scope here; we forward
//!     the events so a client that knows the elicit contract can
//!     respond out-of-band. The client sends the answer back via
//!     `POST /api/agent/elicit-response` (see [`post_elicit_response`]),
//!     which publishes the reply onto the per-request topic the host
//!     waiter is blocked on; the agent's continuation then streams
//!     back over this still-open prompt SSE connection.
//!
//! ## Filtering
//!
//! Each SSE subscription opens a principal-scoped routed receiver via
//! [`astrid_events::EventBus::subscribe_topic_routed_scoped`]; per-(topic,
//! principal) DRR fairness and publish-side byte-budget eviction are enforced
//! by the bus's routing demux. The `session_id` post-receive filter handles
//! cross-session de-multiplexing within a principal's stream — session is a
//! payload concern, not a routing concern.
//!
//! ## Termination
//!
//! The stream terminates when:
//! * The client disconnects (axum drops the stream).
//! * An `agent.v1.response` event arrives — we emit it and close.
//! * A 5 minute upper bound elapses (sentinel — the dashboard can
//!   re-POST to continue).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use astrid_core::PrincipalUid;
use astrid_core::kernel_api::AgentLoopReadiness;
use astrid_events::AstridEvent;
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use astrid_types::ipc::IpcPayload as TypesIpcPayload;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::response::Sse;
use axum::response::sse::{Event, KeepAlive, KeepAliveStream};
use futures::Stream;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::CallerContext;
use crate::error::{ErrorBody, GatewayError, GatewayResult};
use crate::routes::principals::caller_from;
use crate::state::GatewayState;

/// Default per-prompt stream timeout. Long enough to cover most
/// model latencies + tool loops, short enough that an orphaned
/// stream doesn't tie up state forever.
const STREAM_TIMEOUT: Duration = Duration::from_mins(5);

/// Inbound body for `POST /api/agent/prompt`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PromptRequest {
    /// User prompt text. Routed through the kernel exactly the same
    /// way the CLI's `astrid` chat prompt is.
    pub text: String,
    /// Conversation continuity. Multiple prompts with the same
    /// `session_id` share the same agent history. Optional — if
    /// omitted the gateway mints a fresh UUID and echoes it in the
    /// initial `ready` SSE event.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Extra structured context the receiver may understand
    /// (matches `IpcPayload::UserInput.context`). Opaque to the
    /// gateway.
    #[serde(default)]
    pub context: Option<serde_json::Value>,
}

/// Inbound body for `POST /api/agent/elicit-response`.
///
/// Answers an in-flight `elicit` event the prompt stream forwarded. The
/// `request_id` is the one carried verbatim on the `elicit` SSE event.
///
/// `value` and `values` are **mutually exclusive**: a scalar answer
/// (`Text`/`Secret`/`Select`), an array answer (`Array`), or — with neither —
/// the cancel sentinel (matching the host's `value.is_none() &&
/// values.is_none()` contract). Supplying both is rejected with `400`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ElicitResponseRequest {
    /// Correlates with the `request_id` from the forwarded `elicit` event.
    /// Serialized as a UUID string; `utoipa` has no native `Uuid` schema
    /// without its `uuid` feature, so we describe it as a formatted string.
    #[schema(value_type = String, format = "uuid", example = "550e8400-e29b-41d4-a716-446655440000")]
    pub request_id: Uuid,
    /// Scalar answer for `Text` / `Secret` / `Select` fields. `None` (with
    /// `values` also `None`) signals the user cancelled.
    #[serde(default)]
    pub value: Option<String>,
    /// Collected items for an `Array` field.
    #[serde(default)]
    pub values: Option<Vec<String>>,
}

/// Inbound body for `POST /api/agent/approval-response`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ApprovalResponseRequest {
    /// Correlates with the `request_id` from a forwarded `approval` SSE event.
    pub request_id: String,
    /// One of `approve`, `approve_session`, `approve_always`, or `deny`.
    pub decision: String,
    /// Optional human-readable reason for the decision.
    #[serde(default)]
    pub reason: Option<String>,
}

impl ElicitResponseRequest {
    /// Reject the ambiguous body where both a scalar `value` and an array
    /// `values` are supplied. The elicit contract treats them as mutually
    /// exclusive; allowing both would let the host silently honour one side and
    /// drop the other depending on the original request kind, masking a client
    /// bug. The cancel sentinel (both `None`) and either single-sided answer are
    /// valid.
    fn validate(&self) -> Result<(), &'static str> {
        if self.value.is_some() && self.values.is_some() {
            return Err(
                "`value` and `values` are mutually exclusive; supply at most one (omit both to cancel)",
            );
        }
        Ok(())
    }
}

impl ApprovalResponseRequest {
    /// Reject malformed decisions before publishing onto the approval reply topic.
    fn validate(&self) -> Result<(), &'static str> {
        if self.request_id.trim().is_empty() {
            return Err("`request_id` must not be empty");
        }
        match self.decision.as_str() {
            "approve" | "approve_session" | "approve_always" | "deny" => Ok(()),
            _ => Err("`decision` must be one of approve, approve_session, approve_always, or deny"),
        }
    }
}

/// Initial SSE event sent immediately after a successful prompt
/// dispatch. Lets the client correlate later events without parsing
/// payload bodies.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PromptReady {
    /// Session id the prompt was published with (the one the client
    /// sent, or a freshly minted UUID).
    pub session_id: String,
    /// Principal the prompt was attributed to — useful for
    /// dashboards displaying multi-agent conversations.
    pub principal: String,
}

/// `POST /api/agent/prompt` — submit a prompt, stream the response.
///
/// Returns a Server-Sent Events stream. Event types:
///
/// * `ready` — initial event, payload = [`PromptReady`].
/// * `delta` — incremental token chunk (one per LLM-emitted chunk).
///   Payload mirrors `agent.v1.stream.delta`'s body.
/// * `response` — final response. Payload mirrors `agent.v1.response`.
///   The stream **closes** after this event lands.
/// * `session_changed` — session metadata mutation
///   (`agent.v1.session_changed`).
/// * `elicit` — the agent is asking the user for follow-up input.
///   Forwarded verbatim from `astrid.v1.elicit.*`.
/// * `keep-alive` — 15-second heartbeat so reverse proxies don't
///   half-close the connection on idle.
///
/// On error the response is a normal JSON `ErrorBody` (not SSE),
/// status 401/403/500.
#[utoipa::path(
    post,
    path = "/api/agent/prompt",
    tag = "agent",
    request_body = PromptRequest,
    responses(
        (status = 200, description = "Server-Sent Events stream of agent output. `event: ready` first, then `event: delta` chunks and/or `event: response` for the final reply. Stream closes on `response` or client disconnect.", content_type = "text/event-stream"),
        (status = 401, body = ErrorBody, description = "Missing / invalid bearer."),
        (status = 404, body = ErrorBody, description = "No matching hosted waiter accepted the answer."),
        (status = 500, body = ErrorBody, description = "Gateway not wired to a live event bus."),
    )
)]
pub async fn post_prompt(
    State(state): State<Arc<GatewayState>>,
    req: Request<axum::body::Body>,
) -> GatewayResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let caller = caller_from(&req)?.clone();

    let Some(bus) = state.event_bus.clone() else {
        return Err(GatewayError::Internal(anyhow::anyhow!(
            "gateway is not wired to a live event bus; agent invocation unavailable"
        )));
    };

    let body: PromptRequest = crate::routes::principals::read_json_body(req).await?;
    let session_id = body
        .session_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    // Fail fast on an unconfigured agent loop. A daemon whose loaded capsule
    // set has no prompt subscriber / response publisher (or an unsatisfied
    // required import) would otherwise emit `ready`, wait out the 5-minute
    // timeout, and close empty — the client gets no signal. So when the loop
    // is definitively NOT ready, return a single `error` SSE event and close
    // immediately.
    //
    // Readiness is read from the in-process probe the daemon wired in: it
    // reflects live daemon health and needs no per-principal capability, so the
    // fail-fast fires for EVERY authenticated prompt caller (single- and
    // multi-tenant alike), not only `capsule:list` holders. Fail OPEN: when no
    // probe is wired (standalone test build) we proceed exactly as before,
    // never blocking a legitimately-configured prompt.
    if let Some(probe) = &state.readiness_probe {
        let report = probe.probe().await;
        if !report.ready {
            return Ok(unready_stream(&report));
        }
    }

    // Subscribe FIRST, then publish. Reverse order would race a fast
    // model response — the first delta could land before subscribe
    // returns and we'd miss it. Routed subscription so each SSE
    // stream gets its own per-(topic, principal) DRR queue inside
    // the bus, replacing the broadcast-channel back-pressure that
    // collapsed the 100-principal fan-in (#813 Layer 4).
    //
    // Per-connection routing isolation is provided by the bus, not by
    // this UUID: `subscribe_topic_routed` stamps every subscribe call
    // with a fresh `subscription_rep` (monotonic allocator), so the
    // resulting `RouteKey` is distinct per call even when the
    // `capsule_uuid` argument is shared. Each connection therefore drains
    // its own principal-scoped routed queue and forwards only events that
    // also match its session_id where the payload carries one, regardless of
    // what UUID is passed
    // here. A per-connection `Uuid::new_v4()` only relabels this
    // connection's routes; the audit-firehose route (`events.rs`) shares
    // the single `state.gateway_route_uuid` and is just as isolated.
    let conn_route_uuid = Uuid::new_v4();
    let subscribe = |topic: &'static str| {
        bus.subscribe_topic_routed_scoped(
            conn_route_uuid,
            topic,
            "gateway",
            "gateway::agent_sse",
            Some(Some(caller.principal.to_string())),
        )
    };
    let mut response_rx = subscribe("agent.v1.response");
    let mut delta_rx = subscribe("agent.v1.stream.delta");
    let mut session_rx = subscribe("agent.v1.session_changed");
    let mut elicit_rx = subscribe("astrid.v1.elicit");

    let payload = TypesIpcPayload::UserInput {
        text: body.text,
        session_id: session_id.clone(),
        context: body.context,
    };
    let msg = caller.stamp_ipc(IpcMessage::new(Topic::user_prompt(), payload, Uuid::nil()));
    bus.publish(AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("gateway::agent.prompt"),
        message: msg,
    });

    let principal_str = caller.principal.to_string();
    let principal_uid = caller.principal_uid;
    let session_id_for_stream = session_id.clone();

    let stream = async_stream::stream! {
        // Initial ready event — gives clients the session_id back
        // without having to peek into the first payload.
        let ready = PromptReady {
            session_id: session_id_for_stream.clone(),
            principal: principal_str.clone(),
        };
        yield Ok::<Event, Infallible>(
            Event::default()
                .event("ready")
                .data(serde_json::to_string(&ready).unwrap_or_default())
        );

        let deadline = tokio::time::Instant::now()
            .checked_add(STREAM_TIMEOUT)
            .unwrap_or_else(tokio::time::Instant::now);

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }

            tokio::select! {
                // Bias toward `response` so the final reply ends the
                // stream promptly even if delta events are still
                // buffered.
                biased;
                () = tokio::time::sleep(remaining) => break,
                event = response_rx.recv(None) => {
                    let Some(event) = event else { break };
                    if let Some(ev) = forward_event(&event, &principal_str, &session_id_for_stream, "response") {
                        yield Ok(ev);
                        // `agent.v1.response` is terminal — but only for
                        // OUR session. Close once we've forwarded our own
                        // response; a different session's response (now
                        // visible because each connection fans in every
                        // response) must NOT close this stream, or the
                        // connection that consumed someone else's reply
                        // would close empty and the real target would
                        // never be served.
                        break;
                    }
                }
                event = delta_rx.recv(None) => {
                    let Some(event) = event else { break };
                    if let Some(ev) = forward_event(&event, &principal_str, &session_id_for_stream, "delta") {
                        yield Ok(ev);
                    }
                }
                event = session_rx.recv(None) => {
                    let Some(event) = event else { break };
                    if let Some(ev) = forward_event(&event, &principal_str, &session_id_for_stream, "session_changed") {
                        yield Ok(ev);
                    }
                }
                event = elicit_rx.recv(None) => {
                    let Some(event) = event else { break };
                    if let Some(ev) = forward_elicit_request(&event, &principal_str, principal_uid) {
                        yield Ok(ev);
                    }
                }
            }
        }
    };

    Ok(sse_with_keepalive(stream.boxed()))
}

/// `GET /api/agent/requests` — stream pending approval, grant, and elicit requests.
///
/// This is the standalone control-plane companion to `POST /api/agent/prompt`'s
/// in-band elicit forwarding. Lifecycle hooks and other non-prompt capsule work
/// can request human input without an agent prompt SSE connection being open, so
/// clients need one authenticated request stream. Approval and grant prompts
/// must match both the caller's verified principal and the opaque owner derived
/// from that exact bearer session. Grant-on-use requests are also forwarded
/// only when kernel-originated (`source_id == nil`) so a capsule cannot spoof a
/// grant prompt into a user's stream.
#[utoipa::path(
    get,
    path = "/api/agent/requests",
    tag = "agent",
    responses(
        (status = 200, description = "Server-Sent Events stream of pending `approval` and `elicit` requests scoped to the authenticated principal. Starts with `event: ready`.", content_type = "text/event-stream"),
        (status = 401, body = ErrorBody, description = "Missing / invalid bearer."),
        (status = 500, body = ErrorBody, description = "Gateway not wired to a live event bus."),
    )
)]
pub async fn get_requests(
    State(state): State<Arc<GatewayState>>,
    req: Request<axum::body::Body>,
) -> GatewayResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let caller = caller_from(&req)?.clone();

    let Some(bus) = state.event_bus.clone() else {
        return Err(GatewayError::Internal(anyhow::anyhow!(
            "gateway is not wired to a live event bus; agent request stream unavailable"
        )));
    };

    let conn_route_uuid = Uuid::new_v4();
    let principal = caller.principal.to_string();
    let request_owner = caller.request_owner;
    let principal_uid = caller.principal_uid;
    let mut approval_rx = bus.subscribe_topic_routed_for_request_owner(
        conn_route_uuid,
        "astrid.v1.approval",
        "gateway",
        "gateway::agent_requests",
        principal.clone(),
        request_owner,
    );
    let mut elicit_rx = bus.subscribe_topic_routed_scoped(
        conn_route_uuid,
        "astrid.v1.elicit",
        "gateway",
        "gateway::agent_requests",
        Some(Some(principal.clone())),
    );

    let stream = async_stream::stream! {
        yield Ok::<Event, Infallible>(
            Event::default()
                .event("ready")
                .data(serde_json::json!({ "principal": principal }).to_string())
        );

        loop {
            tokio::select! {
                event = approval_rx.recv(None) => {
                    let Some(event) = event else { break };
                    if let Some(ev) = forward_control_request(
                        &event,
                        &caller,
                        "approval",
                    ) {
                        yield Ok(ev);
                    }
                }
                event = elicit_rx.recv(None) => {
                    let Some(event) = event else { break };
                    if let Some(ev) = forward_elicit_request(&event, &principal, principal_uid) {
                        yield Ok(ev);
                    }
                }
            }
        }
    };

    Ok(sse_with_keepalive(stream.boxed()))
}

/// `POST /api/agent/elicit-response` — answer an in-flight `elicit`.
///
/// Deliver the answer to the matching hosted waiter and return
/// `202 Accepted`. A standalone gateway uses the standalone reply topic.
/// The agent's
/// continuation (deltas + final `response`) streams back over the still-open
/// `POST /api/agent/prompt` SSE connection — NOT this request.
///
/// The gateway stamps the reply with the authenticated principal, request owner,
/// gateway origin and any authenticated device identity. The host waiter
/// enforces same-principal: a reply whose principal differs from the one the
/// elicit is being collected for is rejected, so a caller who merely observed
/// another principal's forwarded `request_id` cannot answer or cancel it.
#[utoipa::path(
    post,
    path = "/api/agent/elicit-response",
    tag = "agent",
    request_body = ElicitResponseRequest,
    responses(
        (status = 202, description = "Answer accepted by the runtime. The agent's continuation streams over the open prompt SSE connection."),
        (status = 400, body = ErrorBody, description = "Ambiguous body: `value` and `values` are mutually exclusive."),
        (status = 401, body = ErrorBody, description = "Missing / invalid bearer."),
        (status = 500, body = ErrorBody, description = "Gateway not wired to a live event bus."),
    )
)]
pub async fn post_elicit_response(
    State(state): State<Arc<GatewayState>>,
    req: Request<axum::body::Body>,
) -> GatewayResult<impl IntoResponse> {
    let caller = caller_from(&req)?.clone();
    if state.principal_directory.is_some() && caller.principal_uid.is_none() {
        return Err(GatewayError::Unauthorized);
    }

    let Some(bus) = state.event_bus.clone() else {
        return Err(GatewayError::Internal(anyhow::anyhow!(
            "gateway is not wired to a live event bus; agent invocation unavailable"
        )));
    };

    let body: ElicitResponseRequest = crate::routes::principals::read_json_body(req).await?;
    body.validate()
        .map_err(|m| GatewayError::BadRequest(m.to_string()))?;

    let request_id = body.request_id;
    let event = elicit_reply_event(&caller, body);
    if bus.has_hosted_elicitation() {
        let owner = caller.principal_uid.ok_or(GatewayError::Unauthorized)?;
        let credential = caller.clone();
        let state = Arc::downgrade(&state);
        let authority = astrid_events::HostedElicitAuthority::gateway(
            request_id,
            caller.principal.clone(),
            owner,
            caller.device_stamp(),
            caller.expires_at_epoch,
            move |operation| {
                if let Some(state) = state.upgrade() {
                    let _ = credential.release_response(&state, None, operation);
                }
            },
        );
        bus.deliver_hosted_elicit(event, &authority)
            .map_err(|error| match error {
                astrid_events::HostedElicitRejection::Unauthorized => GatewayError::Unauthorized,
                astrid_events::HostedElicitRejection::Unavailable => GatewayError::NotFound,
            })?;
    } else if state.principal_directory.is_none() {
        bus.publish(event);
    } else {
        return Err(GatewayError::Internal(anyhow::anyhow!(
            "hosted elicitation handoff unavailable"
        )));
    }

    Ok(StatusCode::ACCEPTED)
}

/// `POST /api/agent/approval-response` — answer an in-flight approval or grant request.
///
/// Fire-and-forget: the gateway publishes the decision onto
/// `astrid.v1.approval.response.{request_id}` and stamps it with the caller's
/// verified principal plus the opaque owner derived from the verified bearer.
/// Capsule host waiters require both values to match. Grant-on-use captures the
/// target from the kernel-origin request, so a response cannot select another
/// principal, request connection, or capsule.
#[utoipa::path(
    post,
    path = "/api/agent/approval-response",
    tag = "agent",
    request_body = ApprovalResponseRequest,
    responses(
        (status = 202, description = "Approval decision accepted and published onto the approval reply topic."),
        (status = 400, body = ErrorBody, description = "Malformed request id or unsupported decision."),
        (status = 401, body = ErrorBody, description = "Missing / invalid bearer."),
        (status = 500, body = ErrorBody, description = "Gateway not wired to a live event bus."),
    )
)]
pub async fn post_approval_response(
    State(state): State<Arc<GatewayState>>,
    req: Request<axum::body::Body>,
) -> GatewayResult<impl IntoResponse> {
    let caller = caller_from(&req)?.clone();

    let Some(bus) = state.event_bus.clone() else {
        return Err(GatewayError::Internal(anyhow::anyhow!(
            "gateway is not wired to a live event bus; agent approval unavailable"
        )));
    };

    let body: ApprovalResponseRequest = crate::routes::principals::read_json_body(req).await?;
    body.validate()
        .map_err(|m| GatewayError::BadRequest(m.to_string()))?;

    publish_approval_response(&bus, &caller, body, &state);

    Ok(StatusCode::ACCEPTED)
}

/// Build the reply from the authenticated caller, independently of its delivery lane.
fn elicit_reply_event(caller: &CallerContext, body: ElicitResponseRequest) -> AstridEvent {
    let payload = IpcPayload::ElicitResponse {
        request_id: body.request_id,
        value: body.value,
        values: body.values,
    };
    let msg = caller.stamp_ipc(IpcMessage::new(
        Topic::elicit_response(body.request_id),
        payload,
        Uuid::nil(),
    ));
    AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new(
            astrid_events::ipc::GATEWAY_ELICIT_REPLY_SOURCE,
        ),
        message: msg,
    }
}

fn publish_approval_response(
    bus: &astrid_events::EventBus,
    caller: &CallerContext,
    body: ApprovalResponseRequest,
    state: &Arc<GatewayState>,
) {
    let request_id = body.request_id;
    let payload = IpcPayload::ApprovalResponse {
        request_id: request_id.clone(),
        decision: body.decision,
        reason: body.reason,
    };
    let (msg, authority) = caller.stamp_grant_reply(
        state,
        IpcMessage::new(Topic::approval_response(&request_id), payload, Uuid::nil()),
    );
    bus.publish(AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("gateway::agent.approval_response")
            .with_gateway_grant_reply(&msg, authority),
        message: msg,
    });
}

/// Wrap a boxed SSE stream with the standard 15s keep-alive heartbeat.
/// Both the happy path and the fail-fast path go through here so they
/// return the same concrete `Sse` type (the handler's `impl Stream`).
fn sse_with_keepalive(
    stream: futures::stream::BoxStream<'static, Result<Event, Infallible>>,
) -> Sse<KeepAliveStream<futures::stream::BoxStream<'static, Result<Event, Infallible>>>> {
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

/// Build a one-shot SSE stream that emits a single `error` event naming what
/// the agent loop is missing, then closes — instead of `ready` + a 5-minute
/// wait against a loop that can never reply.
fn unready_stream(
    report: &AgentLoopReadiness,
) -> Sse<KeepAliveStream<futures::stream::BoxStream<'static, Result<Event, Infallible>>>> {
    sse_with_keepalive(unready_event_stream(report))
}

/// The raw one-shot stream behind [`unready_stream`]: a single `error` event,
/// then end-of-stream. Split out (un-wrapped from `Sse`) so a test can drive
/// it directly — `axum::response::Sse` exposes no stream accessor.
fn unready_event_stream(
    report: &AgentLoopReadiness,
) -> futures::stream::BoxStream<'static, Result<Event, Infallible>> {
    let event = Event::default()
        .event("error")
        .data(serde_json::to_string(&unready_payload(report)).unwrap_or_default());
    futures::stream::once(async move { Ok::<Event, Infallible>(event) }).boxed()
}

/// The JSON body of the single `error` SSE event emitted when the agent loop
/// is not ready — names which piece(s) of the loop are missing. Split out as a
/// pure function so the fail-fast content is unit-testable without a live bus.
///
/// Disclosure: `POST /api/agent/prompt` requires only authentication (no
/// `capsule:list`), so this payload is deliberately narrowed — it carries the
/// two boolean gaps and the unsatisfied **WIT interface ids** (`astrid:llm`),
/// but NOT capsule names or the loaded-capsule inventory (those stay behind the
/// `capsule:list`-gated `GET /api/sys/readiness`). WIT interface ids are public
/// contract surface (they live in the published `wit/` mirror and the RFCs),
/// not tenant-specific data, and they only appear here in a globally
/// loop-unconfigured state — so surfacing them to any authenticated caller is
/// an accepted, intentional trade for an actionable error over a silent hang.
fn unready_payload(report: &AgentLoopReadiness) -> serde_json::Value {
    serde_json::json!({
        "error": "agent loop not ready",
        "missing": {
            "prompt_subscriber": report.prompt_subscribers.is_empty(),
            "response_publisher": report.response_publishers.is_empty(),
            "unsatisfied_imports": report
                .unsatisfied_required_imports
                .iter()
                .map(|m| format!("{}:{} ({})", m.namespace, m.interface, m.requirement))
                .collect::<Vec<_>>(),
        }
    })
}

/// Convert an in-bus `AstridEvent::Ipc` into an SSE `Event`, filtering by
/// principal and by `session_id` when the payload carries one. Returns `None`
/// for events that don't match this caller/session (silent drop — the bus is
/// shared across every prompt in flight) or events with non-JSON payloads
/// (defensive).
fn forward_event(
    event: &Arc<AstridEvent>,
    principal_filter: &str,
    session_filter: &str,
    sse_name: &'static str,
) -> Option<Event> {
    let AstridEvent::Ipc { message, .. } = &**event else {
        return None;
    };
    if message.principal.as_deref() != Some(principal_filter) {
        return None;
    }
    let value = match &message.payload {
        IpcPayload::RawJson(v) => v.clone(),
        _ => serde_json::to_value(&message.payload).ok()?,
    };
    // Session filter. The dashboard's prompt-handler reads only its
    // own session's events; everyone else's chunks are dropped here.
    if !session_filter.is_empty()
        && let Some(payload_session) = value.get("session_id").and_then(|v| v.as_str())
        && payload_session != session_filter
    {
        return None;
    }
    let body = serde_json::to_string(&value).ok()?;
    Some(Event::default().event(sse_name).data(body))
}

fn forward_elicit_request(
    event: &AstridEvent,
    principal: &str,
    uid: Option<PrincipalUid>,
) -> Option<Event> {
    let AstridEvent::Ipc { message, .. } = event else {
        return None;
    };
    if message.source_id != Uuid::nil()
        || message.topic != Topic::elicit_request()
        || message.principal.as_deref() != Some(principal)
        || message.transport_principal_uid != uid.map(|uid| *uid.as_bytes())
        || !matches!(message.payload, IpcPayload::ElicitRequest { .. })
    {
        return None;
    }
    let body = serde_json::to_string(&message.payload).ok()?;
    Some(Event::default().event("elicit").data(body))
}

fn forward_control_request(
    event: &Arc<AstridEvent>,
    caller: &CallerContext,
    sse_name: &'static str,
) -> Option<Event> {
    let AstridEvent::Ipc { message, .. } = &**event else {
        return None;
    };
    let principal = caller.principal.as_str();
    let request_owner = caller.request_owner;
    if message.principal.as_deref() != Some(principal) {
        return None;
    }
    let value = match &message.payload {
        IpcPayload::ApprovalRequired {
            request_owner: payload_owner,
            ..
        } => {
            if message.source_id != Uuid::nil()
                || message.principal.as_deref() != Some(principal)
                || message.request_owner != Some(request_owner)
                || payload_owner != &request_owner.to_string()
            {
                return None;
            }
            serde_json::to_value(&message.payload).ok()?
        },
        IpcPayload::GrantRequired {
            request_owner: payload_owner,
            principal: request_principal,
            ..
        } => {
            let offered = message.device_stamp();
            let responder = caller.device_stamp();
            if message.source_id != Uuid::nil()
                || request_principal != principal
                || message.request_owner != Some(request_owner)
                || payload_owner != &request_owner.to_string()
                || !astrid_events::grant_response_authority::matches(
                    message.origin == astrid_events::ipc::MessageOrigin::RemoteGateway,
                    true,
                    caller.principal_uid?.as_bytes(),
                    message.transport_principal_uid.as_ref(),
                    (
                        responder.fingerprint,
                        responder.registration.map(|id| id.as_u128()),
                    ),
                    (
                        offered.fingerprint,
                        offered.registration.map(|id| id.as_u128()),
                    ),
                )
            {
                return None;
            }
            serde_json::to_value(&message.payload).ok()?
        },
        _ => return None,
    };
    let body = serde_json::to_string(&value).ok()?;
    Some(Event::default().event(sse_name).data(body))
}

#[cfg(test)]
mod tests;
