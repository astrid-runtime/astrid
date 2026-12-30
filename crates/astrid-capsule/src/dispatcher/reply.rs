//! Host-owned selection of the producer for a native MCP reply.

use std::sync::Arc;

use astrid_events::ipc::{IpcMessage, IpcPayload, ResponseTicket, Topic};

use super::InterceptorMatches;

mod hook;

#[derive(Default)]
pub(super) struct SelectedReply {
    pub(super) ticket: Option<ResponseTicket>,
    pub(super) hook: Option<Box<astrid_events::ipc::HookReplyRoute>>,
}

impl SelectedReply {
    pub(super) fn attach(self, message: &mut IpcMessage) {
        message.response_ticket = self.ticket;
        message.hook_reply_route = self.hook;
    }
}

pub(super) fn select_delivery(
    matches: &mut InterceptorMatches,
    message: Option<&IpcMessage>,
) -> Result<SelectedReply, &'static str> {
    if let Some(message) = message
        && let Some(selected) = hook::select(matches, message)?
    {
        return Ok(selected);
    }
    Ok(SelectedReply {
        ticket: select_matches(matches, message)?,
        hook: None,
    })
}

const MCP_REQUEST_TOPICS: &[&str] = &[
    "astrid.v1.request.mcp.tools.list",
    "astrid.v1.request.mcp.tool.call",
    "astrid.v1.request.mcp.approval.respond",
    "astrid.v1.request.mcp.grant.respond",
    "astrid.v1.request.mcp.ingress.respond",
];

/// Select one eligible live broker before dispatch. An explicit broker is
/// scoped to the caller's already-resolved runtime view. Legacy requests
/// remain automatic when exactly one broker handles the topic.
pub(super) fn select_matches(
    matches: &mut InterceptorMatches,
    message: Option<&IpcMessage>,
) -> Result<Option<ResponseTicket>, &'static str> {
    let Some(message) = message else {
        return Ok(None);
    };
    if !MCP_REQUEST_TOPICS.contains(&message.topic.as_str()) {
        return Ok(None);
    }
    if !message.source_id.is_nil() {
        return Err("MCP request source is not host ingress");
    }
    let IpcPayload::RawJson(payload) = &message.payload else {
        return Err("MCP request payload is invalid");
    };
    let requested = match payload.get("broker") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|name| !name.is_empty())
                .ok_or("MCP broker selector is invalid")?,
        ),
    };
    if let Some(requested) = requested {
        matches.retain(|(_, capsule, _, _)| capsule.id().as_str() == requested);
        if matches.is_empty() {
            return Err("requested MCP broker is unavailable for this principal");
        }
    }
    let Some((runtime, capsule, _, _)) = matches.first() else {
        return Ok(None);
    };
    // A runtime can register several matching interceptors for one topic.
    // They share one producer and one generation, so retain the full chain.
    if matches
        .iter()
        .any(|(candidate, _, _, _)| candidate != runtime)
    {
        return Err("multiple MCP brokers match; select one broker");
    }
    let principal = message
        .principal
        .as_ref()
        .ok_or("MCP principal is missing")?;
    let owner = message
        .request_owner
        .ok_or("MCP request owner is missing")?;
    let req_id = payload
        .get("req_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("MCP request ID is missing")?;
    let parsed = uuid::Uuid::parse_str(req_id).map_err(|_| "MCP request ID is invalid")?;
    if parsed.is_nil() || parsed.simple().to_string() != req_id {
        return Err("MCP request ID is invalid");
    }
    let source_id =
        crate::registry::capsule_source_uuid(runtime.key().capsule_id(), runtime.key().artifact());
    Ok(Some(
        capsule
            .delivery_admission_gate()
            .and_then(|gate| {
                gate.response_ticket(
                    Topic::kernel_response(req_id),
                    principal.clone(),
                    owner,
                    source_id,
                    runtime.generation(),
                )
            })
            .ok_or("selected MCP broker runtime is unavailable")?,
    ))
}

pub(super) fn attach_selected_ticket(
    matches: &mut InterceptorMatches,
    message: Option<Arc<IpcMessage>>,
) -> Result<Option<Arc<IpcMessage>>, &'static str> {
    let selected = select_delivery(matches, message.as_deref())?;
    let Some(message) = message else {
        return Ok(None);
    };
    // Ordinary and unhandled events retain their shared payload. Existing
    // authority must still be cleared when selection intentionally drops it.
    if selected.ticket.is_none()
        && selected.hook.is_none()
        && message.response_ticket.is_none()
        && message.hook_reply_route.is_none()
    {
        return Ok(Some(message));
    }
    let mut message = message.as_ref().clone();
    selected.attach(&mut message);
    Ok(Some(Arc::new(message)))
}
