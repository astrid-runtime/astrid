//! Host-owned reply routing for authenticated native hooks.

use astrid_events::ipc::{HookReplyRoute, IpcMessage, IpcPayload, MessageOrigin, Topic};

use super::{InterceptorMatches, SelectedReply};

/// Native hook protocol hosts are exact topics, not a wildcard authority.
fn host(topic: &Topic) -> Option<&'static str> {
    match topic.as_str() {
        "astrid.v1.request.mcp.hook.claude" => Some("claude"),
        "astrid.v1.request.mcp.hook.codex" => Some("codex"),
        "astrid.v1.request.mcp.hook.grok" => Some("grok"),
        _ => None,
    }
}

pub(super) fn select(
    matches: &mut InterceptorMatches,
    message: &IpcMessage,
) -> Result<Option<SelectedReply>, &'static str> {
    if let Some(route) = &message.hook_reply_route {
        return select_relay(matches, message, route).map(Some);
    }
    let Some(host) = host(&message.topic) else {
        return Ok(None);
    };
    if message.origin != MessageOrigin::LocalSocket || !message.source_id.is_nil() {
        return Err("hook request is not authenticated native ingress");
    }
    let IpcPayload::RawJson(payload) = &message.payload else {
        return Err("hook request payload is invalid");
    };
    let principal = message
        .principal
        .as_deref()
        .ok_or("hook principal is missing")?;
    if payload
        .get("principal_id")
        .and_then(serde_json::Value::as_str)
        != Some(principal)
        || payload.get("host").and_then(serde_json::Value::as_str) != Some(host)
    {
        return Err("hook request identity does not match native ingress");
    }
    let delivery = payload
        .get("delivery_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        })
        .ok_or("hook delivery ID is invalid")?;
    let topic = Topic::kernel_response(delivery);
    let relay = Topic::from_raw(format!("oracle.v1.hook.response.{delivery}"));
    // Match the existing guest IPC topic byte ceiling, not a new operator knob.
    if relay.len() > 256 {
        return Err("hook delivery topic is too long");
    }
    let ticket = selected_ticket(matches, message, topic)?;
    Ok(Some(SelectedReply {
        ticket: None,
        hook: Some(Box::new(HookReplyRoute::from_host_selection(
            ticket,
            Topic::from_raw(format!("oracle.v1.hook.validated.{host}")),
            relay,
        ))),
    }))
}

fn selected_ticket(
    matches: &InterceptorMatches,
    message: &IpcMessage,
    topic: Topic,
) -> Result<astrid_events::ipc::ResponseTicket, &'static str> {
    let Some((runtime, capsule, _, _)) = matches.first() else {
        return Err("hook responder is unavailable");
    };
    if matches.iter().any(|entry| &entry.0 != runtime) {
        return Err("hook response leg has multiple runtimes");
    }
    let principal = message
        .principal
        .as_ref()
        .ok_or("hook principal is missing")?;
    let owner = message
        .request_owner
        .ok_or("hook request owner is missing")?;
    let source =
        crate::registry::capsule_source_uuid(runtime.key().capsule_id(), runtime.key().artifact());
    capsule
        .delivery_admission_gate()
        .and_then(|gate| {
            gate.response_ticket(
                topic,
                principal.clone(),
                owner,
                source,
                runtime.generation(),
            )
        })
        .ok_or("hook responder runtime is unavailable")
}

fn select_relay(
    matches: &mut InterceptorMatches,
    message: &IpcMessage,
    route: &HookReplyRoute,
) -> Result<SelectedReply, &'static str> {
    if route.awaits_adapter() {
        let ticket = selected_ticket(matches, message, route.response_topic().clone())?;
        let hook = route
            .select_adapter(message, ticket)
            .ok_or("hook adapter route is invalid")?;
        return Ok(SelectedReply {
            ticket: None,
            hook: Some(Box::new(hook)),
        });
    }
    matches.retain(|(runtime, _, _, _)| {
        let source = crate::registry::capsule_source_uuid(
            runtime.key().capsule_id(),
            runtime.key().artifact(),
        );
        route
            .select_broker(message, source, runtime.generation())
            .is_some()
    });
    let Some((runtime, _, _, _)) = matches.first() else {
        return Err("original hook broker runtime is unavailable");
    };
    let source =
        crate::registry::capsule_source_uuid(runtime.key().capsule_id(), runtime.key().artifact());
    let ticket = route
        .select_broker(message, source, runtime.generation())
        .ok_or("hook broker route is invalid")?;
    Ok(SelectedReply {
        ticket: Some(ticket),
        hook: None,
    })
}
