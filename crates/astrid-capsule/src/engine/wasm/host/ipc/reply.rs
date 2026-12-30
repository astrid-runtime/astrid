//! Guest reply authorization and opaque native-hook route propagation.

use super::{ErrorCode, HostState, PublishPath};
use astrid_events::ipc::{HookReplyRoute, RequestOwnerId, ResponseTicket, Topic};

/// Correlated management replies and host delivery receipts have host-only
/// producers even when a guest declares a broad manifest wildcard.
pub(super) fn reserved_guest_reply_topic(topic: &str) -> bool {
    astrid_events::ipc::delivery_failure::is_failure_topic(topic)
        || topic
            .strip_prefix(Topic::KERNEL_RESPONSE_PREFIX)
            .is_some_and(|suffix| suffix.contains('.'))
}

pub(super) fn authorize_response(
    state: &HostState,
    topic: &str,
    principal: &str,
    owner: Option<RequestOwnerId>,
    path: PublishPath,
) -> Result<Option<ResponseTicket>, ErrorCode> {
    if reserved_guest_reply_topic(topic) || topic.starts_with(super::KERNEL_ADMIN_RESPONSE_PREFIX) {
        return Err(ErrorCode::CapabilityDenied);
    }
    if !topic.starts_with(Topic::KERNEL_RESPONSE_PREFIX) {
        return Ok(None);
    }
    // Source UUIDs can recur after reload. The exact invocation must also
    // hold the selected request owner's live runtime-generation ticket.
    let ticket = matches!(path, PublishPath::Caller(_))
        .then(|| state.caller_context.as_ref()?.response_ticket.as_ref())
        .flatten()
        .filter(|ticket| {
            ticket.authorizes(
                &Topic::from_raw(topic),
                principal,
                owner,
                state.capsule_uuid,
                state.runtime_generation,
            )
        })
        .ok_or(ErrorCode::CapabilityDenied)?;
    Ok(Some(ticket.clone()))
}

pub(super) fn forward_hook(
    state: &HostState,
    topic: &str,
    principal: &str,
    owner: Option<RequestOwnerId>,
    path: PublishPath,
) -> Result<Option<Box<HookReplyRoute>>, ErrorCode> {
    let Some(route) = state
        .caller_context
        .as_ref()
        .and_then(|message| message.hook_reply_route.as_ref())
        .filter(|_| matches!(path, PublishPath::Caller(_)))
    else {
        return Ok(None);
    };
    // Ordinary guest publications have no route and allocate no extra Topic.
    let topic = Topic::from_raw(topic);
    if !route.carries_topic(&topic) {
        return Ok(None);
    }
    route
        .forward(
            &topic,
            principal,
            owner,
            state.capsule_uuid,
            state.runtime_generation,
        )
        .map(|route| Some(Box::new(route)))
        .ok_or(ErrorCode::CapabilityDenied)
}
