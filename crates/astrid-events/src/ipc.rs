//! IPC types — re-exported from `astrid-types` with runtime additions.

// Re-export everything from astrid-types::ipc
pub use astrid_types::ipc::*;
// `Topic` lives in `astrid_types::topic`, not `::ipc`, so re-export it here so
// kernel-side consumers can reach it through the familiar `ipc` namespace.
pub use astrid_types::topic::Topic;

pub use crate::rate_limiter::IpcRateLimiter;

#[path = "ipc_ticket.rs"]
mod ticket_binding;

fn observed_ticket(ticket: &ResponseTicket) -> ticket_binding::Ticket<'_> {
    let observed = ticket.identity();
    ticket_binding::Ticket {
        topic: observed.topic.as_str().as_bytes(),
        principal: observed.principal.as_bytes(),
        owner: observed.owner.as_u128(),
        source: observed.source_id.as_u128(),
        generation: observed.generation,
        live: observed.live,
    }
}

fn observed_frame<'a>(
    topic: &'a Topic,
    principal: &'a str,
    owner: Option<RequestOwnerId>,
    source_id: uuid::Uuid,
) -> ticket_binding::Frame<'a> {
    ticket_binding::Frame {
        topic: topic.as_str().as_bytes(),
        principal: principal.as_bytes(),
        owner: owner.map(RequestOwnerId::as_u128),
        source: source_id.as_u128(),
    }
}

/// Check a broker's host-issued reply ticket at guest publication.
/// A new observation is required again when native egress dequeues the frame.
#[must_use]
pub fn ticket_authorizes(
    ticket: &ResponseTicket,
    topic: &Topic,
    principal: &str,
    owner: Option<RequestOwnerId>,
    source_id: uuid::Uuid,
    generation: Option<u64>,
) -> bool {
    ticket_binding::authorizes(
        &observed_ticket(ticket),
        &observed_frame(topic, principal, owner, source_id),
        generation,
    )
}

/// Recheck the producer's host-issued ticket for the actual queued reply frame.
#[must_use]
pub fn ticket_matches_frame(
    ticket: &ResponseTicket,
    topic: &Topic,
    principal: &str,
    owner: Option<RequestOwnerId>,
    source_id: uuid::Uuid,
) -> bool {
    ticket_binding::matches_frame(
        &observed_ticket(ticket),
        &observed_frame(topic, principal, owner, source_id),
    )
}

/// Host event producer for the authenticated HTTP elicitation response endpoint.
pub const GATEWAY_ELICIT_REPLY_SOURCE: &str = "gateway::agent.elicit_response";

/// Host event producer for the authenticated native uplink transport.
pub const NATIVE_UPLINK_SOURCE: &str = "native_local_uplink";
