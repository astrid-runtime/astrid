//! Trusted routing of capsule grant acknowledgements.

use crate::ipc::{IpcMessage, IpcPayload, RequestOwnerId};

#[path = "grant_result/selection.rs"]
mod selection;

pub(crate) use selection::{ResultOrigin, accepts_native, deliver_native};

/// Whether the message claims the reserved grant-result type or topic family.
#[must_use]
pub fn is_reserved(message: &IpcMessage) -> bool {
    selection::reserves_result(
        message.topic.grant_result_request_id().is_some(),
        matches!(message.payload, IpcPayload::GrantResult { .. }),
    )
}

/// Match the kernel-produced typed result and the exact socket or turn owner.
#[must_use]
pub fn matches_recipient(message: &IpcMessage, owner: RequestOwnerId) -> bool {
    let IpcPayload::GrantResult {
        request_id,
        request_owner,
        principal,
        ..
    } = &message.payload
    else {
        return false;
    };
    selection::owner_matches(
        message.source_id.as_u128(),
        message.request_owner.map(RequestOwnerId::as_u128),
        owner.as_u128(),
        (request_owner.as_bytes(), owner.to_string().as_bytes()),
        (
            message.topic.grant_result_request_id().map(str::as_bytes),
            request_id.as_bytes(),
        ),
        (
            message.principal.as_deref().map(str::as_bytes),
            principal.as_bytes(),
        ),
    )
}
