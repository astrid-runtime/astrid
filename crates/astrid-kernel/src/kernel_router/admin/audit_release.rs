//! Hold the admitted owner's policy through native audit reply publication.

use std::sync::Arc;

use astrid_core::kernel_api::{
    AdminKernelResponse, AdminRequestKind, AdminResponseBody, audit_reply_capability,
};
use astrid_events::ipc::{DeviceStamp, RequestOwnerId, Topic};

use crate::{
    Kernel,
    kernel_router::{AuthorizedRequest, response::response_event},
};

#[path = "audit_release/decision.rs"]
mod decision;

pub(super) fn protects(kind: &AdminRequestKind) -> bool {
    matches!(
        kind,
        AdminRequestKind::AuditStats
            | AdminRequestKind::AuditHealth
            | AdminRequestKind::AuditHeads
            | AdminRequestKind::AuditExport(_)
            | AdminRequestKind::AuditAnchorStatus
    )
}

pub(super) struct Reply<'a> {
    pub(super) topic: Topic,
    pub(super) device: DeviceStamp<'a>,
    pub(super) request_owner: Option<RequestOwnerId>,
    pub(super) required_capability: &'a str,
    pub(super) response: AdminKernelResponse,
}

/// Send the precomputed reply under the policy snapshot that authorized the
/// exact request. If that snapshot is no longer live, send only an error.
pub(super) fn publish(kernel: &Arc<Kernel>, authorization: &AuthorizedRequest, reply: Reply<'_>) {
    let Reply {
        topic,
        device,
        request_owner,
        required_capability,
        response,
    } = reply;
    let caller = &authorization.principal;
    let owner = authorization.expected_uid;
    let Ok(value) = serde_json::to_value(&response) else {
        return;
    };
    if audit_reply_capability(topic.as_str()) == Some(required_capability)
        && decision::publish_bound(owner, value, |uid, value| {
            let event = response_event(
                kernel,
                topic.clone(),
                caller.as_str(),
                device,
                request_owner,
                Some(uid),
                value,
            );
            kernel
                .reply_publisher
                .publish_guarded(&kernel.event_bus, event, || {
                    let administration = kernel.admin_write_lock.try_lock().ok()?;
                    if !Arc::ptr_eq(&authorization.groups, &kernel.groups.load_full()) {
                        return None;
                    }
                    let retirement = kernel.capabilities.try_hold_unfenced_principal(caller)?;
                    let binding = kernel.principal_directory.try_guard_binding(caller, uid)?;
                    let profile = kernel
                        .profile_cache
                        .try_hold_snapshot(caller, &authorization.profile)?;
                    if !authorization.capability_check().has(required_capability) {
                        return None;
                    }
                    let device = if device.fingerprint.is_some() {
                        Some(kernel.native_device_fences.try_hold_unfenced(uid, device)?)
                    } else {
                        None
                    };
                    Some((administration, retirement, binding, profile, device))
                })
                .is_some()
        })
    {
        return;
    }
    let denied = AdminKernelResponse::for_request(
        response.request_id,
        AdminResponseBody::Error("audit response authority is no longer current".into()),
    );
    if let Ok(value) = serde_json::to_value(denied) {
        let _ = kernel.reply_publisher.publish(
            &kernel.event_bus,
            response_event(
                kernel,
                topic,
                caller.as_str(),
                device,
                request_owner,
                owner,
                value,
            ),
        );
    }
}
