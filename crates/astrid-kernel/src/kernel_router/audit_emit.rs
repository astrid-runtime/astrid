//! Admin-request audit persistence and live publication.

use astrid_audit::{AuditAction, AuditOutcome};
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use tracing::warn;

use super::{AdminAuditEntry, MountRequester};

/// Append an `AdminRequest` audit entry for the given outcome.
/// Persists to the on-disk log AND publishes a live event on
/// [`super::AUDIT_TOPIC`]. Failures to persist are logged but do not abort
/// the request — the audit log degrades to "continue + alert" by
/// design. A bus-publish failure is similarly best-effort.
pub(super) async fn record_admin_audit(kernel: &crate::Kernel, entry: AdminAuditEntry<'_>) {
    record_admin_audit_with_mount_requester(kernel, entry, None).await;
}

pub(super) async fn record_admin_audit_with_mount_requester(
    kernel: &crate::Kernel,
    entry: AdminAuditEntry<'_>,
    captured: Option<MountRequester>,
) {
    let AdminAuditEntry {
        caller,
        caller_uid,
        method,
        required_cap,
        device_key_id,
        target_principal,
        params,
        authorization,
        outcome,
    } = entry;
    let action = AuditAction::AdminRequest {
        method: method.to_string(),
        required_capability: required_cap.to_string(),
        target_principal: target_principal.clone(),
        params: params.clone(),
        device_key_id: device_key_id.map(str::to_owned),
    };
    let (durable_attribution, live_uid) = super::caller_uid::mount_audit_attribution(
        captured.map(|requester| requester.0),
        caller_uid,
    );
    let appended = match durable_attribution {
        Some(uid) => {
            kernel
                .audit_log
                .append_with_pinned_attribution(
                    kernel.session_id.clone(),
                    caller.clone(),
                    uid,
                    action,
                    authorization,
                    outcome.clone(),
                )
                .await
        },
        None => {
            kernel
                .audit_log
                .append_with_principal(
                    kernel.session_id.clone(),
                    caller.clone(),
                    action,
                    authorization,
                    outcome.clone(),
                )
                .await
        },
    };
    if let Err(e) = appended {
        warn!(
            security_event = true,
            principal = %caller,
            method = method,
            error = %e,
            "Failed to persist admin-request audit entry — continuing"
        );
    }

    // Live broadcast. Subscribers filter at the consumer end (the
    // `principal` field is what the gateway's SSE handler uses).
    // The payload is intentionally a flat JSON shape so SSE
    // consumers don't have to reify the kernel-side enum types.
    let event = serde_json::json!({
        "ts_epoch": astrid_runtime::clock::now_epoch_secs(),
        "method": method,
        "required_capability": required_cap,
        "principal": caller.to_string(),
        "device_key_id": device_key_id,
        "target_principal": target_principal.as_ref().map(ToString::to_string),
        "params": params,
        "outcome": match &outcome {
            AuditOutcome::Success { .. } => "success",
            AuditOutcome::Failure { .. } => "failure",
        },
    });
    let msg = IpcMessage::new(
        Topic::audit_entry(),
        IpcPayload::RawJson(event),
        uuid::Uuid::nil(),
    )
    .with_principal(caller.to_string());
    let _ = kernel.audit_publisher.publish(
        &kernel.event_bus,
        astrid_events::AstridEvent::Ipc {
            metadata: astrid_events::EventMetadata::new("kernel_router::audit")
                .with_audit_principal_uid(live_uid),
            message: msg,
        },
    );
}

#[cfg(test)]
mod tests;
