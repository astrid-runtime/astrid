//! Projection-name diagnostic request boundary.
//!
//! This method is intentionally transported as a named raw-JSON request rather
//! than extending the public exhaustive [`KernelRequest`] and
//! [`KernelResponse`] enums. The module owns the complete boundary: strict wire
//! decoding, authenticated caller resolution, capability enforcement, audit,
//! and store dispatch.

use std::sync::Arc;

use astrid_audit::{AuditOutcome, AuthorizationProof};
use astrid_events::ipc::{DeviceStamp, IpcMessage, RequestOwnerId, Topic};
use astrid_events::kernel_api::{
    KernelResponse, PROJECTION_NAME_DIAGNOSTIC_METHOD, ProjectionNamePolicyPreset,
};
use tracing::warn;

use super::caller::MANAGEMENT_CALLER_REQUIRED;
use super::response::response_event;
use super::{AdminAuditEntry, admit_management_request, record_admin_audit, response_topic_for};

const REQUIRED_CAPABILITY: &str = "system:status";

#[derive(serde::Deserialize)]
struct WireRequest {
    method: String,
    params: WireParams,
}

#[derive(serde::Deserialize)]
struct WireParams {
    policy: ProjectionNamePolicyPreset,
}

/// Handle the projection diagnostic when `value` names its additive method.
///
/// Returns `false` without side effects for every other method so the parent
/// router can continue with the stable `KernelRequest` decoder.
pub(super) async fn try_handle(
    kernel: &Arc<crate::Kernel>,
    message: &IpcMessage,
    value: &serde_json::Value,
) -> bool {
    if value.get("method").and_then(serde_json::Value::as_str)
        != Some(PROJECTION_NAME_DIAGNOSTIC_METHOD)
    {
        return false;
    }

    let request = match serde_json::from_value::<WireRequest>(value.clone()) {
        Ok(request) if request.method == PROJECTION_NAME_DIAGNOSTIC_METHOD => request,
        Ok(_) | Err(_) => {
            publish_notice(
                kernel,
                response_topic_for(&message.topic),
                message.principal.as_deref().unwrap_or("anonymous"),
                message.device_stamp(),
                message.request_owner,
                KernelResponse::Error("invalid projection-name diagnostic request".to_owned()),
            );
            return true;
        },
    };
    let caller = match super::resolve_management_caller(message) {
        Ok(caller) => caller,
        Err(error) => {
            warn!(
                security_event = true,
                topic = %message.topic,
                reason = error.reason(),
                "Rejected projection-name diagnostic without a valid principal"
            );
            publish_notice(
                kernel,
                response_topic_for(&message.topic),
                message.principal.as_deref().unwrap_or("anonymous"),
                message.device_stamp(),
                message.request_owner,
                KernelResponse::Error(MANAGEMENT_CALLER_REQUIRED.to_string()),
            );
            return true;
        },
    };

    handle(
        kernel,
        message.topic.clone(),
        caller,
        message.device_stamp(),
        message.request_owner,
        request.params.policy,
    )
    .await;
    true
}

async fn handle(
    kernel: &Arc<crate::Kernel>,
    topic: Topic,
    caller: super::ManagementCaller,
    device: astrid_events::ipc::DeviceStamp<'_>,
    request_owner: Option<RequestOwnerId>,
    policy: ProjectionNamePolicyPreset,
) {
    let super::ManagementCaller {
        principal: caller,
        expected_uid,
    } = caller;
    // Retain the immutable owner before the authorization or audit can yield.
    let captured = kernel.principal_directory.bound_uid(&caller, expected_uid);
    let admission_uid = captured.as_ref().ok().copied().or(expected_uid);
    let response_topic = response_topic_for(&topic);
    let authorization =
        admit_management_request(kernel, &caller, admission_uid, device, REQUIRED_CAPABILITY)
            .await
            .map_err(|error| error.to_string());
    let (proof, outcome) = match &authorization {
        Ok(_) => (
            AuthorizationProof::System {
                reason: format!("policy allow: {caller} holds {REQUIRED_CAPABILITY}"),
            },
            AuditOutcome::success(),
        ),
        Err(reason) => (
            AuthorizationProof::Denied {
                reason: reason.clone(),
            },
            AuditOutcome::failure(reason.clone()),
        ),
    };
    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: &caller,
            method: PROJECTION_NAME_DIAGNOSTIC_METHOD,
            required_cap: REQUIRED_CAPABILITY,
            device_key_id: device.fingerprint,
            target_principal: None,
            params: Some(serde_json::json!({ "policy": policy })),
            authorization: proof,
            outcome,
        },
    )
    .await;
    let authorization = match authorization {
        Ok(authorization) => authorization,
        Err(reason) => {
            publish_notice(
                kernel,
                response_topic,
                caller.as_str(),
                device,
                request_owner,
                KernelResponse::Error(reason),
            );
            return;
        },
    };

    let pinned_device = astrid_events::ipc::DeviceStamp {
        fingerprint: device.fingerprint,
        registration: authorization
            .device_registration
            .map(Into::into)
            .or(device.registration),
    };

    #[cfg(not(target_family = "wasm"))]
    if let (Some(store), Ok(uid)) = (kernel.principal_store.as_ref(), &captured) {
        let reply = read_bound_report(kernel, store, &caller, *uid, pinned_device, policy).await;
        publish_bound_reply(
            kernel,
            &caller,
            *uid,
            response_topic,
            pinned_device,
            request_owner,
            reply,
        );
        return;
    }

    #[cfg(target_family = "wasm")]
    let _ = policy;
    let error = captured.err().map_or_else(
        || "projection-name diagnosis is unavailable on this host".to_owned(),
        |error| error.to_string(),
    );
    publish_notice(
        kernel,
        response_topic,
        caller.as_str(),
        pinned_device,
        request_owner,
        KernelResponse::Error(error),
    );
}

#[cfg(not(target_family = "wasm"))]
fn publish_bound_reply(
    kernel: &crate::Kernel,
    caller: &astrid_core::principal::PrincipalId,
    uid: astrid_core::identity::PrincipalUid,
    topic: Topic,
    device: DeviceStamp<'_>,
    request_owner: Option<RequestOwnerId>,
    reply: Result<serde_json::Value, String>,
) {
    let reply = match reply {
        Ok(value) => Ok(value),
        Err(error) => serde_json::to_value(KernelResponse::Error(error)),
    };
    let Ok(value) = reply else { return };
    let event = response_event(
        kernel,
        topic.clone(),
        caller.as_str(),
        device,
        request_owner,
        value,
    );
    if kernel
        .event_bus
        .publish_guarded(event, || {
            kernel.principal_directory.try_guard_binding(caller, uid)
        })
        .is_none()
    {
        publish_notice(
            kernel,
            topic,
            caller.as_str(),
            device,
            request_owner,
            KernelResponse::Error("projection diagnostic binding unavailable".to_owned()),
        );
    }
}

fn publish_notice(
    kernel: &crate::Kernel,
    topic: Topic,
    principal: &str,
    device: DeviceStamp<'_>,
    request_owner: Option<RequestOwnerId>,
    response: KernelResponse,
) {
    if let Ok(value) = serde_json::to_value(response) {
        let _ = kernel.event_bus.publish(response_event(
            kernel,
            topic,
            principal,
            device,
            request_owner,
            value,
        ));
    }
}

#[cfg(not(target_family = "wasm"))]
async fn read_bound_report(
    kernel: &crate::Kernel,
    store: &astrid_storage::RuntimePrincipalStore,
    caller: &astrid_core::principal::PrincipalId,
    uid: astrid_core::identity::PrincipalUid,
    device: astrid_events::ipc::DeviceStamp<'_>,
    policy: ProjectionNamePolicyPreset,
) -> Result<serde_json::Value, String> {
    admit_management_request(kernel, caller, Some(uid), device, REQUIRED_CAPABILITY)
        .await
        .map_err(|error| error.to_string())?;
    let response = store
        .projection_name_diagnostic_for_alias(caller.clone(), uid, policy)
        .await
        .map_err(|error| error.to_string())
        .and_then(|report| {
            let report = serde_json::to_value(report).map_err(|error| error.to_string())?;
            serde_json::to_value(KernelResponse::Success(report)).map_err(|error| error.to_string())
        });
    // Bus publication follows this observation. Keep bus observers outside
    // the directory lock, since an observer can call back into the directory.
    admit_management_request(kernel, caller, Some(uid), device, REQUIRED_CAPABILITY)
        .await
        .map_err(|error| error.to_string())?;
    response
}
