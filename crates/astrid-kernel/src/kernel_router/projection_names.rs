//! Projection-name diagnostic request boundary.
//!
//! This method is intentionally transported as a named raw-JSON request rather
//! than extending the public exhaustive [`KernelRequest`] and
//! [`KernelResponse`] enums. The module owns the complete boundary: strict wire
//! decoding, authenticated caller resolution, capability enforcement, audit,
//! and store dispatch.

use std::sync::Arc;

use astrid_audit::{AuditOutcome, AuthorizationProof};
use astrid_events::ipc::{IpcMessage, Topic};
use astrid_events::kernel_api::{
    KernelResponse, PROJECTION_NAME_DIAGNOSTIC_METHOD, ProjectionNamePolicyPreset,
};
use tracing::warn;

use super::caller::MANAGEMENT_CALLER_REQUIRED;
use super::response::publish_response_value;
use super::{
    AdminAuditEntry, admit_management_request, publish_response, record_admin_audit,
    response_topic_for,
};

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
            publish_response(
                kernel,
                response_topic_for(&message.topic),
                message.principal.as_deref().unwrap_or("anonymous"),
                message.device_stamp(),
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
            publish_response(
                kernel,
                response_topic_for(&message.topic),
                message.principal.as_deref().unwrap_or("anonymous"),
                message.device_stamp(),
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
    policy: ProjectionNamePolicyPreset,
) {
    let super::ManagementCaller {
        principal: caller,
        expected_uid,
    } = caller;
    // Retain the immutable owner before the authorization or audit can yield.
    let captured = kernel.principal_directory.bound_uid(&caller, expected_uid);
    let admission_uid = captured.as_ref().ok().copied().or(expected_uid);
    let audit_params = Some(serde_json::json!({ "policy": policy }));
    let response_topic = response_topic_for(&topic);
    let authorization =
        match admit_management_request(kernel, &caller, admission_uid, device, REQUIRED_CAPABILITY)
            .await
        {
            Ok(authorization) => authorization,
            Err(error) => {
                let reason = error.to_string();
                record_admin_audit(
                    kernel,
                    AdminAuditEntry {
                        caller: &caller,
                        method: PROJECTION_NAME_DIAGNOSTIC_METHOD,
                        required_cap: REQUIRED_CAPABILITY,
                        device_key_id: device.fingerprint,
                        target_principal: None,
                        params: audit_params.clone(),
                        authorization: AuthorizationProof::Denied {
                            reason: reason.clone(),
                        },
                        outcome: AuditOutcome::failure(reason.clone()),
                    },
                )
                .await;
                publish_response(
                    kernel,
                    response_topic,
                    caller.as_str(),
                    device,
                    KernelResponse::Error(reason),
                );
                return;
            },
        };

    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: &caller,
            method: PROJECTION_NAME_DIAGNOSTIC_METHOD,
            required_cap: REQUIRED_CAPABILITY,
            device_key_id: device.fingerprint,
            target_principal: None,
            params: audit_params,
            authorization: AuthorizationProof::System {
                reason: format!("policy allow: {caller} holds {REQUIRED_CAPABILITY}"),
            },
            outcome: AuditOutcome::success(),
        },
    )
    .await;

    let pinned_device = astrid_events::ipc::DeviceStamp {
        fingerprint: device.fingerprint,
        registration: authorization
            .device_registration
            .map(Into::into)
            .or(device.registration),
    };

    #[cfg(not(target_family = "wasm"))]
    let response = match (kernel.principal_store.as_ref(), captured) {
        (Some(store), Ok(uid)) => {
            read_bound_report(kernel, store, &caller, uid, pinned_device, policy).await
        },
        (Some(_), Err(error)) => Err(error.to_string()),
        (None, _) => Err("projection-name diagnosis is unavailable on this host".to_owned()),
    };
    #[cfg(target_family = "wasm")]
    let response = {
        let _ = policy;
        Err("projection-name diagnosis is unavailable on this host".to_owned())
    };
    match response {
        Ok(value) => publish_response_value(
            kernel,
            response_topic,
            caller.as_str(),
            pinned_device,
            value,
        ),
        Err(error) => publish_response(
            kernel,
            response_topic,
            caller.as_str(),
            pinned_device,
            KernelResponse::Error(error),
        ),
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
