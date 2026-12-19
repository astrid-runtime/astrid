//! Capability authorization of admin requests and the audit rows that
//! record each decision.

use std::sync::Arc;

use astrid_audit::{AuditOutcome, AuthorizationProof};
use astrid_core::principal::PrincipalId;
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};
use tracing::warn;

use super::audit_handlers;
use super::profile_state::{ProfileChanges, ProfileStateTarget};
use crate::kernel_router::{
    AdminAuditEntry, AuthorizedRequest, MountRequester, admit_management_request,
    audit_emit::record_admin_audit_with_mount_requester, record_admin_audit,
};

pub(super) struct AdminAuthorizationContext<'a> {
    pub(super) caller: &'a PrincipalId,
    pub(super) expected_uid: Option<astrid_core::identity::PrincipalUid>,
    pub(super) device: astrid_events::ipc::DeviceStamp<'a>,
    pub(super) method: &'static str,
    pub(super) required_cap: &'static str,
    pub(super) target_principal: Option<&'a PrincipalId>,
    pub(super) audit_params: Option<&'a serde_json::Value>,
}

fn allowed_admin_authorization(context: &AdminAuthorizationContext<'_>) -> AuthorizationProof {
    AuthorizationProof::System {
        reason: format!(
            "policy allow: {} holds {}",
            context.caller, context.required_cap
        ),
    }
}

async fn record_admin_authorization_failure(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
    error: &str,
) {
    warn!(
        security_event = true,
        method = context.method,
        principal = %context.caller,
        required = context.required_cap,
        error,
        "Permission check denied admin request"
    );
    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: context.caller,
            caller_uid: context.expected_uid,
            method: context.method,
            required_cap: context.required_cap,
            device_key_id: context.device.fingerprint,
            target_principal: context.target_principal.cloned(),
            params: context.audit_params.cloned(),
            authorization: AuthorizationProof::Denied {
                reason: error.to_string(),
            },
            outcome: AuditOutcome::failure(error),
        },
    )
    .await;
}

/// Record an authorized request that failed on its input or in its handler.
pub(super) async fn record_admin_request_failure(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
    error: &str,
) {
    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: context.caller,
            caller_uid: context.expected_uid,
            method: context.method,
            required_cap: context.required_cap,
            device_key_id: context.device.fingerprint,
            target_principal: context.target_principal.cloned(),
            params: context.audit_params.cloned(),
            authorization: allowed_admin_authorization(context),
            outcome: AuditOutcome::failure(error),
        },
    )
    .await;
}

enum ProfileCapture {
    Other,
    Enabled(ProfileStateTarget),
    Modify(Box<ProfileStateTarget<ProfileChanges>>),
}

fn capture_profile_operation(
    kernel: &crate::Kernel,
    context: &AdminAuthorizationContext<'_>,
    request: &AdminRequestKind,
) -> Result<ProfileCapture, String> {
    let directory = &kernel.principal_directory;
    let caller = context.caller;
    let expected = context.expected_uid;
    match request {
        AdminRequestKind::AgentEnable { principal }
        | AdminRequestKind::AgentDisable { principal } => {
            let enabled = matches!(request, AdminRequestKind::AgentEnable { .. });
            ProfileStateTarget::capture_for_caller(directory, caller, expected, principal, enabled)
                .map(ProfileCapture::Enabled)
        },
        AdminRequestKind::AgentModify {
            principal,
            add_groups,
            remove_groups,
            add_capsules,
            remove_capsules,
        } => ProfileStateTarget::capture_for_caller(
            directory,
            caller,
            expected,
            principal,
            ProfileChanges {
                add_groups: add_groups.clone(),
                remove_groups: remove_groups.clone(),
                add_capsules: add_capsules.clone(),
                remove_capsules: remove_capsules.clone(),
            },
        )
        .map(Box::new)
        .map(ProfileCapture::Modify),
        _ => Ok(ProfileCapture::Other),
    }
}

fn capture_mount_requester(
    kernel: &crate::Kernel,
    context: &AdminAuthorizationContext<'_>,
    kind: &AdminRequestKind,
) -> Option<MountRequester> {
    super::super::caller_uid::capture_mount(
        matches!(
            kind,
            AdminRequestKind::StorageMountSync { .. } | AdminRequestKind::StorageMountRevoke { .. }
        ),
        context.caller,
        context.expected_uid,
        |caller| kernel.principal_directory.uid_for(caller).ok(),
    )
    .map(MountRequester)
}

pub(super) async fn authorize_admin_request(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
    kind: &AdminRequestKind,
) -> Result<AuthorizedRequest, String> {
    if context.expected_uid.is_none()
        && kernel.event_bus.has_hosted_elicitation()
        && super::audit_release::protects(kind)
    {
        let reason = "audit request has no current principal binding";
        record_admin_authorization_failure(kernel, context, reason).await;
        return Err(reason.into());
    }
    // Capture the requested incarnation before an asynchronous policy check.
    let profile_capture = capture_profile_operation(kernel, context, kind);
    let mount_requester = capture_mount_requester(kernel, context, kind);
    let mut authorization = match admit_management_request(
        kernel,
        context.caller,
        super::super::caller_uid::mount_admission_uid(
            mount_requester.map(|requester| requester.0),
            context.expected_uid,
        ),
        context.device,
        context.required_cap,
    )
    .await
    {
        Ok(authorization) => authorization,
        Err(error) => {
            let error = error.to_string();
            record_admin_authorization_failure(kernel, context, &error).await;
            return Err(error);
        },
    };

    authorization.mount_requester = mount_requester;
    match profile_capture {
        Ok(ProfileCapture::Other) => {},
        Ok(ProfileCapture::Enabled(target)) => authorization.profile_state_target = Some(target),
        Ok(ProfileCapture::Modify(target)) => authorization.profile_modify_target = Some(target),
        Err(error) => {
            record_admin_authorization_failure(kernel, context, &error).await;
            return Err(error);
        },
    }

    if let AdminRequestKind::EnvSet { principal, .. }
    | AdminRequestKind::EnvSetIfAbsent { principal, .. }
    | AdminRequestKind::EnvList { principal, .. }
    | AdminRequestKind::EnvDelete { principal, .. }
    | AdminRequestKind::PairDeviceList { principal }
    | AdminRequestKind::PairDeviceRevoke { principal, .. } = kind
    {
        let expected = if principal == context.caller {
            context.expected_uid
        } else {
            None
        };
        match kernel.principal_directory.bound_uid(principal, expected) {
            Ok(uid) => authorization.effect_target = Some((principal.clone(), uid)),
            Err(error) => {
                let error = format!("resolve authorized effect target: {error}");
                record_admin_authorization_failure(kernel, context, &error).await;
                return Err(error);
            },
        }
    }

    if let AdminRequestKind::PairDeviceRevoke { principal, key_id } = kind {
        match super::pair_device_handlers::capture_revocation(
            kernel,
            &authorization,
            principal,
            key_id,
        )
        .await
        {
            Ok(target) => authorization.device_revocation = Some(target),
            Err(error) => {
                use super::pair_issue_result::PairIssueError;
                let reason = match &error {
                    PairIssueError::Unauthorized(reason)
                    | PairIssueError::BadInput(reason)
                    | PairIssueError::Internal(reason) => reason.clone(),
                };
                record_pair_profile_outcome(kernel, context, Err(&error)).await;
                return Err(reason);
            },
        }
    }

    // Anchoring polls read the audit log itself. Denials above stay audited,
    // and the caller records the request if its handler fails.
    // Quota changes and pairing recheck policy under the administration lock.
    // Their handlers record the outcome after the check and persistence.
    if audit_handlers::omit_success_admin_audit(kind)
        || matches!(
            kind,
            AdminRequestKind::QuotaSet { .. }
                | AdminRequestKind::QuotaAssignUser { .. }
                | AdminRequestKind::PairDeviceIssue { .. }
                | AdminRequestKind::PairDeviceList { .. }
                | AdminRequestKind::PairDeviceRevoke { .. }
        )
    {
        return Ok(authorization);
    }

    record_admin_success(kernel, context, mount_requester).await;
    Ok(authorization)
}

async fn record_admin_success(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
    mount_requester: Option<MountRequester>,
) {
    record_admin_audit_with_mount_requester(
        kernel,
        AdminAuditEntry {
            caller: context.caller,
            caller_uid: context.expected_uid,
            method: context.method,
            required_cap: context.required_cap,
            device_key_id: context.device.fingerprint,
            target_principal: context.target_principal.cloned(),
            params: context.audit_params.cloned(),
            authorization: allowed_admin_authorization(context),
            outcome: AuditOutcome::success(),
        },
        mount_requester,
    )
    .await;
}

/// Publish the terminal outcome after the live policy and profile operation.
pub(super) async fn record_pair_profile_outcome(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
    body: Result<&AdminResponseBody, &super::pair_issue_result::PairIssueError>,
) {
    use super::pair_issue_result::PairIssueError;
    match body {
        Ok(
            AdminResponseBody::PairDeviceListed(_) | AdminResponseBody::PairDeviceRevoked { .. },
        ) => {
            record_admin_success(kernel, context, None).await;
        },
        Ok(AdminResponseBody::PairDeviceActivationCancelled { .. }) => {
            let cancellation = AdminAuthorizationContext {
                method: "admin.auth.pair.activation.cancel",
                ..*context
            };
            record_admin_success(kernel, &cancellation, None).await;
        },
        Err(PairIssueError::Unauthorized(error)) => {
            record_admin_authorization_failure(kernel, context, error).await;
        },
        Ok(AdminResponseBody::Error(error))
        | Err(PairIssueError::BadInput(error) | PairIssueError::Internal(error)) => {
            record_admin_request_failure(kernel, context, error).await;
        },
        Ok(_) => {
            record_admin_request_failure(kernel, context, "unexpected device profile response")
                .await;
        },
    }
}

/// Record the terminal decision after pairing has rechecked policy and attempted the mint.
pub(super) async fn record_pair_issue_outcome(
    kernel: &Arc<crate::Kernel>,
    authorization: &AuthorizedRequest,
    device: astrid_events::ipc::DeviceStamp<'_>,
    request: &AdminRequestKind,
    result: &Result<
        astrid_core::kernel_api::PairTokenIssued,
        super::pair_device_handlers::PairIssueError,
    >,
) {
    use super::pair_issue_result::{self, Audit};
    let caller = &authorization.principal;
    let params = super::sanitize_admin_audit_params(request);
    let context = AdminAuthorizationContext {
        caller,
        expected_uid: authorization.expected_uid,
        device,
        method: super::admin_request_method(request),
        required_cap: super::required_capability_for_admin_request(
            request,
            super::resolve_admin_scope(request, caller),
        ),
        target_principal: super::admin_target_principal(request),
        audit_params: params.as_ref(),
    };
    match pair_issue_result::audit(result) {
        Audit::Success => record_admin_success(kernel, &context, None).await,
        Audit::Denied(error) => {
            record_admin_authorization_failure(kernel, &context, error).await;
        },
        Audit::Failure(error) => {
            record_admin_request_failure(kernel, &context, error).await;
        },
    }
}

#[cfg(test)]
mod tests;
