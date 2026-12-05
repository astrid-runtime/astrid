//! Capability authorization of admin requests and the audit rows that
//! record each decision.

use std::sync::Arc;

use astrid_audit::{AuditOutcome, AuthorizationProof};
use astrid_core::principal::PrincipalId;
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};
use tracing::warn;

use super::audit_handlers;
use crate::kernel_router::{
    AdminAuditEntry, AuthorizedRequest, admit_management_request, record_admin_audit,
};

pub(super) struct AdminAuthorizationContext<'a> {
    pub(super) caller: &'a PrincipalId,
    pub(super) device_key_id: Option<&'a str>,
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
            method: context.method,
            required_cap: context.required_cap,
            device_key_id: context.device_key_id,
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
            method: context.method,
            required_cap: context.required_cap,
            device_key_id: context.device_key_id,
            target_principal: context.target_principal.cloned(),
            params: context.audit_params.cloned(),
            authorization: allowed_admin_authorization(context),
            outcome: AuditOutcome::failure(error),
        },
    )
    .await;
}

pub(super) async fn authorize_admin_request(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
    kind: &AdminRequestKind,
) -> Result<AuthorizedRequest, String> {
    let profile_state_target = match kind {
        AdminRequestKind::AgentEnable { principal } => {
            Some(super::profile_state::ProfileStateTarget::capture(
                &kernel.principal_directory,
                principal,
                true,
            ))
        },
        AdminRequestKind::AgentDisable { principal } => {
            Some(super::profile_state::ProfileStateTarget::capture(
                &kernel.principal_directory,
                principal,
                false,
            ))
        },
        _ => None,
    };
    let mut authorization = match admit_management_request(
        kernel,
        context.caller,
        context.device_key_id,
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

    authorization.profile_state_target = profile_state_target;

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
                | AdminRequestKind::PairDeviceRevoke { .. }
        )
    {
        return Ok(authorization);
    }

    record_admin_success(kernel, context).await;
    Ok(authorization)
}

async fn record_admin_success(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
) {
    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: context.caller,
            method: context.method,
            required_cap: context.required_cap,
            device_key_id: context.device_key_id,
            target_principal: context.target_principal.cloned(),
            params: context.audit_params.cloned(),
            authorization: allowed_admin_authorization(context),
            outcome: AuditOutcome::success(),
        },
    )
    .await;
}

/// Emit the event the gateway consumes only after the revoke handler finishes.
pub(super) async fn record_pair_revoke_outcome(
    kernel: &Arc<crate::Kernel>,
    context: &AdminAuthorizationContext<'_>,
    body: &AdminResponseBody,
) {
    match body {
        AdminResponseBody::PairDeviceRevoked { .. } => record_admin_success(kernel, context).await,
        AdminResponseBody::Error(error) => {
            record_admin_request_failure(kernel, context, error).await;
        },
        _ => {
            record_admin_request_failure(kernel, context, "unexpected device revocation response")
                .await;
        },
    }
}

/// Record the terminal decision after pairing has rechecked policy and attempted the mint.
pub(super) async fn record_pair_issue_outcome(
    kernel: &Arc<crate::Kernel>,
    caller: &PrincipalId,
    key: Option<&str>,
    request: &AdminRequestKind,
    result: &Result<
        astrid_core::kernel_api::PairTokenIssued,
        super::pair_device_handlers::PairIssueError,
    >,
) {
    use super::pair_device_handlers::PairIssueError;
    let params = super::sanitize_admin_audit_params(request);
    let context = AdminAuthorizationContext {
        caller,
        device_key_id: key,
        method: super::admin_request_method(request),
        required_cap: super::required_capability_for_admin_request(
            request,
            super::resolve_admin_scope(request, caller),
        ),
        target_principal: super::admin_target_principal(request),
        audit_params: params.as_ref(),
    };
    match result {
        Ok(_) => record_admin_success(kernel, &context).await,
        Err(PairIssueError::Unauthorized(error)) => {
            record_admin_authorization_failure(kernel, &context, error).await;
        },
        Err(PairIssueError::BadInput(error) | PairIssueError::Internal(error)) => {
            record_admin_request_failure(kernel, &context, error).await;
        },
    }
}
