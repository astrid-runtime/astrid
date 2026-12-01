//! Layer 6 admin dispatcher (issue #672).
//!
//! Subscribes to `astrid.v1.admin.*` and routes every variant of
//! [`AdminRequestKind`] through the same capability-enforcement
//! preamble introduced in issue #670 (Layer 5). On allow, the mutating
//! handlers in [`handlers`] acquire
//! [`Kernel::admin_write_lock`](crate::Kernel::admin_write_lock) before
//! touching `profile.toml` / `groups.toml`, then atomically replace the
//! resolved config on the [`ArcSwap`](arc_swap::ArcSwap) backing
//! [`Kernel::groups`](crate::Kernel::groups) and/or invalidate the
//! matching [`PrincipalProfileCache`](astrid_capsule::profile_cache::PrincipalProfileCache)
//! entry.
//!
//! # Audit trail
//!
//! Every admin topic — allow or deny — appends an
//! [`AuditAction::AdminRequest`] entry, except a successful `audit.heads`
//! or `audit.export` read or `audit.anchor_mark`, which would grow the log
//! being anchored with every poll. `method` is the wire name
//! (`"admin.agent.create"`, etc.); `target_principal` is `Some` for
//! variants that operate on another principal and `None` otherwise.
//! `params` captures the full request payload (capabilities granted,
//! quotas set, group definition) for forensic replay without diffing
//! `profile.toml` snapshots.

mod agent_create_helpers;
mod agent_delete;
mod agent_derive;
mod audit_anchor_handlers;
mod audit_handlers;
mod caps_tokens;
mod distro_handlers;
#[cfg(test)]
mod distro_self_grant_tests;
#[cfg(test)]
mod enforcement_tests;
mod group;
pub(crate) mod handlers;
mod inheritance;
mod invite_handlers;
mod pair_device_handlers;
#[cfg(test)]
mod pair_device_tests;
#[cfg(test)]
mod principal_ownership;
pub(super) mod profile_state;
mod quota;
mod request_authorization;
#[cfg(test)]
mod state_tests;
#[cfg(test)]
mod state_tests_agent_backfill;
#[cfg(test)]
mod state_tests_agent_clone;
#[cfg(test)]
mod state_tests_agent_delete;
#[cfg(test)]
pub(crate) mod state_tests_agent_derive;
#[cfg(test)]
mod state_tests_agent_modify;
#[cfg(test)]
mod state_tests_anchor;
#[cfg(test)]
mod state_tests_audit;
#[cfg(test)]
mod state_tests_caps;
#[cfg(test)]
mod state_tests_caps_tokens;
#[cfg(test)]
mod state_tests_grant_audit;
#[cfg(test)]
mod state_tests_group;
#[cfg(test)]
mod state_tests_usage;
mod storage_mount_handlers;
#[cfg(test)]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::{dispatch_as_operator, seed_operator};
#[cfg(test)]
mod tests;

use std::sync::Arc;

use astrid_audit::{AuditOutcome, AuthorizationProof};
use astrid_core::principal::PrincipalId;
use astrid_events::ipc::{IpcPayload, Topic};
use astrid_events::kernel_api::{
    AdminKernelRequest, AdminKernelResponse, AdminRequestKind, AdminResponseBody, EnvStorageScope,
};
use tracing::warn;

use super::caller::{CallerResolutionError, MANAGEMENT_CALLER_REQUIRED};
use super::response::{ResponseRecipient, publish_response_for};
use super::{
    AdminAuditEntry, AuthorityScope, record_admin_audit, resolve_caller, resolve_device_key_id,
};
use request_authorization::{
    AdminAuthorizationContext, authorize_admin_request, record_admin_request_failure,
};

/// Admin IPC input topic prefix.
const ADMIN_TOPIC_PREFIX: &str = "astrid.v1.admin.";
/// Admin IPC response topic prefix. Used only as a loop-back guard (the
/// outbound response topic is built through [`Topic::admin_response`]).
const ADMIN_RESPONSE_PREFIX: &str = "astrid.v1.admin.response.";

/// Spawn the admin dispatcher task. Mirrors [`super::spawn_kernel_router`]
/// but listens on `astrid.v1.admin.*` and parses
/// [`AdminKernelRequest`] payloads.
pub(crate) fn spawn_admin_router(kernel: Arc<crate::Kernel>) -> astrid_runtime::JoinHandle<()> {
    let mut receiver = kernel
        .event_bus
        .subscribe_topic_as("astrid.v1.admin.*", "admin_router");

    astrid_runtime::spawn(async move {
        while let Some(event) = receiver.recv().await {
            let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
                continue;
            };

            // Never loop back on our own response topic.
            if message.topic.starts_with(ADMIN_RESPONSE_PREFIX) {
                continue;
            }

            let IpcPayload::RawJson(val) = &message.payload else {
                continue;
            };

            if agent_derive::try_dispatch(&kernel, message, val) {
                continue;
            }

            match serde_json::from_value::<AdminKernelRequest>(val.clone()) {
                Ok(req) => {
                    // Spawn a fresh task per request so reads
                    // (AgentList, GroupList, QuotaGet, …) run in
                    // parallel. Writes still serialize through
                    // `kernel.admin_write_lock` inside the handler.
                    // Without this, a single in-flight admin
                    // request blocked every other admin request —
                    // the dispatcher was the bottleneck pinning
                    // gateway admin throughput at ~120 RPS even on
                    // pure-read endpoints. (For an HTTP front that
                    // hosts thousands of agents the serial loop is
                    // unworkable.)
                    let caller = match resolve_caller(message) {
                        Ok(caller) => caller,
                        Err(error) => {
                            warn!(
                                security_event = true,
                                topic = %message.topic,
                                reason = error.reason(),
                                "Rejected admin management request without a valid principal"
                            );
                            let kernel = Arc::clone(&kernel);
                            let response_topic = admin_response_topic(&message.topic);
                            let device_key_id = resolve_device_key_id(message);
                            let recipient = ResponseRecipient::from_message(message);
                            astrid_runtime::spawn(async move {
                                reject_admin_request_without_caller(
                                    &kernel,
                                    response_topic,
                                    device_key_id,
                                    recipient,
                                    req,
                                    error,
                                )
                                .await;
                            });
                            continue;
                        },
                    };
                    let kernel = Arc::clone(&kernel);
                    let topic = message.topic.clone();
                    let device_key_id = resolve_device_key_id(message);
                    let recipient = ResponseRecipient::from_message(message);
                    astrid_runtime::spawn(async move {
                        handle_admin_request(&kernel, topic, caller, device_key_id, recipient, req)
                            .await;
                    });
                },
                Err(e) => {
                    warn!(
                        error = %e,
                        topic = %message.topic,
                        "Failed to parse AdminKernelRequest from IPC"
                    );
                },
            }
        }
    })
}

/// Record and reject an admin request that crossed the IPC boundary without a
/// valid authenticated principal. The reserved `anonymous` identity preserves
/// the audit trail without granting the malformed envelope a caller identity.
async fn reject_admin_request_without_caller(
    kernel: &Arc<crate::Kernel>,
    response_topic: Topic,
    device_key_id: Option<String>,
    recipient: ResponseRecipient,
    req: AdminKernelRequest,
    error: CallerResolutionError,
) {
    let caller = PrincipalId::anonymous();
    let Some(_work) = kernel.runtime_work.admit() else {
        publish_response_for(
            kernel,
            response_topic,
            caller.as_str(),
            device_key_id.as_deref(),
            recipient,
            AdminKernelResponse::for_request(
                req.request_id,
                AdminResponseBody::Error("runtime is shutting down".into()),
            ),
        );
        return;
    };
    let method = admin_request_method(&req.kind);
    let required_cap =
        required_capability_for_admin_request(&req.kind, resolve_admin_scope(&req.kind, &caller));
    let reason = format!("{MANAGEMENT_CALLER_REQUIRED}: {}", error.reason());
    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: &caller,
            method,
            required_cap,
            device_key_id: device_key_id.as_deref(),
            target_principal: admin_target_principal(&req.kind).cloned(),
            params: sanitize_admin_audit_params(&req.kind),
            authorization: AuthorizationProof::Denied {
                reason: reason.clone(),
            },
            outcome: AuditOutcome::failure(reason),
        },
    )
    .await;
    publish_response_for(
        kernel,
        response_topic,
        caller.as_str(),
        device_key_id.as_deref(),
        recipient,
        AdminKernelResponse::for_request(
            req.request_id,
            AdminResponseBody::Error(MANAGEMENT_CALLER_REQUIRED.to_string()),
        ),
    );
}

/// Compute the response topic for an incoming admin request topic.
fn admin_response_topic(input_topic: &str) -> Topic {
    input_topic
        .strip_prefix(ADMIN_TOPIC_PREFIX)
        .map_or_else(|| Topic::from_raw(input_topic), Topic::admin_response)
}

/// Return the authority scope `req` exercises for `caller`.
///
/// Self-scoped when the target principal equals the caller
/// ([`AdminRequestKind::QuotaGet`] / [`AdminRequestKind::QuotaSet`]
/// / [`AdminRequestKind::AgentList`] — the last scoped as "self" so
/// agents can see their own row). Everything else is cross-tenant,
/// including creation / group operations that are intrinsically global.
#[must_use]
pub fn resolve_admin_scope(req: &AdminRequestKind, caller: &PrincipalId) -> AuthorityScope {
    match req {
        // Host-wide shared env/secret namespaces are not principal-scoped
        // storage: the `principal` field is ignored for `Shared` writes and
        // every capsule falls back to `system:control:*` on miss. Require the
        // global `env:write` form even when the caller names themselves —
        // otherwise `self:*` (builtin agent) can poison every principal's
        // shared secret resolution for a capsule.
        AdminRequestKind::EnvSet {
            principal,
            scope,
            ..
        }
        | AdminRequestKind::EnvDelete {
            principal,
            scope,
            ..
        } => {
            if *scope == EnvStorageScope::Shared || principal != caller {
                AuthorityScope::Global
            } else {
                AuthorityScope::Self_
            }
        }
        AdminRequestKind::QuotaGet { principal }
        | AdminRequestKind::QuotaSet { principal, .. }
        | AdminRequestKind::UsageGet { principal }
        | AdminRequestKind::EnvList { principal, .. }
        | AdminRequestKind::EnvSetIfAbsent { principal, .. }
        | AdminRequestKind::DistroLockGet { principal }
        | AdminRequestKind::DistroLockSet { principal, .. }
        // Device management is self-scoped when the target IS the caller —
        // a principal lists / revokes its own devices with `self:auth:pair`;
        // operating on another principal's devices needs the global form.
        | AdminRequestKind::PairDeviceList { principal }
        | AdminRequestKind::PairDeviceRevoke { principal, .. }
        | AdminRequestKind::StorageMountIssue {
            view: astrid_core::storage_provider::StorageProviderViewV1::Principal(principal),
            ..
        } => {
            if principal == caller {
                AuthorityScope::Self_
            } else {
                AuthorityScope::Global
            }
        },
        // `GroupList` is read-only over system config and carries no
        // target principal; every agent legitimately needs to read it
        // to enumerate their own group-inherited capabilities (e.g.
        // `caps check <self>` follows AgentList with GroupList to
        // resolve `(group: agent)` → `self:agent:list`). Self-scoping
        // makes the request match against `self:group:list`, which
        // the `self:*` grant on the `agent` builtin already satisfies
        // — without handing out the admin-tier `group:list` capability.
        // The mutating group operations (`group create / delete /
        // modify`) keep their own dedicated caps (`group:create`,
        // `group:delete`, `group:modify`) and remain
        // `AuthorityScope::Global` below, so this widening is read-only.
        AdminRequestKind::AgentList
        | AdminRequestKind::UserPrincipalList
        | AdminRequestKind::GroupList
        // EnvList is self-scoped when the target is the caller; the target
        // arm above handles cross-principal admin reads.
        | AdminRequestKind::PairDeviceIssue { .. }
        | AdminRequestKind::DistroSelfGrant
        | AdminRequestKind::StorageMountStatus { .. }
        | AdminRequestKind::StorageMountSync { .. }
        | AdminRequestKind::StorageMountRevoke { .. }
        | AdminRequestKind::StorageMountIssue {
            view: astrid_core::storage_provider::StorageProviderViewV1::Fleet(_),
            ..
        } => AuthorityScope::Self_,
        AdminRequestKind::AgentCreate { .. }
        | AdminRequestKind::QuotaAssignUser { .. }
        | AdminRequestKind::QuotaUserList
        | AdminRequestKind::UserPrincipalClaim { .. }
        | AdminRequestKind::AgentDelete { .. }
        | AdminRequestKind::AgentEnable { .. }
        | AdminRequestKind::AgentDisable { .. }
        | AdminRequestKind::AgentModify { .. }
        | AdminRequestKind::GroupCreate { .. }
        | AdminRequestKind::GroupDelete { .. }
        | AdminRequestKind::GroupModify { .. }
        | AdminRequestKind::CapsGrant { .. }
        | AdminRequestKind::CapsRevoke { .. }
        | AdminRequestKind::CapsTokenMint { .. }
        | AdminRequestKind::CapsTokenRevoke { .. }
        | AdminRequestKind::CapsTokenList { .. }
        | AdminRequestKind::InviteIssue { .. }
        | AdminRequestKind::InviteRedeem { .. }
        | AdminRequestKind::InviteList
        | AdminRequestKind::InviteRevoke { .. }
        | AdminRequestKind::PairDeviceRedeem { .. }
        | AdminRequestKind::AuditStats
        | AdminRequestKind::AuditPrune { .. }
        | AdminRequestKind::AuditHealth
        | AdminRequestKind::AuditHeads
        | AdminRequestKind::AuditExport(_)
        | AdminRequestKind::AuditAnchorMark(_)
        | AdminRequestKind::AuditAnchorStatus
        | AdminRequestKind::StorageMountIssue {
            view: astrid_core::storage_provider::StorageProviderViewV1::Admin,
            ..
        } => AuthorityScope::Global,
        // Note: PairDeviceIssue is intrinsically self-scoped — the
        // kernel binds the token to the caller's own principal
        // regardless of any wire-level hint. Folded into the Self_
        // arm above with AgentList / GroupList.
    }
}

/// Static capability string required to satisfy `req` under `scope`.
///
/// Pure function — the mapping can be unit-tested in isolation.
/// Every variant has an entry; there is no default-allow arm.
///
/// `self:*` forms apply when the target principal is the caller
/// themselves; admins operating on another principal need the
/// unscoped `quota:set` / `caps:grant` forms. Group admin is always
/// global — there is no "self" variant of `group:create`.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "one arm per admin request: the complete capability table in one place"
)]
pub fn required_capability_for_admin_request(
    req: &AdminRequestKind,
    scope: AuthorityScope,
) -> &'static str {
    match (req, scope) {
        (
            AdminRequestKind::AgentCreate {
                clone_from: Some(_),
                ..
            },
            _,
        ) => "agent:create:clone",
        (
            AdminRequestKind::AgentCreate {
                inherit_from: Some(_),
                ..
            },
            _,
        ) => "agent:create:inherit",
        (AdminRequestKind::AgentCreate { .. } | AdminRequestKind::UserPrincipalClaim { .. }, _) => {
            "agent:create"
        },
        (AdminRequestKind::AgentDelete { .. }, _) => "agent:delete",
        (AdminRequestKind::AgentEnable { .. }, _) => "agent:enable",
        (AdminRequestKind::AgentDisable { .. }, _) => "agent:disable",
        (AdminRequestKind::AgentModify { .. }, _) => "agent:modify",
        (AdminRequestKind::AgentList, AuthorityScope::Self_)
        | (AdminRequestKind::UserPrincipalList, _) => "self:agent:list",
        (AdminRequestKind::AgentList, AuthorityScope::Global) => "agent:list",
        (AdminRequestKind::DistroSelfGrant, _) => "self:distro:grant",
        (AdminRequestKind::QuotaSet { .. }, AuthorityScope::Self_) => "self:quota:set",
        (AdminRequestKind::QuotaSet { .. }, AuthorityScope::Global)
        | (AdminRequestKind::QuotaAssignUser { .. } | AdminRequestKind::QuotaUserList, _) => {
            "quota:set"
        },
        (
            AdminRequestKind::EnvSet { .. }
            | AdminRequestKind::EnvSetIfAbsent { .. }
            | AdminRequestKind::EnvDelete { .. },
            AuthorityScope::Self_,
        ) => "self:env:write",
        (
            AdminRequestKind::EnvSet { .. }
            | AdminRequestKind::EnvSetIfAbsent { .. }
            | AdminRequestKind::EnvDelete { .. },
            AuthorityScope::Global,
        ) => "env:write",
        (AdminRequestKind::EnvList { .. }, AuthorityScope::Self_) => "self:env:read",
        (AdminRequestKind::EnvList { .. }, AuthorityScope::Global) => "env:read",
        (
            AdminRequestKind::DistroLockGet { .. } | AdminRequestKind::DistroLockSet { .. },
            AuthorityScope::Self_,
        ) => "self:capsule:install",
        (
            AdminRequestKind::DistroLockGet { .. } | AdminRequestKind::DistroLockSet { .. },
            AuthorityScope::Global,
        ) => "capsule:install",
        // Usage is a read over the same quota surface; reuse the quota:get
        // capability so no new grant is minted (a principal that can read its
        // quota can read its usage).
        (
            AdminRequestKind::QuotaGet { .. } | AdminRequestKind::UsageGet { .. },
            AuthorityScope::Self_,
        ) => "self:quota:get",
        (
            AdminRequestKind::QuotaGet { .. } | AdminRequestKind::UsageGet { .. },
            AuthorityScope::Global,
        ) => "quota:get",
        (AdminRequestKind::GroupCreate { .. }, _) => "group:create",
        (AdminRequestKind::GroupDelete { .. }, _) => "group:delete",
        (AdminRequestKind::GroupModify { .. }, _) => "group:modify",
        (AdminRequestKind::GroupList, AuthorityScope::Self_) => "self:group:list",
        (AdminRequestKind::GroupList, AuthorityScope::Global) => "group:list",
        (AdminRequestKind::CapsGrant { .. }, _) => "caps:grant",
        (AdminRequestKind::CapsRevoke { .. }, _) => "caps:revoke",
        // Token lifecycle is admin-meta: minting a token that bypasses
        // approval is an escalation primitive, so it is gated identically to
        // `caps:grant` (Global, no `self:` form). A scoped `agent` principal
        // must never hold these — only the `admin` group's `*` confers them.
        (AdminRequestKind::CapsTokenMint { .. }, _) => "caps:token:mint",
        (AdminRequestKind::CapsTokenRevoke { .. }, _) => "caps:token:revoke",
        (AdminRequestKind::CapsTokenList { .. }, _) => "caps:token:list",
        (AdminRequestKind::InviteIssue { .. }, _) => "invite:issue",
        // `InviteRedeem` is special-cased in `handle_admin_request`
        // below — the dispatcher bypasses the capability preamble
        // because the caller principal does not exist yet (the token
        // IS the auth). The string returned here is unused for that
        // variant but kept for completeness so audit records still
        // carry a stable name. We pick `invite:redeem` rather than
        // leaving it blank so the audit log reads cleanly.
        (AdminRequestKind::InviteRedeem { .. }, _) => "invite:redeem",
        (AdminRequestKind::InviteList, _) => "invite:list",
        (AdminRequestKind::InviteRevoke { .. }, _) => "invite:revoke",
        // PairDeviceRedeem mirrors InviteRedeem: dispatcher bypasses the
        // cap-gate because the token IS the auth. String kept here for
        // audit-log readability.
        (AdminRequestKind::PairDeviceRedeem { .. }, _) => "auth:pair:redeem",
        // PairDeviceIssue is intrinsically self-scoped (kernel binds the
        // token to the caller). Unattenuated scopes are escalation primitives
        // and require the pair-admin capability in the common preamble; the
        // handler independently enforces scope subset and attenuation rules.
        (AdminRequestKind::PairDeviceIssue { scope, .. }, _)
            if pair_device_handlers::pair_scope_requires_admin(scope) =>
        {
            "self:auth:pair:admin"
        },
        (AdminRequestKind::PairDeviceIssue { .. }, _)
        | (
            AdminRequestKind::PairDeviceList { .. } | AdminRequestKind::PairDeviceRevoke { .. },
            AuthorityScope::Self_,
        ) => "self:auth:pair",
        (
            AdminRequestKind::PairDeviceList { .. } | AdminRequestKind::PairDeviceRevoke { .. },
            AuthorityScope::Global,
        ) => "auth:pair",
        (AdminRequestKind::AuditStats, _) => "audit:stats",
        (AdminRequestKind::AuditPrune { .. }, _) => "audit:prune",
        (AdminRequestKind::AuditHealth, _) => "audit:health",
        (AdminRequestKind::AuditHeads | AdminRequestKind::AuditAnchorStatus, _) => "audit:heads",
        (AdminRequestKind::AuditExport(_), _) => "audit:export",
        (AdminRequestKind::AuditAnchorMark(_), _) => "audit:anchor",
        (
            request @ (AdminRequestKind::StorageMountIssue { .. }
            | AdminRequestKind::StorageMountStatus { .. }
            | AdminRequestKind::StorageMountSync { .. }
            | AdminRequestKind::StorageMountRevoke { .. }),
            scope,
        ) => storage_mount_required_capability(request, scope),
    }
}

fn storage_mount_required_capability(
    request: &AdminRequestKind,
    scope: AuthorityScope,
) -> &'static str {
    use astrid_core::storage_provider::{StorageProviderAccessV1, StorageProviderViewV1};

    match (request, scope) {
        (
            AdminRequestKind::StorageMountIssue {
                view: StorageProviderViewV1::Admin,
                access: StorageProviderAccessV1::ReadOnly,
                ..
            },
            _,
        ) => "storage:mount:system:read",
        (
            AdminRequestKind::StorageMountIssue {
                view: StorageProviderViewV1::Admin,
                access: StorageProviderAccessV1::ReadWrite,
                ..
            },
            _,
        ) => "storage:mount:system:write",
        (
            AdminRequestKind::StorageMountIssue {
                access: StorageProviderAccessV1::ReadOnly,
                ..
            },
            AuthorityScope::Self_,
        ) => "self:storage:mount:read",
        (
            AdminRequestKind::StorageMountIssue {
                access: StorageProviderAccessV1::ReadWrite,
                ..
            },
            AuthorityScope::Self_,
        ) => "self:storage:mount:write",
        (
            AdminRequestKind::StorageMountIssue {
                access: StorageProviderAccessV1::ReadOnly,
                ..
            },
            AuthorityScope::Global,
        ) => "storage:mount:read",
        (AdminRequestKind::StorageMountIssue { .. }, AuthorityScope::Global) => {
            "storage:mount:write"
        },
        _ => "self:storage:mount",
    }
}

/// Stable wire-name identifier for an [`AdminRequestKind`] — used as
/// the `method` field on every [`AuditAction::AdminRequest`] entry.
#[must_use]
pub fn admin_request_method(req: &AdminRequestKind) -> &'static str {
    match req {
        AdminRequestKind::AgentCreate { .. } => "admin.agent.create",
        AdminRequestKind::AgentDelete { .. } => "admin.agent.delete",
        AdminRequestKind::AgentEnable { .. } => "admin.agent.enable",
        AdminRequestKind::AgentDisable { .. } => "admin.agent.disable",
        AdminRequestKind::AgentModify { .. } => "admin.agent.modify",
        AdminRequestKind::AgentList => "admin.agent.list",
        AdminRequestKind::UserPrincipalList => "admin.user.principals",
        AdminRequestKind::UserPrincipalClaim { .. } => "admin.user.principal.claim",
        AdminRequestKind::QuotaSet { .. } => "admin.quota.set",
        AdminRequestKind::QuotaUserList => "admin.quota.user_list",
        AdminRequestKind::QuotaAssignUser { .. } => "admin.quota.assign_user",
        AdminRequestKind::QuotaGet { .. } => "admin.quota.get",
        AdminRequestKind::UsageGet { .. } => "admin.usage.get",
        AdminRequestKind::EnvSet { .. } => "admin.env.set",
        AdminRequestKind::EnvSetIfAbsent { .. } => "admin.env.set_if_absent",
        AdminRequestKind::EnvList { .. } => "admin.env.list",
        AdminRequestKind::EnvDelete { .. } => "admin.env.delete",
        AdminRequestKind::DistroLockGet { .. } => "admin.distro.lock.get",
        AdminRequestKind::DistroLockSet { .. } => "admin.distro.lock.set",
        AdminRequestKind::DistroSelfGrant => "admin.distro.self.grant",
        AdminRequestKind::GroupCreate { .. } => "admin.group.create",
        AdminRequestKind::GroupDelete { .. } => "admin.group.delete",
        AdminRequestKind::GroupModify { .. } => "admin.group.modify",
        AdminRequestKind::GroupList => "admin.group.list",
        AdminRequestKind::CapsGrant { .. } => "admin.caps.grant",
        AdminRequestKind::CapsRevoke { .. } => "admin.caps.revoke",
        AdminRequestKind::CapsTokenMint { .. } => "admin.caps.token.mint",
        AdminRequestKind::CapsTokenRevoke { .. } => "admin.caps.token.revoke",
        AdminRequestKind::CapsTokenList { .. } => "admin.caps.token.list",
        AdminRequestKind::InviteIssue { .. } => "admin.invite.issue",
        AdminRequestKind::InviteRedeem { .. } => "admin.invite.redeem",
        AdminRequestKind::InviteList => "admin.invite.list",
        AdminRequestKind::InviteRevoke { .. } => "admin.invite.revoke",
        AdminRequestKind::PairDeviceIssue { .. } => "admin.auth.pair.issue",
        AdminRequestKind::PairDeviceRedeem { .. } => "admin.auth.pair.redeem",
        AdminRequestKind::PairDeviceList { .. } => "admin.auth.pair.list",
        AdminRequestKind::PairDeviceRevoke { .. } => "admin.auth.pair.revoke",
        AdminRequestKind::AuditStats => "admin.audit.stats",
        AdminRequestKind::AuditPrune { .. } => "admin.audit.prune",
        AdminRequestKind::AuditHealth => "admin.audit.health",
        AdminRequestKind::AuditHeads => "admin.audit.heads",
        AdminRequestKind::AuditExport(_) => "admin.audit.export",
        AdminRequestKind::AuditAnchorMark(_) => "admin.audit.anchor_mark",
        AdminRequestKind::AuditAnchorStatus => "admin.audit.anchor_status",
        AdminRequestKind::StorageMountIssue { .. } => "admin.storage.mount.issue",
        AdminRequestKind::StorageMountStatus { .. } => "admin.storage.mount.status",
        AdminRequestKind::StorageMountSync { .. } => "admin.storage.mount.sync",
        AdminRequestKind::StorageMountRevoke { .. } => "admin.storage.mount.revoke",
    }
}

/// Serialise an [`AdminRequestKind`] for audit storage with sensitive
/// fields redacted. Keeps the wire-name shape so audit consumers can
/// still discriminate variants — only the secret-bearing fields are
/// dropped or hashed.
///
/// Redactions:
///
/// * `InviteRedeem.public_key` → `public_key_fingerprint` (domain-separated BLAKE3 of
///   the supplied key). Storing the raw ed25519 key in the audit log
///   would double the system of record for authorization, which Layer
///   5/6 treat as `AuthConfig.public_keys` alone.
/// * `InviteRedeem.token` → `token_fingerprint` (domain-separated BLAKE3).
///   The raw invite token is a secret that grants the right to mint a
///   principal; persisting it in the audit log would let anyone with
///   read access replay it on a multi-use invite. The fingerprint
///   matches the on-disk hash in `invites.toml`, so an auditor can
///   still correlate a redeem to the issued invite.
/// * `InviteRevoke.token` → `token_fingerprint`. Same hazard as
///   `InviteRedeem.token`: the caller can pass either the raw token or
///   the already-fingerprinted form. Hash unconditionally when the
///   input isn't already a `blake3:<hex>` fingerprint.
/// * `PairDeviceRedeem` `token` / `public_key` → fingerprints, as above.
///
/// `PairDeviceIssue` (carries `expires_secs` / `label` / `scope`),
/// `PairDeviceList` (`principal`), and `PairDeviceRevoke`
/// (`principal` / `key_id`) carry NO raw key or token — only the granted
/// scope and the non-secret `key_id` fingerprint — so they record verbatim,
/// satisfying "`key_id` + scope, never a raw key/token" with no redaction.
fn sanitize_admin_audit_params(req: &AdminRequestKind) -> Option<serde_json::Value> {
    let mut val = serde_json::to_value(req).ok()?;
    let params = val
        .as_object_mut()
        .and_then(|m| m.get_mut("params"))
        .and_then(|p| p.as_object_mut())?;
    match req {
        AdminRequestKind::InviteRedeem {
            public_key, token, ..
        } => {
            let fp = invite_handlers::fingerprint_public_key(public_key);
            params.remove("public_key");
            params.insert(
                "public_key_fingerprint".to_string(),
                serde_json::Value::String(fp),
            );
            params.remove("token");
            params.insert(
                "token_fingerprint".to_string(),
                serde_json::Value::String(crate::invite::hash_token(token)),
            );
        },
        AdminRequestKind::InviteRevoke { token } => {
            params.remove("token");
            params.insert(
                "token_fingerprint".to_string(),
                serde_json::Value::String(fingerprint_revoke_input(token)),
            );
        },
        AdminRequestKind::PairDeviceRedeem { token, public_key } => {
            let fp = invite_handlers::fingerprint_public_key(public_key);
            params.remove("public_key");
            params.insert(
                "public_key_fingerprint".to_string(),
                serde_json::Value::String(fp),
            );
            params.remove("token");
            params.insert(
                "token_fingerprint".to_string(),
                serde_json::Value::String(crate::pair_token::hash_token(token)),
            );
        },
        AdminRequestKind::EnvSet { .. } | AdminRequestKind::EnvSetIfAbsent { .. } => {
            params.remove("value");
            params.insert(
                "value".to_string(),
                serde_json::Value::String("<redacted>".to_owned()),
            );
        },
        // Up to thousands of chains: keep the row bounded. A rejection row's
        // outcome names the chains that failed.
        AdminRequestKind::AuditAnchorMark(request) => {
            params.remove("chains");
            params.insert("chain_count".to_string(), request.chains.len().into());
        },
        _ => {},
    }
    Some(val)
}

/// Fingerprint helper for `InviteRevoke.token`, which can be supplied
/// either as the raw token *or* as an already-fingerprinted `blake3:<hex>`
/// identifier (from `astrid invite list`). The audit row stores the
/// fingerprint form unconditionally so an auditor can correlate
/// against `invites.toml` without seeing the secret.
fn fingerprint_revoke_input(token: &str) -> String {
    crate::invite::canonical_token_fingerprint(token)
        .unwrap_or_else(|| crate::invite::hash_token(token))
}

/// Borrow the target principal for audit purposes — `Some` only when the
/// request operates on a principal distinct from the caller.
#[must_use]
pub fn admin_target_principal(req: &AdminRequestKind) -> Option<&PrincipalId> {
    match req {
        AdminRequestKind::AgentDelete { principal }
        | AdminRequestKind::AgentEnable { principal }
        | AdminRequestKind::AgentDisable { principal }
        | AdminRequestKind::AgentModify { principal, .. }
        | AdminRequestKind::UserPrincipalClaim { principal }
        | AdminRequestKind::QuotaAssignUser { principal, .. }
        | AdminRequestKind::QuotaSet { principal, .. }
        | AdminRequestKind::QuotaGet { principal }
        | AdminRequestKind::UsageGet { principal }
        | AdminRequestKind::EnvSet { principal, .. }
        | AdminRequestKind::EnvSetIfAbsent { principal, .. }
        | AdminRequestKind::EnvList { principal, .. }
        | AdminRequestKind::EnvDelete { principal, .. }
        | AdminRequestKind::DistroLockGet { principal }
        | AdminRequestKind::DistroLockSet { principal, .. }
        | AdminRequestKind::CapsGrant { principal, .. }
        | AdminRequestKind::CapsRevoke { principal, .. }
        | AdminRequestKind::CapsTokenMint { principal, .. }
        | AdminRequestKind::CapsTokenList { principal }
        | AdminRequestKind::PairDeviceList { principal }
        | AdminRequestKind::PairDeviceRevoke { principal, .. } => Some(principal),
        // `CapsTokenRevoke` carries a token id, not a principal — the token's
        // owner is recovered from the store, not the request body.
        AdminRequestKind::CapsTokenRevoke { .. }
        | AdminRequestKind::QuotaUserList
        | AdminRequestKind::AgentCreate { .. }
        | AdminRequestKind::AgentList
        | AdminRequestKind::UserPrincipalList
        | AdminRequestKind::DistroSelfGrant
        | AdminRequestKind::GroupCreate { .. }
        | AdminRequestKind::GroupDelete { .. }
        | AdminRequestKind::GroupModify { .. }
        | AdminRequestKind::GroupList
        | AdminRequestKind::InviteIssue { .. }
        | AdminRequestKind::InviteRedeem { .. }
        | AdminRequestKind::InviteList
        | AdminRequestKind::InviteRevoke { .. }
        | AdminRequestKind::PairDeviceIssue { .. }
        | AdminRequestKind::PairDeviceRedeem { .. }
        | AdminRequestKind::AuditStats
        | AdminRequestKind::AuditPrune { .. }
        | AdminRequestKind::AuditHealth
        | AdminRequestKind::AuditHeads
        | AdminRequestKind::AuditExport(_)
        | AdminRequestKind::AuditAnchorMark(_)
        | AdminRequestKind::AuditAnchorStatus
        | AdminRequestKind::StorageMountIssue { .. }
        | AdminRequestKind::StorageMountStatus { .. }
        | AdminRequestKind::StorageMountSync { .. }
        | AdminRequestKind::StorageMountRevoke { .. } => None,
    }
}

/// Map a redeem handler's response to the audit `(authorization, outcome)`
/// pair. Redeems bypass the capability preamble (the token is the auth),
/// so the outcome can only be known *after* the handler runs: a rejected
/// token (`Error`) must record a `Denied` / `Failure` row so brute-force
/// or forged-token attempts are visible in the audit log itself, not only
/// in tracing; a mint records the `System` / `Success` row.
fn redeem_audit_proof(body: &AdminResponseBody) -> (AuthorizationProof, AuditOutcome) {
    match body {
        AdminResponseBody::Error(reason) => (
            AuthorizationProof::Denied {
                reason: reason.clone(),
            },
            AuditOutcome::failure(reason.clone()),
        ),
        _ => (
            AuthorizationProof::System {
                reason: "redeem (invite or pair-device): token is the auth".to_string(),
            },
            AuditOutcome::success(),
        ),
    }
}

/// Redeem requests use the token as authorization, so dispatch must complete
/// before the audit row can record the real allow-or-deny outcome.
async fn handle_redeem_admin_request(
    kernel: &Arc<crate::Kernel>,
    response_topic: Topic,
    request_id: Option<String>,
    caller: PrincipalId,
    device_key_id: Option<String>,
    recipient: ResponseRecipient,
    kind: AdminRequestKind,
) {
    let method = admin_request_method(&kind);
    let required_cap =
        required_capability_for_admin_request(&kind, resolve_admin_scope(&kind, &caller));
    let audit_params = sanitize_admin_audit_params(&kind);
    let body = handlers::dispatch(kernel, &caller, kind).await;
    let (authorization, outcome) = redeem_audit_proof(&body);
    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: &caller,
            method,
            required_cap,
            device_key_id: device_key_id.as_deref(),
            target_principal: None,
            params: audit_params,
            authorization,
            outcome,
        },
    )
    .await;
    publish_response_for(
        kernel,
        response_topic,
        caller.as_str(),
        device_key_id.as_deref(),
        recipient,
        AdminKernelResponse::for_request(request_id, body),
    );
}

async fn handle_admin_request(
    kernel: &Arc<crate::Kernel>,
    topic: Topic,
    caller: PrincipalId,
    device_key_id: Option<String>,
    recipient: ResponseRecipient,
    req: AdminKernelRequest,
) {
    let response_topic = admin_response_topic(&topic);
    let request_id = req.request_id.clone();
    let Some(_work) = kernel.runtime_work.admit() else {
        publish_response_for(
            kernel,
            response_topic,
            caller.as_str(),
            device_key_id.as_deref(),
            recipient,
            AdminKernelResponse::for_request(
                request_id,
                AdminResponseBody::Error("runtime is shutting down".to_owned()),
            ),
        );
        return;
    };
    if matches!(
        req.kind,
        AdminRequestKind::InviteRedeem { .. } | AdminRequestKind::PairDeviceRedeem { .. }
    ) {
        handle_redeem_admin_request(
            kernel,
            response_topic,
            request_id,
            caller,
            device_key_id,
            recipient,
            req.kind,
        )
        .await;
        return;
    }

    let method = admin_request_method(&req.kind);
    let scope = resolve_admin_scope(&req.kind, &caller);
    let required_cap = required_capability_for_admin_request(&req.kind, scope);
    let target = admin_target_principal(&req.kind).cloned();
    // Capture the params field for the audit entry — clients submitting
    // malformed JSON never reach this point, so serialization is
    // infallible for shapes we accept. We strip the `public_key` field
    // out of `InviteRedeem` payloads before storing because the audit
    // shouldn't permanently embed an ed25519 key that a verifier might
    // later mistake for a system-of-record entry — the canonical copy
    // lives on `AuthConfig.public_keys`.
    let audit_params = sanitize_admin_audit_params(&req.kind);
    let context = AdminAuthorizationContext {
        caller: &caller,
        device_key_id: device_key_id.as_deref(),
        method,
        required_cap,
        target_principal: target.as_ref(),
        audit_params: audit_params.as_ref(),
    };
    let authorization = match authorize_admin_request(kernel, &context, &req.kind).await {
        Ok(authorization) => authorization,
        Err(error) => {
            publish_response_for(
                kernel,
                response_topic,
                caller.as_str(),
                device_key_id.as_deref(),
                recipient,
                AdminKernelResponse::for_request(request_id, AdminResponseBody::Error(error)),
            );
            return;
        },
    };

    let success_row_skipped = audit_handlers::omit_success_admin_audit(&req.kind);
    let body = match req.kind {
        AdminRequestKind::PairDeviceRevoke { principal, key_id } => {
            pair_device_handlers::revoke_and_audit(
                kernel,
                &authorization,
                &principal,
                &key_id,
                &context,
            )
            .await
        },
        AdminRequestKind::PairDeviceList { principal } => {
            pair_device_handlers::pair_device_list(
                kernel,
                Some(&authorization),
                &principal,
                Some(&context),
            )
            .await
        },
        kind => handlers::dispatch_authorized(kernel, &authorization, kind).await,
    };
    if success_row_skipped && let Some(error) = audit_handlers::skipped_row_failure(&body) {
        record_admin_request_failure(kernel, &context, &error).await;
    }
    publish_response_for(
        kernel,
        response_topic,
        caller.as_str(),
        device_key_id.as_deref(),
        recipient,
        AdminKernelResponse::for_request(request_id, body),
    );
}
