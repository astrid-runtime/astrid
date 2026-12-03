//! Canonical methods for the tagged administrative request protocol.

use super::AdminRequestKind;

/// Stable wire-name identifier for an [`AdminRequestKind`] — used as
/// the `method` field on administrative audit entries and IPC routing.
#[must_use]
pub const fn admin_request_method(req: &AdminRequestKind) -> &'static str {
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

/// Stable suffix shared by administrative request and response topics.
#[must_use]
pub const fn admin_topic_suffix(kind: &AdminRequestKind) -> &'static str {
    admin_request_method(kind).split_at("admin.".len()).1
}
