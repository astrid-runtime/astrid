//! Canonical methods for the tagged administrative request protocol.

use super::AdminRequestKind;

// The exhaustive table constructs both wire spellings and rejects duplicate
// suffix literals at compile time.
macro_rules! admin_routes {
    ($($kind:pat => $suffix:literal),+ $(,)?) => {
        const fn admin_route(req: &AdminRequestKind) -> (&'static str, &'static str) {
            match req {
                $($kind => (concat!("admin.", $suffix), $suffix)),+
            }
        }

        const _: fn(&str) = |suffix| {
            #[deny(unreachable_patterns)]
            match suffix {
                $($suffix => ()),+,
                _ => (),
            }
        };
    };
}

admin_routes! {
    AdminRequestKind::AgentCreate { .. } => "agent.create",
    AdminRequestKind::AgentDelete { .. } => "agent.delete",
    AdminRequestKind::AgentEnable { .. } => "agent.enable",
    AdminRequestKind::AgentDisable { .. } => "agent.disable",
    AdminRequestKind::AgentModify { .. } => "agent.modify",
    AdminRequestKind::AgentList => "agent.list",
    AdminRequestKind::UserPrincipalList => "user.principals",
    AdminRequestKind::UserPrincipalClaim { .. } => "user.principal.claim",
    AdminRequestKind::QuotaSet { .. } => "quota.set",
    AdminRequestKind::QuotaUserList => "quota.user_list",
    AdminRequestKind::QuotaAssignUser { .. } => "quota.assign_user",
    AdminRequestKind::QuotaGet { .. } => "quota.get",
    AdminRequestKind::UsageGet { .. } => "usage.get",
    AdminRequestKind::EnvSet { .. } => "env.set",
    AdminRequestKind::EnvSetIfAbsent { .. } => "env.set_if_absent",
    AdminRequestKind::EnvList { .. } => "env.list",
    AdminRequestKind::EnvDelete { .. } => "env.delete",
    AdminRequestKind::DistroLockGet { .. } => "distro.lock.get",
    AdminRequestKind::DistroLockSet { .. } => "distro.lock.set",
    AdminRequestKind::DistroSelfGrant => "distro.self.grant",
    AdminRequestKind::GroupCreate { .. } => "group.create",
    AdminRequestKind::GroupDelete { .. } => "group.delete",
    AdminRequestKind::GroupModify { .. } => "group.modify",
    AdminRequestKind::GroupList => "group.list",
    AdminRequestKind::CapsGrant { .. } => "caps.grant",
    AdminRequestKind::CapsRevoke { .. } => "caps.revoke",
    AdminRequestKind::CapsTokenMint { .. } => "caps.token.mint",
    AdminRequestKind::CapsTokenRevoke { .. } => "caps.token.revoke",
    AdminRequestKind::CapsTokenList { .. } => "caps.token.list",
    AdminRequestKind::InviteIssue { .. } => "invite.issue",
    AdminRequestKind::InviteRedeem { .. } => "invite.redeem",
    AdminRequestKind::InviteList => "invite.list",
    AdminRequestKind::InviteRevoke { .. } => "invite.revoke",
    AdminRequestKind::PairDeviceIssue { .. } => "auth.pair.issue",
    AdminRequestKind::PairDeviceRedeem { .. } => "auth.pair.redeem",
    AdminRequestKind::PairDeviceList { .. } => "auth.pair.list",
    AdminRequestKind::PairDeviceRevoke { .. } => "auth.pair.revoke",
    AdminRequestKind::AuditStats => "audit.stats",
    AdminRequestKind::AuditPrune { .. } => "audit.prune",
    AdminRequestKind::AuditHealth => "audit.health",
    AdminRequestKind::AuditHeads => "audit.heads",
    AdminRequestKind::AuditExport(_) => "audit.export",
    AdminRequestKind::AuditAnchorMark(_) => "audit.anchor_mark",
    AdminRequestKind::AuditAnchorStatus => "audit.anchor_status",
    AdminRequestKind::StorageMountIssue { .. } => "storage.mount.issue",
    AdminRequestKind::StorageMountStatus { .. } => "storage.mount.status",
    AdminRequestKind::StorageMountSync { .. } => "storage.mount.sync",
    AdminRequestKind::StorageMountRevoke { .. } => "storage.mount.revoke",
}

/// Stable administrative method recorded by the kernel audit log.
#[must_use]
pub const fn admin_request_method(kind: &AdminRequestKind) -> &'static str {
    admin_route(kind).0
}

/// Stable suffix shared by administrative request and response topics.
#[must_use]
pub const fn admin_topic_suffix(kind: &AdminRequestKind) -> &'static str {
    admin_route(kind).1
}
