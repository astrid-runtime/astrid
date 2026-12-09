//! Authenticated management handlers for native storage mount leases.

use std::sync::Arc;

use astrid_core::PrincipalId;
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};

use crate::kernel_router::AuthorizedRequest;

mod authority;
use authority::MountGrants;

pub(super) async fn dispatch(
    kernel: &Arc<crate::Kernel>,
    caller: &PrincipalId,
    authorization: Option<&AuthorizedRequest>,
    request: AdminRequestKind,
) -> AdminResponseBody {
    let check = authorization.map(AuthorizedRequest::capability_check);
    let grants = MountGrants {
        full: check
            .as_ref()
            .is_some_and(|check| check.has("storage:mount")),
        read: check.as_ref().is_some_and(|check| {
            check.has("storage:mount:read") || check.has("storage:mount:system:read")
        }),
        write: check.as_ref().is_some_and(|check| {
            check.has("storage:mount:write") || check.has("storage:mount:system:write")
        }),
    };
    match request {
        AdminRequestKind::StorageMountIssue {
            view,
            access,
            provider,
            mountpoint,
        } => match crate::storage_mount::issue_lease(
            kernel,
            caller.clone(),
            grants.allows_cross_owner(
                access == astrid_core::storage_provider::StorageProviderAccessV1::ReadWrite,
            ),
            view,
            astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerRoot,
            access,
            provider,
            mountpoint,
        )
        .await
        {
            Ok(lease) => AdminResponseBody::StorageMountLease(Box::new(lease)),
            Err(error) => AdminResponseBody::Error(error),
        },
        AdminRequestKind::StorageMountStatus { mount_id } => {
            match crate::storage_mount::lease_status(
                kernel,
                caller,
                grants.allows_cross_owner(false),
                mount_id,
            ) {
                Ok(status) => AdminResponseBody::Success(status),
                Err(error) => AdminResponseBody::Error(error),
            }
        },
        AdminRequestKind::StorageMountSync { mount_id } => {
            match crate::storage_mount::sync_lease(
                kernel,
                caller,
                grants.allows_cross_owner(true),
                mount_id,
            )
            .await
            {
                Ok(synced) => AdminResponseBody::Success(serde_json::json!({ "mount_id": synced })),
                Err(error) => AdminResponseBody::Error(error),
            }
        },
        AdminRequestKind::StorageMountRevoke { mount_id } => {
            let result = crate::storage_mount::revoke_lease(
                kernel,
                caller,
                grants.allows_cross_owner(true),
                mount_id,
            )
            .await;
            crate::storage_mount::render_revocation(
                result,
                |receipt: crate::storage_mount::MountRevocation| {
                    AdminResponseBody::Success(
                        serde_json::json!({ "mount_id": receipt.mount_id() }),
                    )
                },
                AdminResponseBody::Error,
            )
        },
        _ => AdminResponseBody::Error("not a storage mount request".to_owned()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::kernel_router::AuthorizedRequest;
    use astrid_core::{GroupConfig, PrincipalProfile};

    fn denied(response: &AdminResponseBody) -> bool {
        matches!(
            response,
            AdminResponseBody::Error(message)
                if message == "storage mount lease belongs to another principal"
        )
    }

    async fn issue_admin_mount(
        kernel: &Arc<crate::Kernel>,
        owner: &PrincipalId,
        root: &std::path::Path,
    ) -> astrid_core::storage_filesystem::StorageMountLeaseV1 {
        crate::storage_mount::issue_lease(
            kernel,
            owner.clone(),
            true,
            astrid_core::storage_provider::StorageProviderViewV1::Admin,
            astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerRoot,
            astrid_core::storage_provider::StorageProviderAccessV1::ReadOnly,
            "admin-mount-test".to_owned(),
            root.join("mount"),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn read_authority_inspects_but_cannot_manage_another_lease() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = Arc::new(crate::test_kernel_with_home(home).await);
        let owner = PrincipalId::default();
        let lease = issue_admin_mount(&kernel, &owner, temporary.path()).await;

        let reader = PrincipalId::new("reader").unwrap();
        let authorization = AuthorizedRequest {
            principal: reader.clone(),
            expected_uid: None,
            effect_target: None,
            device_revocation: None,
            profile_state_target: None,
            profile_modify_target: None,
            profile: std::sync::Arc::new(PrincipalProfile {
                grants: vec!["storage:mount:read".to_owned()],
                ..PrincipalProfile::default()
            }),
            groups: std::sync::Arc::new(GroupConfig::builtin_only()),
            device_scope: None,
            device_key_id: None,
            device_registration: None,
            authenticated_public_key: None,
        };
        let status = dispatch(
            &kernel,
            &reader,
            Some(&authorization),
            AdminRequestKind::StorageMountStatus {
                mount_id: lease.mount_id,
            },
        )
        .await;
        assert!(matches!(
            status,
            AdminResponseBody::Success(value)
                if value["mount_id"] == serde_json::json!(lease.mount_id)
        ));

        let sync = dispatch(
            &kernel,
            &reader,
            Some(&authorization),
            AdminRequestKind::StorageMountSync {
                mount_id: lease.mount_id,
            },
        )
        .await;
        assert!(denied(&sync));

        let revoke = dispatch(
            &kernel,
            &reader,
            Some(&authorization),
            AdminRequestKind::StorageMountRevoke {
                mount_id: lease.mount_id,
            },
        )
        .await;
        assert!(denied(&revoke));
    }

    #[tokio::test]
    async fn owner_revoke_reports_cleanup_failure_then_confirms_removal() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = Arc::new(crate::test_kernel_with_home(home).await);
        let owner = PrincipalId::default();
        let lease = issue_admin_mount(&kernel, &owner, temporary.path()).await;
        let retained = lease.resource_path.join("retained");
        std::fs::write(&retained, b"keep").unwrap();
        let blocked = dispatch(
            &kernel,
            &owner,
            None,
            AdminRequestKind::StorageMountRevoke {
                mount_id: lease.mount_id,
            },
        )
        .await;
        assert!(matches!(
            blocked,
            AdminResponseBody::Error(message) if message.starts_with("clean up storage mount ")
        ));
        assert!(kernel.storage_mounts.contains_key(&lease.mount_id));
        assert_eq!(std::fs::read(&retained).unwrap(), b"keep");
        std::fs::remove_file(retained).unwrap();

        let self_revoke = dispatch(
            &kernel,
            &owner,
            None,
            AdminRequestKind::StorageMountRevoke {
                mount_id: lease.mount_id,
            },
        )
        .await;
        assert!(matches!(
            self_revoke,
            AdminResponseBody::Success(value)
                if value["mount_id"] == serde_json::json!(lease.mount_id)
        ));

        let absent = dispatch(
            &kernel,
            &owner,
            None,
            AdminRequestKind::StorageMountRevoke {
                mount_id: lease.mount_id,
            },
        )
        .await;
        assert!(matches!(
            absent,
            AdminResponseBody::Error(message)
                if message == format!("storage mount lease {} was not found", lease.mount_id)
        ));
    }
}
