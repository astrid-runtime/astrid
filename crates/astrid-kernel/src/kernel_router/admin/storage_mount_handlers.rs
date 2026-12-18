//! Authenticated management handlers for native storage mount leases.

use std::sync::Arc;

use astrid_core::PrincipalId;
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};

use crate::kernel_router::AuthorizedRequest;

pub(super) async fn dispatch(
    kernel: &Arc<crate::Kernel>,
    caller: &PrincipalId,
    authorization: Option<&AuthorizedRequest>,
    request: AdminRequestKind,
) -> AdminResponseBody {
    let has_mount_authority = authorization.is_some_and(|authorization| {
        let check = authorization.capability_check();
        check.has("storage:mount")
    });
    let has_read_authority = authorization.is_some_and(|authorization| {
        let check = authorization.capability_check();
        check.has("storage:mount:read")
            || check.has("storage:mount:system:read")
            || check.has("storage:mount:write")
            || check.has("storage:mount:system:write")
    });
    let has_write_authority = authorization.is_some_and(|authorization| {
        let check = authorization.capability_check();
        check.has("storage:mount:write") || check.has("storage:mount:system:write")
    });
    let allow_cross_owner_read = has_mount_authority || has_read_authority;
    let allow_cross_owner_write = has_mount_authority || has_write_authority;
    match request {
        AdminRequestKind::StorageMountIssue {
            view,
            access,
            provider,
            mountpoint,
        } => match crate::storage_mount::issue_lease(
            kernel,
            caller.clone(),
            if access == astrid_core::storage_provider::StorageProviderAccessV1::ReadWrite {
                allow_cross_owner_write
            } else {
                allow_cross_owner_read
            },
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
                allow_cross_owner_read,
                mount_id,
            ) {
                Ok(status) => AdminResponseBody::Success(status),
                Err(error) => AdminResponseBody::Error(error),
            }
        },
        AdminRequestKind::StorageMountSync { mount_id } => {
            let Some(requester) = authorization.and_then(|request| request.mount_requester) else {
                return AdminResponseBody::Error(
                    "storage mount sync requires captured requester authorization".to_owned(),
                );
            };
            match crate::storage_mount::sync_admitted_lease(
                kernel,
                caller,
                requester.0,
                allow_cross_owner_write,
                mount_id,
            )
            .await
            {
                Ok(()) => AdminResponseBody::Success(serde_json::json!({ "mount_id": mount_id })),
                Err(error) => AdminResponseBody::Error(error),
            }
        },
        AdminRequestKind::StorageMountRevoke { mount_id } => {
            let Some(requester) = authorization.and_then(|request| request.mount_requester) else {
                return AdminResponseBody::Error(
                    "storage mount revoke requires captured requester authorization".to_owned(),
                );
            };
            match crate::storage_mount::revoke_admitted_lease(
                kernel,
                caller,
                requester.0,
                allow_cross_owner_write,
                mount_id,
            )
            .await
            {
                Ok(()) => AdminResponseBody::Success(serde_json::json!({ "mount_id": mount_id })),
                Err(error) => AdminResponseBody::Error(error),
            }
        },
        _ => AdminResponseBody::Error("not a storage mount request".to_owned()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::kernel_router::{AuthorizedRequest, MountRequester};
    use astrid_core::{GroupConfig, PrincipalProfile};

    fn denied(response: &AdminResponseBody) -> bool {
        matches!(
            response,
            AdminResponseBody::Error(message)
                if message == "storage mount lease belongs to another principal"
        )
    }

    #[tokio::test]
    async fn read_authority_inspects_but_cannot_manage_another_lease() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = std::sync::Arc::new(crate::test_kernel_with_home(home).await);
        let owner = PrincipalId::default();
        let lease = crate::storage_mount::issue_lease(
            &kernel,
            owner.clone(),
            true,
            astrid_core::storage_provider::StorageProviderViewV1::Admin,
            astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerRoot,
            astrid_core::storage_provider::StorageProviderAccessV1::ReadOnly,
            "read-capability-test".to_owned(),
            temporary.path().join("mount"),
        )
        .await
        .unwrap();

        let reader = PrincipalId::new("reader").unwrap();
        let mut authorization = AuthorizedRequest {
            principal: reader.clone(),
            profile: std::sync::Arc::new(PrincipalProfile {
                grants: vec!["storage:mount:read".to_owned()],
                ..PrincipalProfile::default()
            }),
            groups: std::sync::Arc::new(GroupConfig::builtin_only()),
            device_scope: None,
            device_key_id: None,
            authenticated_public_key: None,
            profile_state_target: None,
            mount_requester: Some(MountRequester(None)),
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

        authorization.principal = owner.clone();
        authorization.mount_requester = Some(MountRequester(
            kernel.principal_directory.uid_for(&owner).ok(),
        ));
        let self_revoke = dispatch(
            &kernel,
            &owner,
            Some(&authorization),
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
    }
    #[tokio::test]
    async fn sync_and_revoke_reject_a_changed_requester_with_cross_owner_write_authority() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = Arc::new(crate::test_kernel_with_home(home).await);
        let caller = PrincipalId::default();
        let previous = kernel.principal_directory.uid_for(&caller).unwrap();
        let replacement = astrid_core::PrincipalUid::from_bytes([0xA2; 32]);
        let mut authorization = AuthorizedRequest {
            principal: caller.clone(),
            profile: Arc::new(PrincipalProfile {
                grants: vec!["storage:mount:write".to_owned()],
                ..PrincipalProfile::default()
            }),
            groups: Arc::new(GroupConfig::builtin_only()),
            device_scope: None,
            device_key_id: None,
            authenticated_public_key: None,
            profile_state_target: None,
            mount_requester: Some(MountRequester(Some(previous))),
        };

        kernel
            .principal_directory
            .rename(
                previous,
                &caller,
                PrincipalId::new("previous-mount-operator").unwrap(),
            )
            .unwrap();
        kernel
            .principal_directory
            .register(caller.clone(), replacement)
            .unwrap();
        let lease = crate::storage_mount::issue_lease(
            &kernel,
            caller.clone(),
            true,
            astrid_core::storage_provider::StorageProviderViewV1::Admin,
            astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerRoot,
            astrid_core::storage_provider::StorageProviderAccessV1::ReadOnly,
            "requester-binding-test".to_owned(),
            temporary.path().join("mount"),
        )
        .await
        .unwrap();

        let sync = || AdminRequestKind::StorageMountSync {
            mount_id: lease.mount_id,
        };
        let denied = dispatch(&kernel, &caller, Some(&authorization), sync()).await;
        assert!(matches!(denied, AdminResponseBody::Error(message)
            if message == "storage mount requester changed during authorization"));

        let request = || AdminRequestKind::StorageMountRevoke {
            mount_id: lease.mount_id,
        };
        let denied = dispatch(&kernel, &caller, Some(&authorization), request()).await;
        assert!(matches!(denied, AdminResponseBody::Error(message)
            if message == "storage mount requester changed during authorization"));
        assert!(kernel.storage_mounts.contains_key(&lease.mount_id));

        authorization.mount_requester = None;
        for missing_capture in [None, Some(&authorization)] {
            let denied = dispatch(&kernel, &caller, missing_capture, sync()).await;
            assert!(matches!(denied, AdminResponseBody::Error(message)
                if message == "storage mount sync requires captured requester authorization"));

            let denied = dispatch(&kernel, &caller, missing_capture, request()).await;
            assert!(matches!(denied, AdminResponseBody::Error(message)
                if message == "storage mount revoke requires captured requester authorization"));
            assert!(kernel.storage_mounts.contains_key(&lease.mount_id));
        }

        authorization.mount_requester = Some(MountRequester(Some(replacement)));
        let synced = dispatch(&kernel, &caller, Some(&authorization), sync()).await;
        assert!(matches!(synced, AdminResponseBody::Success(value)
            if value["mount_id"] == serde_json::json!(lease.mount_id)));

        let allowed = dispatch(&kernel, &caller, Some(&authorization), request()).await;
        assert!(matches!(allowed, AdminResponseBody::Success(value)
            if value["mount_id"] == serde_json::json!(lease.mount_id)));
        assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    }
}
