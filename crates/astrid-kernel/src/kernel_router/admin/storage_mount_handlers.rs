//! Authenticated management handlers for native storage mount leases.

use std::sync::Arc;

use astrid_core::PrincipalId;
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};

use crate::kernel_router::AuthorizedRequest;

mod authority;

pub(super) async fn dispatch(
    kernel: &Arc<crate::Kernel>,
    caller: &PrincipalId,
    authorization: Option<&AuthorizedRequest>,
    request: AdminRequestKind,
) -> AdminResponseBody {
    let (grants, captured) = authority::dispatch_authority(authorization, |approved| {
        let check = approved.capability_check();
        let grants = authority::grants_for(Some(&check), astrid_capabilities::CapabilityCheck::has);
        (grants, approved.mount_requester.map(|uid| uid.0))
    });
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
            crate::storage_mount::render_management_result(
                crate::storage_mount::lease_status(
                    kernel,
                    caller,
                    grants.allows_cross_owner(false),
                    mount_id,
                ),
                AdminResponseBody::Success,
                AdminResponseBody::Error,
            )
        },
        AdminRequestKind::StorageMountSync { mount_id } => {
            let Some(sync) = authority::start_mutation(
                captured,
                mount_id,
                &grants,
                |requester, id, cross_owner| {
                    crate::storage_mount::sync_admitted_lease(
                        kernel,
                        caller,
                        requester,
                        cross_owner,
                        id,
                    )
                },
            ) else {
                return AdminResponseBody::Error(
                    "storage mount sync requires captured requester authorization".to_owned(),
                );
            };
            authority::sync_response(
                sync.await,
                |synced| AdminResponseBody::Success(serde_json::json!({ "mount_id": synced })),
                AdminResponseBody::Error,
            )
        },
        AdminRequestKind::StorageMountRevoke { mount_id } => {
            let Some(revoke) = authority::start_mutation(
                captured,
                mount_id,
                &grants,
                |requester, id, cross_owner| {
                    crate::storage_mount::revoke_admitted_lease(
                        kernel,
                        caller,
                        requester,
                        cross_owner,
                        id,
                    )
                },
            ) else {
                return AdminResponseBody::Error(
                    "storage mount revoke requires captured requester authorization".to_owned(),
                );
            };
            authority::revoke_response(
                revoke.await,
                crate::storage_mount::MountRevocation::mount_id,
                |id| AdminResponseBody::Success(serde_json::json!({ "mount_id": id })),
                AdminResponseBody::Error,
            )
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
            mount_requester: Some(crate::kernel_router::MountRequester(None)),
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
        super::super::seed_operator(&kernel).await;
        let lease = issue_admin_mount(&kernel, &owner, temporary.path()).await;
        let retained = lease.resource_path.join("retained");
        std::fs::write(&retained, b"keep").unwrap();
        let blocked = super::super::dispatch_as_operator(
            &kernel,
            &owner,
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

        let self_revoke = super::super::dispatch_as_operator(
            &kernel,
            &owner,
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

        let absent = super::super::dispatch_as_operator(
            &kernel,
            &owner,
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
            expected_uid: Some(previous),
            effect_target: None,
            device_revocation: None,
            profile_modify_target: None,
            device_registration: None,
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

        authorization.expected_uid = Some(replacement);
        authorization.mount_requester = Some(MountRequester(Some(replacement)));
        let synced = dispatch(&kernel, &caller, Some(&authorization), sync()).await;
        assert!(matches!(synced, AdminResponseBody::Success(value)
            if value["mount_id"] == serde_json::json!(lease.mount_id)));
        let unrelated = issue_admin_mount(&kernel, &caller, temporary.path()).await;

        let allowed = dispatch(&kernel, &caller, Some(&authorization), request()).await;
        assert!(matches!(allowed, AdminResponseBody::Success(value)
            if value["mount_id"] == serde_json::json!(lease.mount_id)));
        assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
        assert_unrelated_mount_survives_revoke(
            &kernel,
            &caller,
            &authorization,
            unrelated.mount_id,
        )
        .await;
    }

    async fn assert_unrelated_mount_survives_revoke(
        kernel: &Arc<crate::Kernel>,
        caller: &PrincipalId,
        authorization: &AuthorizedRequest,
        mount_id: astrid_core::storage_provider::StorageMountId,
    ) {
        assert!(kernel.storage_mounts.contains_key(&mount_id));
        let unrelated_sync = dispatch(
            kernel,
            caller,
            Some(authorization),
            AdminRequestKind::StorageMountSync { mount_id },
        )
        .await;
        assert!(matches!(unrelated_sync, AdminResponseBody::Success(value)
            if value["mount_id"] == serde_json::json!(mount_id)));
        let cleanup = dispatch(
            kernel,
            caller,
            Some(authorization),
            AdminRequestKind::StorageMountRevoke { mount_id },
        )
        .await;
        assert!(matches!(cleanup, AdminResponseBody::Success(_)));
    }
}
