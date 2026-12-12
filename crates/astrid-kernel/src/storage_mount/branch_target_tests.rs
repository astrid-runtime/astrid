use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn internal_workspace_branch_lease_fixes_branch_target() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    let caller = PrincipalId::default();
    let (user, identity) = crate::bootstrap_cli_root_user(&kernel.identity_store, &home)
        .await
        .unwrap();
    crate::bootstrap_cli_root_ownership(
        kernel.ownership_store().as_ref(),
        &kernel.principal_directory,
        user,
        identity,
    )
    .await
    .unwrap();
    let uid = kernel.principal_directory.uid_for(&caller).unwrap();
    let replaced = astrid_core::PrincipalUid::from_bytes([0xEE; 32]);
    {
        use astrid_capsule::context::ProcessStorageMountBroker as _;
        let broker = KernelProcessStorageMountBroker::new(Arc::downgrade(&kernel));
        assert!(broker.mount_for(&caller, replaced).await.is_err());
        assert!(kernel.storage_mounts.is_empty());
    }
    let denied = issue_bound_lease(
        &kernel,
        caller.clone(),
        LeaseAuthority::Process(replaced),
        StorageProviderViewV1::Principal(caller.clone()),
        astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerSubtree {
            prefix: "home".into(),
        },
        StorageProviderAccessV1::ReadWrite,
        "owner-test".to_owned(),
        temporary.path().join("owner-mount"),
    )
    .await
    .expect_err("process lease must match the admitted UID");
    assert_eq!(denied, "process projection owner changed");
    assert!(kernel.storage_mounts.is_empty());
    let owner = astrid_storage::StateOwner::Principal(uid);
    let store = kernel.principal_store.clone().unwrap();
    let branches = astrid_storage::WorkspaceBranchStore::new(store.content());
    let workspace = astrid_core::WorkspaceUid::random();
    branches
        .begin_for_uid_at(
            &owner,
            uid,
            workspace,
            astrid_storage::ContentName::new("workspace/default").unwrap(),
        )
        .unwrap();

    let foreign_workspace = astrid_core::WorkspaceUid::random();
    branches
        .begin_for_uid_at(
            &owner,
            astrid_core::PrincipalUid::from_bytes([0x99; 32]),
            foreign_workspace,
            astrid_storage::ContentName::new("workspace/default").unwrap(),
        )
        .unwrap();
    let foreign_error = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        astrid_core::storage_filesystem::StorageFilesystemTargetV1::WorkspaceBranch {
            workspace: foreign_workspace,
        },
        StorageProviderAccessV1::ReadWrite,
        "foreign-branch-test".to_owned(),
        temporary.path().join("foreign-branch-mount"),
    )
    .await
    .expect_err("caller-scoped branch lease must reject another UID's branch");
    assert!(foreign_error.contains("not bound to the authenticated principal"));

    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        astrid_core::storage_filesystem::StorageFilesystemTargetV1::WorkspaceBranch { workspace },
        StorageProviderAccessV1::ReadWrite,
        "internal-branch-test".to_owned(),
        temporary.path().join("branch-mount"),
    )
    .await
    .unwrap();
    let target = kernel
        .storage_mounts
        .get(&lease.mount_id)
        .expect("internal branch lease is registered")
        .issued
        .scope
        .target;
    assert!(matches!(
        target,
        LeaseTarget::WorkspaceBranch(actual_owner, actual_workspace)
            if StateOwner::from(actual_owner) == owner && actual_workspace == workspace
    ));
    assert_eq!(
        callback(&lease, &lease.lease_token, create("branch.txt")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    assert_eq!(
        callback(
            &lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Write {
                path: "branch.txt".to_owned(),
                offset: 0,
                data: b"promoted branch bytes".to_vec(),
            },
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(21))
    );
    assert_eq!(
        callback(
            &lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Sync,
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    assert!(
        branches
            .read(
                &owner,
                workspace,
                &astrid_storage::content::ContentName::new("branch.txt".to_owned()).unwrap(),
            )
            .unwrap()
            .is_some()
    );
    revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap();
    branches.promote(&owner, workspace).unwrap();
    assert_eq!(
        store
            .content()
            .read(
                &owner,
                &astrid_storage::content::ContentName::new(
                    "workspace/default/branch.txt".to_owned()
                )
                .unwrap(),
            )
            .unwrap(),
        Some(b"promoted branch bytes".to_vec())
    );

    let rollback_workspace = astrid_core::WorkspaceUid::random();
    branches
        .begin_for_uid_at(
            &owner,
            uid,
            rollback_workspace,
            astrid_storage::ContentName::new("workspace/default").unwrap(),
        )
        .unwrap();
    let rollback_lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        astrid_core::storage_filesystem::StorageFilesystemTargetV1::WorkspaceBranch {
            workspace: rollback_workspace,
        },
        StorageProviderAccessV1::ReadWrite,
        "rollback-branch-test".to_owned(),
        temporary.path().join("rollback-branch-mount"),
    )
    .await
    .unwrap();
    assert_eq!(
        callback(
            &rollback_lease,
            &rollback_lease.lease_token,
            create("rolled-back.txt"),
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    revoke_lease(&kernel, &caller, false, rollback_lease.mount_id)
        .await
        .unwrap();
    branches.rollback(&owner, rollback_workspace).unwrap();
    assert_eq!(
        store
            .content()
            .read(
                &owner,
                &astrid_storage::content::ContentName::new(
                    "workspace/default/rolled-back.txt".to_owned()
                )
                .unwrap(),
            )
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn lease_management_follows_the_requester_uid_through_alias_reassignment() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let alias = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&alias).unwrap();
    let lease = issue_lease(
        &kernel,
        alias.clone(),
        false,
        StorageProviderViewV1::Principal(alias.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "requester-test".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let renamed = PrincipalId::new("renamed-requester").unwrap();
    kernel
        .principal_directory
        .rename(uid, &alias, renamed.clone())
        .unwrap();
    kernel
        .principal_directory
        .register(
            alias.clone(),
            astrid_core::PrincipalUid::from_bytes([0x42; 32]),
        )
        .unwrap();

    assert!(lease_status(&kernel, &alias, false, lease.mount_id).is_err());
    assert!(
        sync_lease(&kernel, &alias, false, lease.mount_id)
            .await
            .is_err()
    );
    assert!(
        revoke_lease(&kernel, &alias, false, lease.mount_id)
            .await
            .is_err()
    );
    assert!(lease_status(&kernel, &renamed, false, lease.mount_id).is_ok());
    assert!(lease_status(&kernel, &alias, true, lease.mount_id).is_ok());
    revoke_lease(&kernel, &renamed, false, lease.mount_id)
        .await
        .unwrap();
    assert!(kernel.storage_mounts.is_empty());
}
