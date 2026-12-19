//! Native projection retirement snapshot regressions.

use super::*;

async fn issue_projection_test_lease(
    kernel: &Arc<Kernel>,
    root: &Path,
    name: &str,
) -> StorageMountLeaseV1 {
    issue_lease(
        kernel,
        PrincipalId::default(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "projection-retirement-test".to_owned(),
        root.join(name),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn foreign_shared_row_refuses_retirement_before_sealing_any_lease() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let workspace = issue_projection_test_lease(&kernel, temporary.path(), "workspace").await;
    let shared = issue_projection_test_lease(&kernel, temporary.path(), "shared").await;
    let foreign = issue_projection_test_lease(&kernel, temporary.path(), "foreign").await;
    let state = |id| Arc::clone(kernel.storage_mounts.get(&id).unwrap().value());
    let workspace_state = state(workspace.mount_id);
    let shared_state = state(shared.mount_id);
    let foreign_state = state(foreign.mount_id);

    {
        let _issues = kernel.pending_mount_issues.lock();
        kernel
            .storage_mounts
            .insert(shared.mount_id, Arc::clone(&foreign_state));
    }
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        retire_projection_mounts(&kernel, workspace.mount_id, None, Some(shared.mount_id)),
    )
    .await;
    let preserved =
        [workspace_state, Arc::clone(&shared_state), foreign_state].map(|lease| lease.is_live());

    {
        let _issues = kernel.pending_mount_issues.lock();
        kernel.storage_mounts.insert(shared.mount_id, shared_state);
    }
    let cleaned = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        retire_projection_mounts(
            &kernel,
            workspace.mount_id,
            Some(foreign.mount_id),
            Some(shared.mount_id),
        ),
    )
    .await;
    cleaned
        .expect("the restored snapshot must drain")
        .expect("the restored snapshot must retire");

    assert_eq!(
        refused.expect("foreign registry row must refuse without waiting"),
        Err(format!(
            "storage mount registry row {} has a different lease identity",
            shared.mount_id
        )),
    );
    assert_eq!(preserved, [true; 3], "a partial snapshot sealed a lease");
}

#[tokio::test]
async fn projection_retirement_reports_cleanup_failure_after_draining_later_roles() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let workspace = issue_projection_test_lease(&kernel, temporary.path(), "workspace").await;
    let home = issue_projection_test_lease(&kernel, temporary.path(), "home").await;
    let shared = issue_projection_test_lease(&kernel, temporary.path(), "shared").await;
    let workspace_state = Arc::clone(
        kernel
            .storage_mounts
            .get(&workspace.mount_id)
            .unwrap()
            .value(),
    );

    let retained = workspace.resource_path.join("unfamiliar");
    std::fs::write(&retained, b"preserve").unwrap();
    let retired = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        retire_projection_mounts(
            &kernel,
            workspace.mount_id,
            Some(home.mount_id),
            Some(shared.mount_id),
        ),
    )
    .await
    .expect("retirement must finish despite a cleanup failure");
    let error = retired.expect_err("workspace cleanup must report the retained directory");
    assert!(error.contains("clean up storage mount"), "{error}");
    assert!(!workspace_state.is_live());
    assert!(Arc::ptr_eq(
        kernel
            .storage_mounts
            .get(&workspace.mount_id)
            .unwrap()
            .value(),
        &workspace_state
    ));
    assert_eq!(std::fs::read(&retained).unwrap(), b"preserve");
    for lease in [&home, &shared] {
        assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
        assert!(!lease.resource_path.exists());
    }

    std::fs::remove_file(retained).unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        retire_projection_mounts(
            &kernel,
            workspace.mount_id,
            Some(home.mount_id),
            Some(shared.mount_id),
        ),
    )
    .await
    .expect("retry must finish")
    .expect("retained workspace cleanup must succeed on retry");
    assert!(!kernel.storage_mounts.contains_key(&workspace.mount_id));
    assert!(!workspace.resource_path.exists());
}
