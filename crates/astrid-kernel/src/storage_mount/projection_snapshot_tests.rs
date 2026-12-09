//! Native projection retirement snapshot regressions.

use super::*;

#[tokio::test]
async fn foreign_shared_row_refuses_retirement_before_sealing_any_lease() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let mount = |name| {
        issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "snapshot-identity-test".to_owned(),
            temporary.path().join(name),
        )
    };
    let workspace = mount("workspace").await.unwrap();
    let shared = mount("shared").await.unwrap();
    let foreign = mount("foreign").await.unwrap();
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
