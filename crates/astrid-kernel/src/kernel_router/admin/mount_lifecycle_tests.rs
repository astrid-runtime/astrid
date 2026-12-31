//! Check mount retirement through the same admin handlers used by the daemon.
use super::super::test_support::mounts::{PreparedIssue, issue};
use super::super::{admin_request_method, request_authorization};
use super::*;

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_restart_routes_retired_mount_management_to_the_fresh_registry() {
    use crate::storage_mount::tests::restart_tests::mount_request_through_router;

    let (dir, kernel) = fixture().await;
    let caller = PrincipalId::default();
    let mountpoint = dir.path().join("mount");
    let lease = issue(&kernel, &caller, &mountpoint).await.unwrap();
    let revoke = mount_request_through_router(
        &kernel,
        AdminRequestKind::StorageMountRevoke {
            mount_id: lease.mount_id,
        },
    )
    .await;
    assert_success(&revoke);
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    let home = kernel.astrid_home.clone();
    kernel.shutdown(None).await;
    drop(kernel);

    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let (reopened, _) = Kernel::boot_configured_in_home(
        home,
        astrid_core::SessionId::new(),
        workspace,
        std::collections::HashMap::new(),
        astrid_core::dirs::WorkspaceLayout::default(),
        |_| Ok(Default::default()),
    )
    .await
    .unwrap();
    let missing = format!("storage mount lease {} was not found", lease.mount_id);
    for request in [
        AdminRequestKind::StorageMountStatus {
            mount_id: lease.mount_id,
        },
        AdminRequestKind::StorageMountSync {
            mount_id: lease.mount_id,
        },
        AdminRequestKind::StorageMountRevoke {
            mount_id: lease.mount_id,
        },
    ] {
        let response = mount_request_through_router(&reopened, request).await;
        assert!(
            matches!(response,AdminResponseBody::Error(ref error) if error == &missing),
            "{response:?}"
        );
    }
    reopened.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_and_deleting_a_requester_permanently_close_its_old_leases() {
    let (dir, kernel) = fixture().await;
    let operator = PrincipalId::default();
    let caller = pid("mount-user");
    assert_success(
        &super::super::test_support::dispatch_as_operator(
            &kernel,
            &operator,
            AdminRequestKind::AgentCreate {
                name: caller.to_string(),
                groups: vec![],
                grants: vec![],
                inherit_from: None,
                clone_from: None,
                allow_admin_clone: false,
            },
        )
        .await,
    );
    let mountpoint = dir.path().join("mount");
    let first = issue(&kernel, &caller, &mountpoint).await.unwrap();
    let independent = issue(&kernel, &operator, &mountpoint).await.unwrap();
    let late = PreparedIssue::begin(&kernel, &caller, &mountpoint).await;
    assert_success(
        &handlers::dispatch(
            &kernel,
            &operator,
            AdminRequestKind::AgentDisable {
                principal: caller.clone(),
            },
        )
        .await,
    );
    assert!(!kernel.storage_mounts.contains_key(&first.mount_id));
    assert!(!first.callback_path.exists());
    assert!(issue(&kernel, &caller, &mountpoint).await.is_err());
    assert!(kernel.storage_mounts.contains_key(&independent.mount_id));
    assert_success(
        &handlers::dispatch(
            &kernel,
            &operator,
            AdminRequestKind::AgentEnable {
                principal: caller.clone(),
            },
        )
        .await,
    );
    late.assert_retired().await;
    let second = issue(&kernel, &caller, &mountpoint).await.unwrap();
    let deleting = PreparedIssue::begin(&kernel, &caller, &mountpoint).await;
    assert_ne!(first.mount_id, second.mount_id);
    assert!(!kernel.storage_mounts.contains_key(&first.mount_id));
    assert_success(
        &super::super::test_support::dispatch_as_operator(
            &kernel,
            &operator,
            AdminRequestKind::AgentDelete {
                principal: caller.clone(),
            },
        )
        .await,
    );
    deleting.assert_retired().await;
    assert!(!kernel.storage_mounts.contains_key(&second.mount_id));
    assert!(!second.callback_path.exists());
    assert!(kernel.storage_mounts.contains_key(&independent.mount_id));
    crate::storage_mount::revoke_lease(&kernel, &operator, false, independent.mount_id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn disable_closes_the_captured_requester_when_its_alias_is_rebound() {
    let (dir, kernel) = fixture().await;
    let operator = PrincipalId::default();
    let caller = pid("rebound-mount-user");
    assert_success(
        &super::super::test_support::dispatch_as_operator(
            &kernel,
            &operator,
            AdminRequestKind::AgentCreate {
                name: caller.to_string(),
                groups: vec![],
                grants: vec![],
                inherit_from: None,
                clone_from: None,
                allow_admin_clone: false,
            },
        )
        .await,
    );
    let mountpoint = dir.path().join("mount");
    let old = issue(&kernel, &caller, &mountpoint).await.unwrap();
    let late = PreparedIssue::begin(&kernel, &caller, &mountpoint).await;
    let captured = kernel.principal_directory.uid_for(&caller).unwrap();
    let kind = AdminRequestKind::AgentDisable {
        principal: caller.clone(),
    };
    let context = request_authorization::AdminAuthorizationContext {
        caller: &operator,
        expected_uid: None,
        device: astrid_events::ipc::DeviceStamp::default(),
        method: admin_request_method(&kind),
        required_cap: "agent:disable",
        target_principal: Some(&caller),
        audit_params: None,
    };
    let admitted = request_authorization::authorize_admin_request(&kernel, &context, &kind)
        .await
        .expect("capture the original target during admin authorization");
    let (reached, release) = kernel.pending_mount_issues.hold_next_disable_lookup();
    let disable = {
        let kernel = Arc::clone(&kernel);
        tokio::spawn(async move { handlers::dispatch_authorized(&kernel, &admitted, kind).await })
    };
    // Capture happens before the profile write. Rebinding in this gap must
    // close that generation and leave the replacement lease published.
    tokio::time::timeout(std::time::Duration::from_secs(10), reached)
        .await
        .expect("disable must capture the requester before saving the profile")
        .expect("disable lookup pause dropped");
    kernel
        .principal_directory
        .rename(captured, &caller, pid("previous"))
        .unwrap();
    kernel
        .principal_directory
        .register(
            caller.clone(),
            astrid_core::PrincipalUid::from_bytes([0x91; 32]),
        )
        .unwrap();
    let current = issue(&kernel, &caller, &mountpoint).await.unwrap();
    release
        .send(())
        .expect("disable is waiting for the alias rebind");
    let response = disable.await.expect("disable task");
    match &response {
        AdminResponseBody::Error(message) => assert!(
            message.contains("storage mount requester changed while disabling"),
            "{message}"
        ),
        other => panic!("disable must fail closed after the alias changes, got {other:?}"),
    }
    late.assert_retired().await;
    assert!(!kernel.storage_mounts.contains_key(&old.mount_id));
    assert!(kernel.storage_mounts.contains_key(&current.mount_id));
    let profile = astrid_core::profile::PrincipalProfile::load_from_path(
        &astrid_core::profile::PrincipalProfile::path_for(&kernel.astrid_home, &caller),
    )
    .expect("replacement profile");
    assert!(
        profile.enabled,
        "rebind is visible before the profile write, so the replacement stays enabled"
    );
    crate::storage_mount::revoke_lease(&kernel, &caller, true, current.mount_id)
        .await
        .unwrap();
}
