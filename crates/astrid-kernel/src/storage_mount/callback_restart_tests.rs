use super::*;

const CHILD_ROOT: &str = "ASTRID_MOUNT_REPLY_RESTART_ROOT";

async fn issue_reply_mount(root: &Path, kernel: &Arc<Kernel>) -> StorageMountLeaseV1 {
    let caller = PrincipalId::default();
    issue_lease(
        kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        root.join("mount"),
    )
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "subprocess for the callback reply restart regression"]
async fn exit_with_a_parked_callback_reply() {
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
    let home = astrid_core::dirs::AstridHome::from_path(root.join("runtime"));
    let kernel = crate::test_kernel_with_home(home).await;
    crate::kernel_router::admin::seed_operator(&kernel).await;
    let lease = issue_reply_mount(&root, &kernel).await;
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.reply_body_test_gate.lock().unwrap() = Some(Arc::clone(&gate));

    let published = root.join("issued.json");
    write_private_manifest(&published, &lease).unwrap();
    gate.entered.acquire().await.unwrap().forget();
    let mut signal = [0];
    std::io::Read::read_exact(&mut std::io::stdin(), &mut signal).unwrap();
    assert_eq!(signal, [1]);
    std::process::exit(75);
}

fn expected_sync_reply_prefix(request_id: String) -> [u8; 4] {
    let expected = build_response(
        StorageFilesystemReplyVersion::V1,
        request_id,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done),
    )
    .serialize_with(
        |reply| serde_json::to_vec(&reply),
        |reply| serde_json::to_vec(&reply),
    )
    .unwrap();
    u32::try_from(expected.len()).unwrap().to_be_bytes()
}

async fn wait_for_child_mount(
    child: &mut tokio::process::Child,
    root: &Path,
    timeout: std::time::Duration,
) -> StorageMountLeaseV1 {
    tokio::time::timeout(timeout, async {
        let published = root.join("issued.json");
        loop {
            match std::fs::read(&published) {
                Ok(bytes) => break serde_json::from_slice(&bytes).unwrap(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    assert!(child.try_wait().unwrap().is_none());
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                },
                Err(error) => panic!("read child mount lease: {error}"),
            }
        }
    })
    .await
    .expect("child publishes its callback endpoint")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_does_not_resume_a_partially_written_callback_reply() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path();
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "storage_mount::tests::callback_restart_tests::exit_with_a_parked_callback_reply",
            "--ignored",
        ])
        .env(CHILD_ROOT, root)
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let timeout = std::time::Duration::from_secs(10);
    let old = wait_for_child_mount(&mut child, root, timeout).await;
    let mut old_peer = local_transport::connect(&old.callback_path).await.unwrap();
    let request = StorageFilesystemRequestV1 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
        request_id: "old-reply".to_owned(),
        lease_token: old.lease_token.clone(),
        operation: StorageFilesystemOperationV1::Sync,
    };
    tokio::time::timeout(timeout, async {
        let bytes = serde_json::to_vec(&request).unwrap();
        old_peer
            .write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
            .await
            .unwrap();
        old_peer.write_all(&bytes).await.unwrap();
    })
    .await
    .expect("the live child received the request");

    let prefix = expected_sync_reply_prefix(request.request_id);
    let mut first = [0];
    tokio::time::timeout(timeout, old_peer.read_exact(&mut first))
        .await
        .expect("the live child made the first admitted byte readable")
        .unwrap();
    assert_eq!(first[0], prefix[0]);
    assert!(child.try_wait().unwrap().is_none());
    let mut exit_signal = child.stdin.take().unwrap();
    exit_signal.write_all(&[1]).await.unwrap();
    let exit = tokio::time::timeout(timeout, child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit.code(), Some(75));

    let home = astrid_core::dirs::AstridHome::from_path(root.join("runtime"));
    let kernel = Kernel::boot_configured_in_home(
        home,
        astrid_core::SessionId::new(),
        root.to_owned(),
        std::collections::HashMap::new(),
        astrid_core::dirs::WorkspaceLayout::default(),
        |_| Ok(Default::default()),
    )
    .await
    .unwrap()
    .0;
    assert!(!kernel.storage_mounts.contains_key(&old.mount_id));
    assert!(kernel.storage_mounts.is_empty());
    assert!(kernel.pending_mount_issues.lock().is_empty());
    super::restart_tests::assert_stale_mount_management(&kernel, old.mount_id).await;
    assert!(old.resource_path.join(LEASE_MANIFEST_NAME).is_file());
    assert!(
        std::fs::symlink_metadata(&old.callback_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    assert!(matches!(
        local_transport::connect_outcome(&old.callback_path)
            .await
            .unwrap(),
        local_transport::ConnectOutcome::Stale
    ));
    let fresh = issue_reply_mount(root, &kernel).await;
    assert_ne!(old.mount_id, fresh.mount_id);
    assert_ne!(old.callback_path, fresh.callback_path);
    super::restart_tests::assert_stale_mount_management(&kernel, old.mount_id).await;

    tokio::time::timeout(timeout, async {
        let mut fresh_peer = local_transport::connect(&fresh.callback_path).await.unwrap();
        let old_denial = request_v2(&mut fresh_peer, &old.lease_token, "stale-reply", StorageFilesystemOperationV1::Sync).await;
        assert!(matches!(old_denial, StorageFilesystemOutcomeV1::Failure(error) if error.code == "unauthorized"));
        let fresh_reply = request_v2(&mut fresh_peer, &fresh.lease_token, "fresh-reply", StorageFilesystemOperationV1::Sync).await;
        assert!(matches!(fresh_reply, StorageFilesystemOutcomeV1::Success(_)));
        for expected in &prefix[1..] {
            let mut byte = [0];
            assert_eq!(old_peer.read(&mut byte).await.unwrap(), 1);
            assert_eq!(byte[0], *expected);
        }
        assert_eq!(old_peer.read(&mut [0]).await.unwrap(), 0);
    }).await.expect("fresh replies stay on the new stream and the old stream reaches EOF");
    cleanup_resource(&old.resource_path, &old.callback_path);
}
