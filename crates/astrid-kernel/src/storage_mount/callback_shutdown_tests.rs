use super::*;

#[tokio::test]
async fn revocation_discards_a_parked_callback_reply_before_acknowledging() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.reply_body_test_gate.lock().unwrap() = Some(Arc::clone(&gate));

    let mut stream = local_transport::connect(&lease.callback_path)
        .await
        .unwrap();
    let request = StorageFilesystemRequestV1 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
        request_id: "parked-reply".to_owned(),
        lease_token: lease.lease_token,
        operation: StorageFilesystemOperationV1::Sync,
    };
    let request_bytes = serde_json::to_vec(&request).unwrap();
    stream
        .write_all(&u32::try_from(request_bytes.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&request_bytes).await.unwrap();

    let timeout = std::time::Duration::from_secs(5);
    tokio::time::timeout(timeout, gate.entered.acquire())
        .await
        .expect("the real connection actor reached the parked reply body")
        .unwrap()
        .forget();
    let response = build_response(
        StorageFilesystemReplyVersion::V1,
        request.request_id,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done),
    );
    let expected = response
        .serialize_with(
            |reply| serde_json::to_vec(&reply),
            |reply| serde_json::to_vec(&reply),
        )
        .unwrap();
    let mut prefix = [0; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut prefix))
        .await
        .expect("the peer received the admitted reply prefix")
        .unwrap();
    assert_eq!(prefix, u32::try_from(expected.len()).unwrap().to_be_bytes());

    // Leave the body future parked. Watch shutdown must drop it for retirement to finish.
    let result = tokio::time::timeout(
        timeout,
        revoke_lease(&kernel, &caller, false, lease.mount_id),
    )
    .await;
    gate.release.add_permits(1);
    let receipt = result
        .expect("revocation cancelled the parked reply and joined the connection")
        .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    let mut byte = [0];
    let read = tokio::time::timeout(timeout, stream.read(&mut byte))
        .await
        .expect("acknowledged revocation closed the peer stream")
        .unwrap();
    assert_eq!(read, 0, "the cancelled reply body never reached the peer");
}
