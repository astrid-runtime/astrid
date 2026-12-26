use super::*;

// Park an independent actor at exit so the first peer can reach EOF
// while revocation still has a connection permit to drain.
async fn hold_other_callback_at_exit(
    state: &StorageMountLeaseState,
    lease: &StorageMountLeaseV1,
    deadline: std::time::Duration,
) -> Arc<WorkerTestGate> {
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.connection_exit_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let mut other = local_transport::connect(&lease.callback_path)
        .await
        .unwrap();
    let reply = tokio::time::timeout(
        deadline,
        request_v1(
            &mut other,
            &lease.lease_token,
            StorageFilesystemOperationV1::Sync,
        ),
    )
    .await
    .expect("the independent connection is serving replies");
    assert!(matches!(reply, StorageFilesystemOutcomeV1::Success(_)));
    drop(other);
    tokio::time::timeout(deadline, gate.entered.acquire())
        .await
        .expect("the independent connection reached orderly exit")
        .unwrap()
        .forget();
    // Only the actor that already captured this gate remains parked.
    *state.connection_exit_test_gate.lock().unwrap() = None;
    gate
}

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
        lease_token: lease.lease_token.clone(),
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

    // The first future already owns its pause handle. Later replies
    // can proceed without sharing that test-only pause.
    *state.reply_body_test_gate.lock().unwrap() = None;
    let other_exit = hold_other_callback_at_exit(&state, &lease, timeout).await;
    let mut revoke = std::pin::pin!(revoke_lease(&kernel, &caller, false, lease.mount_id));
    let mut byte = [0];
    let read = tokio::select! {
        early = &mut revoke => panic!("revocation acknowledged before the other actor exited: {early:?}"),
        read = tokio::time::timeout(timeout, stream.read(&mut byte)) => {
            read.expect("shutdown closed the first socket despite the other actor").unwrap()
        },
    };
    assert_eq!(read, 0, "the cancelled reply body never reached the peer");
    other_exit.release.add_permits(1);
    let receipt = tokio::time::timeout(timeout, revoke)
        .await
        .expect("revocation joined both connections")
        .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
}

#[tokio::test]
async fn revocation_closes_a_backpressured_callback_with_only_admitted_bytes() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let path = "backpressure.bin";
    assert_eq!(
        callback(&lease, &lease.lease_token, create(path)).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    let bytes = vec![0x5a; usize::try_from(STORAGE_FILESYSTEM_MAX_IO_BYTES).unwrap()];
    assert_eq!(
        callback(
            &lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Write {
                path: path.to_owned(),
                offset: 0,
                data: bytes.clone(),
            },
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(
            STORAGE_FILESYSTEM_MAX_IO_BYTES
        ))
    );

    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let (report_pending, pending) = tokio::sync::oneshot::channel();
    *state.reply_write_pending.lock().unwrap() = Some(report_pending);
    let mut stream = local_transport::connect(&lease.callback_path)
        .await
        .unwrap();
    let request = StorageFilesystemRequestV2 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V2,
        request_id: "backpressured-reply".to_owned(),
        lease_token: lease.lease_token,
        operation: StorageFilesystemOperationV2::Read {
            path: path.to_owned(),
            offset: 0,
            length: STORAGE_FILESYSTEM_MAX_IO_BYTES,
        },
    };
    let request_bytes = serde_json::to_vec(&request).unwrap();
    stream
        .write_all(&u32::try_from(request_bytes.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&request_bytes).await.unwrap();

    // Keep the receiver undrained until the writer has returned Pending and
    // revocation has acknowledged closure of the server side.
    let timeout = std::time::Duration::from_secs(10);
    let pending_bytes = tokio::time::timeout(timeout, pending)
        .await
        .expect("the socket writer returned Pending after sending body bytes")
        .unwrap();
    let receipt = tokio::time::timeout(
        timeout,
        revoke_lease(&kernel, &caller, true, lease.mount_id),
    )
    .await
    .expect("revocation must close the backpressured writer")
    .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);

    let response = build_response(
        StorageFilesystemReplyVersion::V2,
        request.request_id,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(bytes)),
    );
    let body = response
        .serialize_with(
            |reply| serde_json::to_vec(&reply),
            |reply| serde_json::to_vec(&reply),
        )
        .unwrap();
    let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    let mut received = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut received))
        .await
        .expect("the peer observed EOF")
        .unwrap();
    assert!(received.len() > 4, "the admitted reply included body bytes");
    assert_eq!(received.len(), frame.len() - pending_bytes);
    assert!(
        received.len() < frame.len(),
        "the pending reply did not finish"
    );
    assert!(
        frame.starts_with(&received),
        "only the admitted frame prefix arrived"
    );
}

#[tokio::test]
async fn expiry_between_read_only_admission_and_renewal_returns_stale_notice() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_read_only(&kernel, &caller, &temporary.path().join("mount")).await;
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let mut stream = local_transport::connect(&lease.callback_path)
        .await
        .unwrap();
    let timeout = std::time::Duration::from_secs(5);
    let read_only = tokio::time::timeout(
        timeout,
        request_v1_named(
            &mut stream,
            &lease.lease_token,
            "live-refusal",
            create("not-created"),
        ),
    )
    .await
    .expect("the live callback returned its read-only refusal");
    assert_eq!(
        read_only,
        StorageFilesystemOutcomeV1::fixed_mount_refusal(
            "read-only",
            "storage mount lease is read-only",
        )
    );

    state
        .expire_before_read_only_renewal
        .store(true, Ordering::Relaxed);
    // Inject expiry inside the renewal callback, after fresh admission.
    let expired_reply = tokio::time::timeout(
        timeout,
        request_v2(
            &mut stream,
            &lease.lease_token,
            "expired-refusal",
            create("not-created"),
        ),
    )
    .await
    .expect("the callback returned the fixed stale notice");
    assert!(
        !state
            .expire_before_read_only_renewal
            .load(Ordering::Relaxed)
    );
    let fixed_stale = StorageFilesystemOutcomeV1::fixed_mount_refusal("stale-lease", STALE_LEASE);
    assert_eq!(expired_reply, fixed_stale);

    let later = tokio::time::timeout(
        timeout,
        request_v1_named(
            &mut stream,
            &lease.lease_token,
            "still-expired",
            create("not-created"),
        ),
    )
    .await
    .expect("a later callback on the same stream still sees the expired lease");
    assert_eq!(later, fixed_stale);

    let receipt = tokio::time::timeout(
        timeout,
        revoke_lease(&kernel, &caller, false, lease.mount_id),
    )
    .await
    .expect("revocation drained the expired callback actor")
    .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    let mut trailing = [0_u8; 1];
    let read = tokio::time::timeout(timeout, stream.read(&mut trailing))
        .await
        .expect("the same callback socket closed when revocation acknowledged")
        .unwrap();
    assert_eq!(read, 0, "no stale reply bytes remain after revocation");
}

#[tokio::test]
async fn connection_reply_selection_keeps_only_its_own_lease_allocation() {
    use crate::storage_mount::{
        callback_service::select_reply_for_connection, lease_authority::callback::BoundReply,
    };

    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let first = issue_read_only(&kernel, &caller, &temporary.path().join("first")).await;
    let second = issue_read_only(&kernel, &caller, &temporary.path().join("second")).await;
    let first_state = Arc::clone(kernel.storage_mounts.get(&first.mount_id).unwrap().value());
    let second_state = Arc::clone(kernel.storage_mounts.get(&second.mount_id).unwrap().value());

    let outcome = StorageFilesystemOutcomeV1::fixed_mount_refusal("stale-lease", STALE_LEASE);
    let response = || {
        build_response(
            StorageFilesystemReplyVersion::V2,
            "bound-to-first".to_owned(),
            outcome.clone(),
        )
    };
    assert!(
        select_reply_for_connection(
            &second_state,
            "second-stream",
            BoundReply::new(first_state.as_ref(), response()),
        )
        .is_none()
    );
    let selected = select_reply_for_connection(
        &first_state,
        "first-stream",
        BoundReply::new(first_state.as_ref(), response()),
    )
    .expect("the issuing connection selects its own reply");
    let (stream, selected) = selected.into_parts();
    assert_eq!(stream, "first-stream");
    let (selected_lease, selected_response) = selected.into_parts();
    assert!(std::ptr::eq(selected_lease, first_state.as_ref()));
    let serialize = |reply: CallbackResponse| {
        reply
            .serialize_with(
                |frame| serde_json::to_vec(&frame),
                |frame| serde_json::to_vec(&frame),
            )
            .unwrap()
    };
    assert_eq!(serialize(selected_response), serialize(response()));

    revoke_lease(&kernel, &caller, false, first.mount_id)
        .await
        .unwrap();
    revoke_lease(&kernel, &caller, false, second.mount_id)
        .await
        .unwrap();
}
