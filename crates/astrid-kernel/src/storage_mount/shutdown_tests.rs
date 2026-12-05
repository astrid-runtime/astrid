use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orderly_shutdown_joins_a_mount_worker_after_its_waiter_is_cancelled() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let mount = |path: &'static str| {
        issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadWrite,
            "test-provider".to_owned(),
            temporary.path().join(path),
        )
    };
    let first = mount("first").await.unwrap();
    let second = mount("second").await.unwrap();
    assert_eq!(
        callback(&first, &first.lease_token, create("in-flight.bin")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    let state = Arc::clone(kernel.storage_mounts.get(&first.mount_id).unwrap().value());
    let peer = Arc::clone(kernel.storage_mounts.get(&second.mount_id).unwrap().value());
    let gate = hold_worker(&state);
    let wait = start_worker(
        WorkerCase::CancelledWrite,
        Arc::clone(&kernel),
        Arc::clone(&state),
        caller.clone(),
        first.lease_token.clone(),
    );
    let deadline = std::time::Duration::from_secs(5);
    tokio::time::timeout(deadline, gate.entered.acquire())
        .await
        .expect("mount worker entered")
        .unwrap()
        .forget();
    wait.abort();
    assert!(wait.await.unwrap_err().is_cancelled());

    let closing = Arc::clone(&kernel);
    let shutdown = tokio::spawn(async move { closing.shutdown(None).await });
    let mut peer_closed = peer.shutdown_tx.subscribe();
    let sealed = tokio::time::timeout(deadline, peer_closed.wait_for(|closed| *closed))
        .await
        .is_ok_and(|result| result.is_ok());
    let worker_still_running = state.in_flight_mutations.load(Ordering::Acquire) == 1;
    let finished = shutdown.is_finished();
    gate.release.add_permits(1);
    assert!(
        sealed,
        "the peer lease must be sealed before the held worker drains"
    );
    assert!(worker_still_running && !finished);
    tokio::time::timeout(deadline, shutdown)
        .await
        .unwrap()
        .unwrap();
    assert!(kernel.storage_mounts.is_empty());
    assert!(!local_transport::endpoint_is_present(&first.callback_path).unwrap());
    assert!(!local_transport::endpoint_is_present(&second.callback_path).unwrap());
    assert!(matches!(mount("late").await, Err(reason) if reason.contains("shutting down")));
}
