use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_seals_every_mount_and_drains_workers_before_storage_closes() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let first = issue_read_only(&kernel, &caller, &root.path().join("mount-a")).await;
    let second = issue_read_only(&kernel, &caller, &root.path().join("mount-b")).await;
    let first_state = Arc::clone(kernel.storage_mounts.get(&first.mount_id).unwrap().value());
    let second_state = Arc::clone(kernel.storage_mounts.get(&second.mount_id).unwrap().value());
    let first_callback = first.callback_path.clone();
    let second_callback = second.callback_path.clone();
    let first_gate = hold_worker(&first_state);
    let second_gate = hold_worker(&second_state);
    let read = |lease: StorageMountLeaseV1, name: &'static str| {
        tokio::spawn(async move {
            callback_or_closed(
                &lease,
                &lease.lease_token,
                StorageFilesystemOperationV1::Read {
                    path: name.to_owned(),
                    offset: 0,
                    length: 1,
                },
            )
            .await
        })
    };
    let first_read = read(first, "held-a.txt");
    let second_read = read(second, "held-b.txt");
    let deadline = std::time::Duration::from_secs(5);
    for gate in [&first_gate, &second_gate] {
        tokio::time::timeout(deadline, gate.entered.acquire())
            .await
            .expect("mount worker entered")
            .unwrap()
            .forget();
    }

    // Both workers are held. Every lease must be sealed before any drain waits,
    // and storage must stay open until both workers finish.
    let mut first_closed = first_state.shutdown_tx.subscribe();
    let mut second_closed = second_state.shutdown_tx.subscribe();
    let closing = Arc::clone(&kernel);
    let mut shutdown = tokio::spawn(async move { closing.shutdown(None).await });
    let sealed = tokio::time::timeout(deadline, async {
        first_closed.wait_for(|closed| *closed).await?;
        second_closed.wait_for(|closed| *closed).await?;
        Ok::<(), watch::error::RecvError>(())
    })
    .await;
    let store_open = kernel.kv.exists("shutdown-order", "probe").await;
    let pending_while_held =
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut shutdown)
            .await
            .is_err();
    first_gate.release.add_permits(1);
    second_gate.release.add_permits(1);
    assert!(
        sealed.is_ok_and(|result| result.is_ok()),
        "all leases must be sealed before draining any worker"
    );
    assert!(
        store_open.is_ok(),
        "storage was finalized before the held workers drained: {store_open:?}"
    );
    assert!(
        pending_while_held,
        "shutdown finished before the workers drained"
    );
    tokio::time::timeout(deadline, shutdown)
        .await
        .unwrap()
        .unwrap();
    for held in [first_read, second_read] {
        let outcome = tokio::time::timeout(deadline, held)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                &outcome,
                Some(StorageFilesystemOutcomeV1::Failure(error)) if error.code == "stale-lease"
            ) || outcome.is_none(),
            "a worker sealed mid-flight must not perform its effect"
        );
    }

    assert!(kernel.storage_mounts.is_empty());
    assert!(!callback_endpoint_is_present(&first_callback));
    assert!(!callback_endpoint_is_present(&second_callback));
    let rejected = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".into(),
        root.path().join("late"),
    )
    .await;
    assert!(matches!(rejected, Err(reason) if reason.contains("shutting down")));
}
