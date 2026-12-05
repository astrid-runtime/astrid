use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scratch_stronger_shutdown_regression() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let first = issue_read_only(&kernel, &caller, &root.path().join("mount-a")).await;
    let second = issue_read_only(&kernel, &caller, &root.path().join("mount-b")).await;
    let first_state = Arc::clone(kernel.storage_mounts.get(&first.mount_id).unwrap().value());
    let second_state = Arc::clone(kernel.storage_mounts.get(&second.mount_id).unwrap().value());
    let first_gate = hold_worker(&first_state);
    let second_gate = hold_worker(&second_state);
    let read = |lease: StorageMountLeaseV1, name: &'static str| {
        tokio::spawn(async move {
            callback(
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
    let first_read = read(first, "scratch-a.txt");
    let second_read = read(second, "scratch-b.txt");
    let deadline = std::time::Duration::from_secs(5);
    for gate in [&first_gate, &second_gate] {
        tokio::time::timeout(deadline, gate.entered.acquire())
            .await
            .expect("mount worker entered")
            .unwrap()
            .forget();
    }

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
    let store_open = kernel.kv.exists("scratch-probe", "scratch-probe").await;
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
    tokio::time::timeout(deadline, first_read)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(deadline, second_read)
        .await
        .unwrap()
        .unwrap();
}
