use super::ProcessStorageMount;

#[tokio::test]
async fn mount_cleanup_survives_cancellation_of_its_waiter() {
    let (started, start) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let (finished, finish) = tokio::sync::oneshot::channel();
    let mount = ProcessStorageMount::new_async("workspace".into(), "home".into(), move || {
        Box::pin(async move {
            started.send(()).unwrap();
            wait.await.unwrap();
            finished.send(()).unwrap();
        })
    });

    let waiter = tokio::spawn(mount.close_async());
    let budget = std::time::Duration::from_secs(3);
    expect_cleanup_signal(
        tokio::time::timeout(budget, start).await,
        "process mount cleanup start",
        budget,
    );
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());

    release.send(()).unwrap();
    expect_cleanup_signal(
        tokio::time::timeout(budget, finish).await,
        "process mount cleanup completion",
        budget,
    );
}

#[tokio::test]
#[should_panic(expected = "mount teardown panic")]
async fn close_propagates_a_cleanup_panic_to_its_waiter() {
    let mount = ProcessStorageMount::new("workspace".into(), "home".into(), || {
        panic!("mount teardown panic");
    });

    mount.close_async().await;
}

#[test]
fn cleanup_panic_preserves_its_payload_and_drops_the_worker_runtime() {
    use super::process_storage_mount::execute_mount_cleanup;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("worker runtime");
    let (retained, released) = std::sync::mpsc::channel::<()>();
    runtime.spawn(async move {
        std::future::pending::<()>().await;
        drop(retained);
    });
    let outcome = execute_mount_cleanup(
        runtime,
        Box::new(|| Box::pin(async { std::panic::panic_any("cleanup panic payload") })),
    );
    let payload = outcome.expect_err("cleanup panic is reported");
    assert_eq!(
        payload.downcast_ref::<&str>(),
        Some(&"cleanup panic payload")
    );
    assert_eq!(
        released.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    );
}

#[test]
fn mount_drop_cleanup_survives_a_caller_runtime_that_never_polls() {
    let (finished, completion) = std::sync::mpsc::channel();
    let mount = ProcessStorageMount::new("workspace".into(), "home".into(), move || {
        finished.send(()).expect("report cleanup");
    });

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("caller runtime");
    {
        let _entered = runtime.enter();
        drop(mount);
    }
    // A task submitted to the caller's runtime never gets a poll.
    drop(runtime);

    let budget = std::time::Duration::from_secs(3);
    expect_std_signal(completion.recv_timeout(budget), "independent cleanup");
}

#[test]
fn mount_cleanup_survives_drop_of_the_caller_runtime() {
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let mount = ProcessStorageMount::new_async("workspace".into(), "home".into(), move || {
        Box::pin(async move {
            started_tx
                .send(())
                .expect("process mount cleanup start signal");
            release_rx.await.expect("process mount cleanup release");
            finished_tx
                .send(())
                .expect("process mount cleanup completion signal");
        })
    });

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("caller runtime");
    runtime.spawn(mount.close_async());
    expect_std_signal(
        started_rx.recv_timeout(std::time::Duration::from_secs(3)),
        "process mount cleanup start",
    );

    let (dropped_tx, dropped_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(runtime);
        let _ = dropped_tx.send(());
    });
    expect_std_signal(
        dropped_rx.recv_timeout(std::time::Duration::from_secs(3)),
        "caller runtime drop",
    );

    release_tx
        .send(())
        .expect("process mount cleanup release channel closed");
    expect_std_signal(
        finished_rx.recv_timeout(std::time::Duration::from_secs(3)),
        "process mount cleanup completion",
    );
}

fn expect_std_signal(result: Result<(), std::sync::mpsc::RecvTimeoutError>, step: &str) {
    match result {
        Ok(()) => {},
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("{step} failed: timed out after 3s");
        },
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("{step} failed: channel closed");
        },
    }
}

fn expect_cleanup_signal(
    result: Result<Result<(), tokio::sync::oneshot::error::RecvError>, tokio::time::error::Elapsed>,
    step: &str,
    budget: std::time::Duration,
) {
    match result {
        Ok(Ok(())) => {},
        Ok(Err(_)) => panic!("{step} failed: channel closed"),
        Err(_) => panic!("{step} failed: timed out after {budget:?}"),
    }
}
