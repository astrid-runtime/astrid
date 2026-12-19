use super::ProcessStorageMount;

#[tokio::test]
async fn cancellation_before_worker_readiness_runs_the_guarded_drop_fallback() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let (completed, completion) = tokio::sync::oneshot::channel();
    let (released, release) = tokio::sync::oneshot::channel();
    let mut mount = ProcessStorageMount::new("workspace".into(), "home".into(), move || {
        completed.send(()).expect("report cleanup");
    });
    mount.retain_cleanup_guard(released, |released| {
        released.send(()).expect("report guard completion");
    });
    let (ready, readiness) = tokio::sync::oneshot::channel();
    let (callback_tx, callbacks) = std::sync::mpsc::channel();
    let (_done, result) = tokio::sync::oneshot::channel();

    let mut close = Box::pin(mount.finish_close(readiness, callback_tx, result));
    assert!(
        close
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(matches!(
        callbacks.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));

    drop(close);
    assert!(ready.send(()).is_err());
    assert!(matches!(
        callbacks.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    ));
    let budget = std::time::Duration::from_secs(3);
    expect_cleanup_signal(
        tokio::time::timeout(budget, completion).await,
        "drop fallback",
        budget,
    );
    expect_cleanup_signal(
        tokio::time::timeout(budget, release).await,
        "guard completion",
        budget,
    );
}

#[tokio::test]
async fn disconnected_ready_worker_runs_the_original_guarded_cleanup_once() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let calls = Arc::new(AtomicUsize::new(0));
    let callback_calls = Arc::clone(&calls);
    let mut mount = ProcessStorageMount::new("workspace".into(), "home".into(), move || {
        callback_calls.fetch_add(1, Ordering::SeqCst);
    });
    let (guard, completion) = tokio::sync::oneshot::channel();
    mount.retain_cleanup_guard(guard, |guard| {
        guard.send(()).expect("report original guard completion");
    });
    let (ready, readiness) = tokio::sync::oneshot::channel();
    let (send, receive) = std::sync::mpsc::channel();
    let (done, result) = tokio::sync::oneshot::channel();
    ready.send(()).unwrap();
    drop(receive);
    drop(done);

    mount.finish_close(readiness, send, result).await;

    completion
        .await
        .expect("inline cleanup completed its guard");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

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

#[tokio::test(flavor = "current_thread")]
async fn failed_drop_worker_runtime_schedules_cleanup_on_the_caller() {
    use super::process_storage_mount::schedule_drop_cleanup;

    let (completed, completion) = tokio::sync::oneshot::channel();
    let caller_thread = std::thread::current().id();
    schedule_drop_cleanup(
        Box::new(move || {
            Box::pin(async move {
                completed
                    .send(std::thread::current().id())
                    .expect("report cleanup executor");
                true
            })
        }),
        || Err(std::io::Error::other("injected worker runtime failure")),
    );

    let observed = tokio::time::timeout(std::time::Duration::from_secs(3), completion)
        .await
        .expect("fallback cleanup runs")
        .expect("fallback reports completion");
    assert_eq!(observed, caller_thread);
}

#[test]
fn cleanup_worker_reports_incomplete_teardown() {
    use super::process_storage_mount::execute_mount_cleanup;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("worker runtime");
    let report = execute_mount_cleanup(runtime, Box::new(|| Box::pin(async { false })));
    assert!(matches!(report, Ok(false)));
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
fn unavailable_drop_executors_release_guard_without_reporting_completion() {
    struct CleanupProbe {
        on_drop: std::sync::mpsc::Sender<bool>,
        finished: bool,
    }

    impl Drop for CleanupProbe {
        fn drop(&mut self) {
            let _ = self.on_drop.send(self.finished);
        }
    }

    let (on_drop, released) = std::sync::mpsc::channel();
    let (started, execution) = std::sync::mpsc::channel();
    let mut mount = ProcessStorageMount::new("workspace".into(), "home".into(), move || {
        started.send(()).expect("report cleanup execution");
    });
    mount.retain_cleanup_guard(
        CleanupProbe {
            on_drop,
            finished: false,
        },
        |mut probe| probe.finished = true,
    );
    mount.drop_with_runtime_builder(|| {
        Err(std::io::Error::other("injected worker runtime failure"))
    });

    assert!(
        !released
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("cleanup guard drops")
    );
    assert_eq!(
        execution.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    );
}

#[test]
fn mount_drop_cleanup_survives_a_caller_runtime_that_never_polls() {
    let (finished, completion) = std::sync::mpsc::channel();
    let (released, release) = std::sync::mpsc::channel();
    let mut mount = ProcessStorageMount::new("workspace".into(), "home".into(), move || {
        finished.send(()).expect("report cleanup");
    });
    mount.retain_cleanup_guard(released, |released| {
        released.send(()).expect("report guard completion");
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
    expect_std_signal(release.recv_timeout(budget), "guard completion");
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
