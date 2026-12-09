//! Shutdown custody of undelivered process projections.

use super::*;

#[tokio::test(flavor = "current_thread")]
async fn undelivered_mount_cleanup_survives_owning_runtime_drop() {
    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let baseline = Arc::strong_count(&kernel);
    let kernel_during_cleanup = Arc::downgrade(&kernel);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let mount = astrid_capsule::context::ProcessStorageMount::new_async(
        "workspace".into(),
        "owner".into(),
        move || {
            Box::pin(async move {
                assert!(
                    kernel_during_cleanup.upgrade().is_some(),
                    "teardown must start while the kernel is alive"
                );
                started_tx.send(()).expect("cleanup start");
                release_rx.await.expect("cleanup release");
                assert!(
                    kernel_during_cleanup.upgrade().is_some(),
                    "teardown must finish while the kernel is alive"
                );
                finished_tx.send(()).expect("cleanup finish");
            })
        },
    );

    let worker_kernel = Arc::clone(&kernel);
    let work = kernel
        .runtime_work
        .admit_owned()
        .expect("admit undelivered mount");
    // Build and drop the launching runtime on a blocking thread. Keep the
    // result buffered until that runtime can no longer run cleanup.
    let receive = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("owning runtime");
        let (send, receive) = tokio::sync::oneshot::channel();
        assert!(
            send.send(PendingMount::new(
                mount,
                worker_kernel,
                work,
                runtime.handle().clone(),
            ))
            .is_ok(),
            "queue undelivered mount"
        );
        drop(runtime);
        receive
    })
    .await
    .expect("owning runtime dropped");
    drop(receive);

    let budget = std::time::Duration::from_secs(3);
    tokio::time::timeout(budget, started_rx)
        .await
        .expect("cleanup starts after the owning runtime is gone")
        .expect("start signal");
    assert_eq!(
        Arc::strong_count(&kernel),
        baseline + 1,
        "teardown must hold the kernel until cleanup finishes"
    );
    let mut drain = std::pin::pin!(kernel.runtime_work.close());
    std::future::poll_fn(|cx| {
        assert!(
            drain.as_mut().poll(cx).is_pending(),
            "the shutdown permit must stay held until cleanup finishes"
        );
        std::task::Poll::Ready(())
    })
    .await;
    release_tx.send(()).expect("release cleanup");
    tokio::time::timeout(budget, drain)
        .await
        .expect("the permit is released once cleanup finishes");
    finished_rx.await.expect("cleanup finished");
    assert_eq!(
        Arc::strong_count(&kernel),
        baseline,
        "the kernel is released once, after cleanup"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn claiming_a_mount_releases_only_its_own_shutdown_admission() {
    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let mount_work = kernel.runtime_work.admit_owned().expect("mount admission");
    let peer_work = kernel.runtime_work.admit_owned().expect("peer admission");
    let (cleanup_tx, mut cleanup_rx) = tokio::sync::oneshot::channel();
    let mount = astrid_capsule::context::ProcessStorageMount::new(
        "workspace".into(),
        "owner".into(),
        move || {
            cleanup_tx.send(()).expect("cleanup observed");
        },
    );
    let pending = PendingMount::new(
        mount,
        Arc::clone(&kernel),
        mount_work,
        tokio::runtime::Handle::current(),
    );
    let returned = pending.claim();
    assert_eq!(returned.workspace_root, std::path::Path::new("workspace"));
    assert_eq!(returned.home_root, std::path::Path::new("owner"));
    assert_eq!(
        cleanup_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty),
        "claim must transfer teardown custody with the mount"
    );

    let mut drain = std::pin::pin!(kernel.runtime_work.close());
    std::future::poll_fn(|cx| {
        assert!(drain.as_mut().poll(cx).is_pending(), "peer still has work");
        std::task::Poll::Ready(())
    })
    .await;
    drop(peer_work);
    tokio::time::timeout(std::time::Duration::from_secs(3), drain)
        .await
        .expect("claim must have released its admission");
    returned.close_async().await;
    cleanup_rx
        .await
        .expect("delivered mount closes exactly once");
}

#[test]
fn cleanup_channel_transfers_or_returns_the_original_custody() {
    let mount = Box::new(7_u8);
    let admission = Arc::new(13_u8);
    let mount_address = std::ptr::from_ref(mount.as_ref());

    let (send, receive) = std::sync::mpsc::channel();
    let (mount, retained_admission) =
        send_to_cleanup_worker(&send, false, (mount, Arc::clone(&admission)))
            .expect("unready worker must not take custody");
    assert!(std::ptr::eq(mount_address, mount.as_ref()));
    assert!(Arc::ptr_eq(&admission, &retained_admission));
    assert!(matches!(
        receive.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));

    let (send, receive) = std::sync::mpsc::channel();
    drop(receive);
    let (mount, recovered_admission) =
        send_to_cleanup_worker(&send, true, (mount, Arc::clone(&admission)))
            .expect("disconnected cleanup channel must return custody");
    assert!(std::ptr::eq(mount_address, mount.as_ref()));
    assert!(Arc::ptr_eq(&admission, &recovered_admission));

    let (send, receive) = std::sync::mpsc::channel();
    assert!(send_to_cleanup_worker(&send, true, (mount, recovered_admission)).is_none());
    let (mount, delivered_admission) = receive.recv().expect("cleanup worker acquired custody");
    assert!(std::ptr::eq(mount_address, mount.as_ref()));
    assert!(Arc::ptr_eq(&admission, &delivered_admission));
}

#[tokio::test(flavor = "current_thread")]
async fn cleanup_runtime_start_failure_keeps_fallback_counted() {
    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let mount = astrid_capsule::context::ProcessStorageMount::new_async(
        "workspace".into(),
        "owner".into(),
        move || {
            Box::pin(async move {
                started_tx.send(()).expect("fallback cleanup started");
                release_rx.await.expect("fallback cleanup released");
            })
        },
    );
    let work = kernel.runtime_work.admit_owned().expect("mount admission");
    schedule_undelivered_mount(
        mount,
        Arc::clone(&kernel),
        work,
        &tokio::runtime::Handle::current(),
        || {
            Err(std::io::Error::other(
                "injected cleanup runtime startup failure",
            ))
        },
    );

    let budget = std::time::Duration::from_secs(3);
    tokio::time::timeout(budget, started_rx)
        .await
        .expect("fallback cleanup starts")
        .expect("startup notification");
    let mut drain = std::pin::pin!(kernel.runtime_work.close());
    std::future::poll_fn(|cx| {
        assert!(
            drain.as_mut().poll(cx).is_pending(),
            "fallback still owns admission"
        );
        std::task::Poll::Ready(())
    })
    .await;

    release_tx.send(()).expect("release fallback cleanup");
    tokio::time::timeout(budget, drain)
        .await
        .expect("fallback releases admission after cleanup");
}

#[tokio::test(flavor = "current_thread")]
async fn lost_fallback_executor_reports_interrupted_projection_cleanup() {
    use astrid_storage::principal_state::RuntimeLifecycleGuard;

    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let finalizer = RuntimeLifecycleGuard::acquire(&home).expect("runtime lifecycle guard");
    let kernel = crate::test_kernel_with_home(home).await;
    let work = kernel.runtime_work.admit_owned().expect("mount admission");
    let worker_kernel = Arc::clone(&kernel);
    let mount = astrid_capsule::context::ProcessStorageMount::new(
        "workspace".into(),
        "owner".into(),
        || {},
    );

    tokio::task::spawn_blocking(move || {
        let fallback = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("fallback runtime");
        schedule_undelivered_mount(mount, worker_kernel, work, fallback.handle(), || {
            Err(std::io::Error::other(
                "injected cleanup runtime startup failure",
            ))
        });
        // The queued fallback is destroyed without ever being polled.
        drop(fallback);
    })
    .await
    .expect("fallback runtime dropped");

    let pending = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        kernel.shutdown_retain_pending(None),
    )
    .await
    .expect("shutdown must finish draining")
    .expect("retain finalization custody");
    let receipt = pending
        .handoff_for_finalization()
        .expect("finalization receipt");
    let error = finalizer
        .finish_retained(receipt)
        .expect_err("lost cleanup is reported");
    assert!(
        error
            .to_string()
            .contains("process storage projection cleanup was interrupted"),
        "{error}"
    );
}

#[tokio::test]
async fn unsuccessful_projection_teardown_records_interruption_before_draining() {
    use super::super::{
        CachedProcessProjection, ProcessProjectionKey, ProjectionMap, projection_mount,
    };
    use astrid_storage::principal_state::RuntimeLifecycleGuard;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let finalizer = RuntimeLifecycleGuard::acquire(&home).expect("runtime lifecycle guard");
    let kernel = crate::test_kernel_with_home(home).await;
    let admission = CleanupAdmission::new(
        Arc::clone(&kernel),
        kernel.runtime_work.admit_owned().expect("mount admission"),
    );
    let principal_uid = astrid_core::PrincipalUid::from_bytes([0x61; 32]);
    let key = ProcessProjectionKey {
        principal_uid,
        owner: super::super::StateOwner::Principal(principal_uid),
        branch: astrid_core::WorkspaceUid::from_bytes([0x62; 16]),
        read_write: true,
    };
    let projection = Arc::new(CachedProcessProjection {
        observe_providers: Box::new(|| Ok(())),
        workspace_mountpoint: temporary.path().join("workspace"),
        home_mountpoint: temporary.path().join("owner"),
        fleet_shared_mountpoint: None,
        refs: AtomicU64::new(1),
        closing: AtomicBool::new(false),
        cleanup_failed: AtomicBool::new(false),
        cleanup: Arc::new(|| Box::pin(async { false })),
    });
    let cache = Arc::new(tokio::sync::Mutex::new(ProjectionMap::from([(
        key,
        Arc::clone(&projection),
    )])));
    let mount = projection_mount(Arc::clone(&projection), Arc::clone(&cache), key);

    await_undelivered_mount(mount, admission).await;
    assert!(projection.cleanup_failed.load(Ordering::Acquire));
    assert!(projection.closing.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(
        cache
            .lock()
            .await
            .get(&key)
            .expect("retain failed projection"),
        &projection
    ));

    let shutdown = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        kernel.shutdown_retain_pending(None),
    )
    .await
    .expect("cleanup releases admission")
    .expect("retain shutdown custody");
    let receipt = shutdown
        .handoff_for_finalization()
        .expect("finalization receipt");
    let error = finalizer
        .finish_retained(receipt)
        .expect_err("shutdown reports failed projection cleanup");
    assert!(
        error
            .to_string()
            .contains("process storage projection cleanup was interrupted"),
        "{error}"
    );
}

#[tokio::test]
async fn cancelled_cleanup_waiter_keeps_worker_counted_after_handoff() {
    let temporary = tempfile::tempdir().expect("temporary runtime home");
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let admission = CleanupAdmission::new(
        Arc::clone(&kernel),
        kernel.runtime_work.admit_owned().expect("mount admission"),
    );
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();
    let mount = astrid_capsule::context::ProcessStorageMount::new_async(
        "workspace".into(),
        "owner".into(),
        move || {
            Box::pin(async move {
                started_tx.send(()).expect("cleanup started");
                release_rx.await.expect("cleanup released");
                completed_tx.send(()).expect("cleanup completed");
            })
        },
    );

    let budget = std::time::Duration::from_secs(3);
    let cleanup = tokio::spawn(await_undelivered_mount(mount, admission));
    tokio::time::timeout(budget, started_rx)
        .await
        .expect("cleanup worker accepted custody")
        .expect("cleanup start signal");
    cleanup.abort();
    assert!(cleanup.await.expect_err("waiter cancelled").is_cancelled());
    let mut drain = std::pin::pin!(kernel.runtime_work.close());
    std::future::poll_fn(|cx| {
        assert!(
            drain.as_mut().poll(cx).is_pending(),
            "shutdown must still count the detached callback"
        );
        std::task::Poll::Ready(())
    })
    .await;

    release_tx
        .send(())
        .expect("detached callback still owns teardown");
    tokio::time::timeout(budget, completed_rx)
        .await
        .expect("detached cleanup finishes")
        .expect("cleanup completion signal");
    tokio::time::timeout(budget, drain)
        .await
        .expect("completed callback releases its admission");
    assert!(
        !kernel
            .projection_cleanup_interrupted
            .load(std::sync::atomic::Ordering::Acquire),
        "completed cleanup must not report interruption"
    );
}
