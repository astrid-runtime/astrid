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
