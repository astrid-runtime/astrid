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
    tokio::time::timeout(budget, start).await.unwrap().unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());

    release.send(()).unwrap();
    tokio::time::timeout(budget, finish).await.unwrap().unwrap();
}
