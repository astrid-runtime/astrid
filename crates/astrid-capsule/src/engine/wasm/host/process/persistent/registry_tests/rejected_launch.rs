use std::future::{Future as _, poll_fn};
use std::task::Poll;

use super::{Duration, PersistentProcessRegistry, PrincipalId, params, spawn_raw};
use crate::engine::wasm::host::process::ErrorCode;

#[tokio::test]
async fn shutdown_waits_for_a_reserved_launch_rejected_after_sealing() {
    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let launch = registry
        .reserve_launch()
        .expect("reserve before creating a child");
    let principal = PrincipalId::new("reject-owner").unwrap();
    let (child, stdout, stderr, pid) = spawn_raw("exec sleep 30");
    let mut spawn = params(&principal, "cap", child, stdout, stderr, pid, 1);
    let (started, cleanup_started) = tokio::sync::oneshot::channel();
    let (release, cleanup_release) = tokio::sync::oneshot::channel();
    spawn.process_storage_mount = Some(crate::context::ProcessStorageMount::new_async(
        std::path::PathBuf::new(),
        std::path::PathBuf::new(),
        move || {
            Box::pin(async move {
                let _ = started.send(());
                let _ = cleanup_release.await;
            })
        },
    ));

    let shutdown = registry.shutdown_and_wait();
    tokio::pin!(shutdown);
    assert!(poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx).is_pending())).await);
    assert!(matches!(
        registry.reserve_launch(),
        Err(ErrorCode::Cancelled)
    ));
    assert!(matches!(launch.publish(spawn), Err(ErrorCode::Cancelled)));

    tokio::time::timeout(Duration::from_secs(5), cleanup_started)
        .await
        .expect("retirement reaches cleanup")
        .expect("cleanup callback");
    assert!(poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx).is_pending())).await);
    release.send(()).expect("release cleanup");
    tokio::time::timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("shutdown waits through cleanup");
}
