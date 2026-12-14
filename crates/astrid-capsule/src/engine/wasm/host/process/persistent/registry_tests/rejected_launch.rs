use std::future::{Future as _, poll_fn};
use std::task::Poll;

use super::{Duration, PersistentProcessRegistry, PrincipalId, params, spawn_raw};
use crate::engine::wasm::host::process::ErrorCode;

#[tokio::test]
async fn shutdown_waits_for_a_reserved_launch_rejected_after_sealing() {
    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let (exit_started, observing_exit) = tokio::sync::oneshot::channel();
    let (release_exit, exit_release) = tokio::sync::oneshot::channel();
    *registry.rejected_exit.lock().unwrap() = Some(super::super::entry::RejectedExitGate {
        started: exit_started,
        release: exit_release,
    });
    let launch = registry
        .reserve_launch()
        .expect("reserve before creating a child");
    let principal = PrincipalId::new("reject-owner").unwrap();
    let (child, stdout, stderr, pid) = spawn_raw("exec sleep 30");
    let mut spawn = params(&principal, "cap", child, stdout, stderr, pid, 1);
    let child_pid = nix::unistd::Pid::from_raw(i32::try_from(pid).expect("child pid"));
    let (started, mut cleanup_started) = tokio::sync::oneshot::channel();
    let (release, cleanup_release) = tokio::sync::oneshot::channel();
    spawn.process_storage_mount = Some(crate::context::ProcessStorageMount::new_async(
        std::path::PathBuf::new(),
        std::path::PathBuf::new(),
        move || {
            Box::pin(async move {
                let _ = started.send(nix::sys::signal::kill(child_pid, None));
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

    tokio::time::timeout(Duration::from_secs(5), observing_exit)
        .await
        .expect("retirement starts exit observation")
        .expect("exit observation gate");
    assert!(matches!(
        cleanup_started.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    assert!(poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx).is_pending())).await);
    release_exit.send(()).expect("release exit observation");

    let child_at_cleanup = tokio::time::timeout(Duration::from_secs(5), cleanup_started)
        .await
        .expect("retirement reaches cleanup")
        .expect("cleanup callback");
    assert_eq!(child_at_cleanup, Err(nix::errno::Errno::ESRCH));
    assert!(poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx).is_pending())).await);
    release.send(()).expect("release cleanup");
    tokio::time::timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("shutdown waits through cleanup");
}
