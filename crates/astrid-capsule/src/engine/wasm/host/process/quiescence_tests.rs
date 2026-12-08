use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use crate::engine::ExecutionEngine;
use crate::engine::wasm::{PrincipalInvocationTracker, WasmEngine, limits};

use super::persistent::SpawnParams;
use super::{PersistentProcessRegistry, ProcessTracker};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiescence_reaps_a_child_registered_after_the_first_sweep() {
    let principal = astrid_core::PrincipalId::new("retired-worker").unwrap();
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let registry = Arc::new(PersistentProcessRegistry::new(
        tokio::runtime::Handle::current(),
    ));
    let manifest =
        toml::from_str("[package]\nname = 'retirement-test'\nversion = '0.0.1'").unwrap();
    let mut engine = WasmEngine::new(
        manifest,
        std::path::PathBuf::new(),
        crate::FuelLedger::default(),
        crate::FuelRateLimiter::default(),
        crate::MemoryLedger::default(),
        limits::CapsuleRuntimeLimits::default(),
        limits::HttpLimits::default(),
    );
    engine.principal_invocations = Some(Arc::clone(&tracker));
    engine.persistent_processes = Some(Arc::clone(&registry));
    engine.cancel_token = Some(tokio_util::sync::CancellationToken::new());
    let admitted = tracker
        .begin(&principal)
        .expect("operation admitted before retirement");

    engine.request_cancel_for(&principal);
    assert!(tracker.begin(&principal).is_none());
    // Registration now occurs after the first sweep by construction.
    {
        let mut command = std::process::Command::new("sh");
        command
            .arg("-c")
            .arg("sleep 30")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
        let mut command = tokio::process::Command::from(command);
        command.kill_on_drop(true);
        let mut child = command.spawn().expect("late test child");
        let pid = child.id().expect("late child pid");
        let stdout = child.stdout.take().expect("stdout pipe");
        let stderr = child.stderr.take().expect("stderr pipe");
        registry
            .spawn(SpawnParams {
                creator: principal.clone(),
                capsule_id: Arc::from("retirement-test"),
                command: "sh -c sleep 30".into(),
                os_pid: pid,
                child,
                stdout,
                stderr,
                stdin: None,
                concurrent_cap: 1,
                label: None,
                overflow: None,
                log_ring_bytes: None,
                max_lifetime_ms: None,
                idle_timeout_ms: None,
                exit_retention_ms: None,
                injection_guard: None,
                process_storage_mount: None,
            })
            .expect("register child after the first sweep");
        assert_eq!(registry.live_count(&principal), 1);
    };
    drop(admitted);
    tokio::time::timeout(
        Duration::from_secs(5),
        engine.finish_quiescence_for(&principal),
    )
    .await
    .expect("retirement drains the admitted operation");
    let remaining = registry.live_count(&principal);
    registry.shutdown_for(&principal);
    assert_eq!(remaining, 0, "quiescence must remove the late child");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiescence_kills_an_ephemeral_child_registered_after_the_first_sweep() {
    let principal = astrid_core::PrincipalId::new("retired-ephemeral").unwrap();
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let processes = Arc::new(ProcessTracker::new());
    let manifest =
        toml::from_str("[package]\nname = 'retirement-test'\nversion = '0.0.1'").unwrap();
    let mut engine = WasmEngine::new(
        manifest,
        std::path::PathBuf::new(),
        crate::FuelLedger::default(),
        crate::FuelRateLimiter::default(),
        crate::MemoryLedger::default(),
        limits::CapsuleRuntimeLimits::default(),
        limits::HttpLimits::default(),
    );
    engine.principal_invocations = Some(Arc::clone(&tracker));
    engine.process_tracker = Some(Arc::clone(&processes));
    engine.cancel_token = Some(tokio_util::sync::CancellationToken::new());
    let admitted = tracker
        .begin(&principal)
        .expect("admitted before retirement");

    engine.request_cancel_for(&principal);
    assert!(tracker.begin(&principal).is_none());
    let mut child = {
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
        let mut child = tokio::process::Command::from(command);
        child.kill_on_drop(true);
        let child = child.spawn().expect("late ephemeral child");
        let pid = child.id().expect("late child PID");
        processes.register_for_principal(pid, principal.clone(), None);
        child
    };
    drop(admitted);
    tokio::time::timeout(
        Duration::from_secs(5),
        engine.finish_quiescence_for(&principal),
    )
    .await
    .expect("retirement drains the admitted operation");
    let waited = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    if waited.is_err() {
        let _ = child.kill().await;
    }
    assert!(
        matches!(waited, Ok(Ok(status)) if !status.success()),
        "quiescence must kill the late child"
    );
}

#[tokio::test]
async fn instance_quiescence_joins_an_ephemeral_store_drop() {
    check_instance_process_cleanup(false).await;
}

#[tokio::test]
async fn direct_unload_joins_an_ephemeral_store_drop() {
    check_instance_process_cleanup(true).await;
}

async fn check_instance_process_cleanup(unload: bool) {
    use std::collections::VecDeque;
    use std::future::{Future as _, poll_fn};
    use std::sync::Mutex;
    use std::task::Poll;

    use super::managed::ManagedProcess;

    let principal = astrid_core::PrincipalId::new("non-view-ephemeral").unwrap();
    let runtime = tokio::runtime::Handle::current();
    let processes = Arc::new(ProcessTracker::new());
    let manifest =
        toml::from_str("[package]\nname = 'retirement-test'\nversion = '0.0.1'").unwrap();
    let mut engine = WasmEngine::new(
        manifest,
        std::path::PathBuf::new(),
        crate::FuelLedger::default(),
        crate::FuelRateLimiter::default(),
        crate::MemoryLedger::default(),
        limits::CapsuleRuntimeLimits::default(),
        limits::HttpLimits::default(),
    );
    engine.process_tracker = Some(Arc::clone(&processes));

    let child = tokio::process::Command::new("sleep")
        .arg("30")
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    processes.register_for_principal(pid, principal.clone(), None);
    let (cleanup_started, started) = tokio::sync::oneshot::channel();
    let (release_cleanup, release) = tokio::sync::oneshot::channel::<()>();
    let mount = crate::context::ProcessStorageMount::new_async(
        std::path::PathBuf::new(),
        std::path::PathBuf::new(),
        move || {
            Box::pin(async move {
                let _ = cleanup_started.send(());
                let _ = release.await;
            })
        },
    );
    let mut table = wasmtime::component::ResourceTable::new();
    table
        .push(ManagedProcess {
            child: Some(child),
            retirement: Some((runtime, Arc::clone(&processes))),
            stdout_buf: Arc::new(Mutex::new(VecDeque::new())),
            stderr_buf: Arc::new(Mutex::new(VecDeque::new())),
            command: "sleep".into(),
            creator: principal,
            injection_guard: None,
            process_storage_mount: Some(mount),
        })
        .unwrap();
    drop(table);
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();

    let drain = async {
        if unload {
            engine.unload().await.unwrap();
        } else {
            engine.quiesce_all().await;
        }
    };
    tokio::pin!(drain);
    assert!(poll_fn(|cx| Poll::Ready(drain.as_mut().poll(cx).is_pending())).await);
    let pid = nix::unistd::Pid::from_raw(i32::try_from(pid).unwrap());
    assert_eq!(
        nix::sys::signal::kill(pid, None),
        Err(nix::errno::Errno::ESRCH)
    );
    release_cleanup.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .unwrap();
    assert!(!processes.has_active());
}
