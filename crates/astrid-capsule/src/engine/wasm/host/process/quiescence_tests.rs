use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use crate::engine::ExecutionEngine;
use crate::engine::wasm::{PrincipalInvocationTracker, WasmEngine, limits};

use super::PersistentProcessRegistry;
use super::persistent::SpawnParams;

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

    let retire = engine.quiesce_for(&principal);
    let race = async {
        // `quiesce_for` has retired admission and completed its first sweep
        // before it suspends on the outstanding operation guard.
        while tracker.begin(&principal).is_some() {
            tokio::task::yield_now().await;
        }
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
        drop(admitted);
        pid
    };
    let (_, pid) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(retire, race) })
            .await
            .expect("retirement drains the admitted operation");
    let remaining = registry.live_count(&principal);
    registry.shutdown_for(&principal);
    assert_eq!(remaining, 0, "quiescence must remove the late child");
    let pid = i32::try_from(pid).expect("test child PID fits i32");
    tokio::time::timeout(Duration::from_secs(2), async {
        while nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("retirement must terminate the late child");
}
