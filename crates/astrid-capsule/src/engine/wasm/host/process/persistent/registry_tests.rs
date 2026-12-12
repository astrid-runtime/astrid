//! Integration tests for `PersistentProcessRegistry` against REAL child
//! processes (no sandbox wrap — these exercise the registry's lifecycle:
//! reader tasks, the monitor task, ownership re-checks, caps, and reaping).

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use astrid_core::principal::PrincipalId;

use super::{ErrorCode, PersistentProcessRegistry, SpawnParams};

/// Spawn a real child running `sh -c <script>`, in its own process group
/// (mirroring the production sandboxed path), with stdout/stderr piped.
fn spawn_raw(
    script: &str,
) -> (
    tokio::process::Child,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
    u32,
) {
    let mut std_cmd = std::process::Command::new("sh");
    std_cmd
        .arg("-c")
        .arg(script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        std_cmd.process_group(0);
    }
    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn().expect("spawn test child");
    let pid = child.id().expect("child pid");
    let stdout = child.stdout.take().expect("stdout pipe");
    let stderr = child.stderr.take().expect("stderr pipe");
    (child, stdout, stderr, pid)
}

#[allow(clippy::too_many_arguments)]
fn params(
    creator: &PrincipalId,
    capsule: &str,
    child: tokio::process::Child,
    stdout: tokio::process::ChildStdout,
    stderr: tokio::process::ChildStderr,
    os_pid: u32,
    concurrent_cap: usize,
) -> SpawnParams {
    SpawnParams {
        creator: creator.clone(),
        capsule_id: Arc::from(capsule),
        command: "sh -c <test>".to_string(),
        os_pid,
        child,
        stdout,
        stderr,
        stdin: None,
        concurrent_cap,
        label: None,
        overflow: None,
        log_ring_bytes: None,
        max_lifetime_ms: None,
        idle_timeout_ms: None,
        exit_retention_ms: None,
        injection_guard: None,
        process_storage_mount: None,
    }
}

/// Like [`spawn_raw`] but with stdin PIPED — the keep-stdin-open path. Returns
/// the write end so the test can hand it to the registry as the retained pipe.
fn spawn_raw_stdin(
    script: &str,
) -> (
    tokio::process::Child,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
    tokio::process::ChildStdin,
    u32,
) {
    let mut std_cmd = std::process::Command::new("sh");
    std_cmd
        .arg("-c")
        .arg(script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        std_cmd.process_group(0);
    }
    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn().expect("spawn test child");
    let pid = child.id().expect("child pid");
    let stdout = child.stdout.take().expect("stdout pipe");
    let stderr = child.stderr.take().expect("stderr pipe");
    let stdin = child.stdin.take().expect("stdin pipe");
    (child, stdout, stderr, stdin, pid)
}

/// Poll the (draining) log reader until `needle` shows up on stdout, or the
/// ~2 s bound elapses; returns the accumulated stdout for the caller to assert
/// on. `read_logs` drains, so we accumulate across polls. This replaces a fixed
/// sleep that would race the reader tasks against the child's echo+flush — flaky
/// under slow CI, needlessly slow on fast machines. Returns the instant the
/// marker lands. Used only for output from a *live* child; post-exit reads stay
/// on a one-shot `read_logs` since `wait()` already fenced the flush.
async fn drain_stdout_until(
    reg: &PersistentProcessRegistry,
    id: &str,
    principal: &PrincipalId,
    capsule: &str,
    needle: &str,
) -> String {
    let mut stdout = String::new();
    for _ in 0..200 {
        if let Ok(logs) = reg.read_logs(id, principal, capsule) {
            stdout.push_str(&logs.stdout);
            if stdout.contains(needle) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stdout
}

#[tokio::test]
async fn spawn_wait_read_and_owner_isolation() {
    let reg = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();

    let (child, so, se, pid) = spawn_raw("echo hello; echo oops 1>&2; exit 0");
    let id = reg
        .spawn(params(&alice, "cap-a", child, so, se, pid, 8))
        .expect("spawn-persistent");

    // Visible to the owner+capsule, invisible to anyone else (no oracle).
    assert!(reg.status(&id, &alice, "cap-a").is_ok());
    assert!(reg.status(&id, &bob, "cap-a").is_err());
    assert!(reg.status(&id, &alice, "cap-b").is_err());
    assert!(reg.status("not-a-real-id", &alice, "cap-a").is_err());

    // `status` / `list` return the reattach id (the WIT `process-info.id`),
    // not an empty string — otherwise `list-processes` can't be used to
    // recover ids.
    assert_eq!(reg.status(&id, &alice, "cap-a").unwrap().id, id);
    let listed = reg.list(&alice, "cap-a", None);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id);

    // Wait for exit (bounded) — code 0.
    let exit = reg
        .wait(&id, &alice, "cap-a", Duration::from_secs(5))
        .await
        .expect("wait");
    assert_eq!(exit.exit_code, Some(0));

    // Let the reader tasks drain the final bytes, then read (drain).
    tokio::time::sleep(Duration::from_millis(200)).await;
    let logs = reg.read_logs(&id, &alice, "cap-a").expect("read-logs");
    assert!(logs.stdout.contains("hello"), "stdout: {:?}", logs.stdout);
    assert!(logs.stderr.contains("oops"), "stderr: {:?}", logs.stderr);
    assert!(!logs.running);

    // Exited but retained → still resolvable; release reaps it.
    assert!(matches!(
        reg.release(&id, &alice, "cap-b"),
        Err(ErrorCode::NoSuchProcess)
    ));
    assert!(reg.status(&id, &alice, "cap-a").is_ok());
    assert!(matches!(
        reg.release(&id, &bob, "cap-a"),
        Err(ErrorCode::NoSuchProcess)
    ));
    assert!(
        reg.status_many(std::slice::from_ref(&id), &alice, "cap-b")
            .is_empty()
    );
    assert_eq!(
        reg.status_many(std::slice::from_ref(&id), &alice, "cap-a")[0].id,
        id
    );
    reg.release(&id, &alice, "cap-a").expect("release");
    reg.release(&id, &alice, "cap-a").expect("already removed");
    assert!(reg.status(&id, &alice, "cap-a").is_err());
}

#[tokio::test]
async fn retirement_removes_all_owned_capsules_and_preserves_foreign_entries() {
    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();
    let register = |owner: &PrincipalId, capsule: &str| {
        let (child, stdout, stderr, pid) = spawn_raw("exit 0");
        registry
            .spawn(params(owner, capsule, child, stdout, stderr, pid, 3))
            .expect("register child")
    };
    let first = register(&alice, "shared");
    let other = register(&bob, "shared");
    let second = register(&alice, "another");

    registry.shutdown_for(&alice);
    registry.shutdown_for(&alice);
    for (token, capsule) in [(first, "shared"), (second, "another")] {
        assert!(matches!(
            registry.status(&token, &alice, capsule),
            Err(ErrorCode::NoSuchProcess)
        ));
    }
    let exit = registry
        .wait(&other, &bob, "shared", Duration::from_secs(5))
        .await
        .expect("foreign child remains registered");
    assert_eq!(exit.exit_code, Some(0));
    registry.release(&other, &bob, "shared").unwrap();
}

#[tokio::test]
async fn graceful_shutdown_detaches_every_token_and_finishes_its_monitor() {
    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let mut children = Vec::new();
    for name in ["alice", "bob"] {
        let owner = PrincipalId::new(name).unwrap();
        let (child, stdout, stderr, pid) = spawn_raw("exec sleep 30");
        let token = registry
            .spawn(params(&owner, "shared", child, stdout, stderr, pid, 1))
            .expect("register child");
        let exit = registry.lock()[&registry.key_of(&token)].exit_rx.clone();
        assert!(exit.borrow().is_none());
        children.push((owner, token, exit));
    }
    tokio::time::timeout(Duration::from_secs(5), registry.shutdown_and_wait())
        .await
        .expect("shutdown joins the selected monitors");
    registry.shutdown();
    for (owner, token, exit) in children {
        assert!(matches!(
            registry.status(&token, &owner, "shared"),
            Err(ErrorCode::NoSuchProcess)
        ));
        assert!(exit.borrow().is_some(), "monitor observed child exit");
    }
}

#[tokio::test]
async fn concurrent_cap_enforced_and_stop_reaps() {
    // macOS regression: constructing the real Wasmtime engine installs its
    // process-wide trap handler. The registry must still be able to spawn and
    // reap children afterward without the trap-handler thread aborting the
    // daemon (#1502).
    #[cfg(target_os = "macos")]
    let _engine = crate::engine::wasm::build_wasmtime_engine().expect("wasmtime engine");

    let reg = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let p = PrincipalId::new("alice").unwrap();

    // cap = 1: first long-runner takes the only live slot.
    let (c1, o1, e1, pid1) = spawn_raw("sleep 30");
    let id1 = reg
        .spawn(params(&p, "cap", c1, o1, e1, pid1, 1))
        .expect("first spawn");

    assert!(matches!(
        reg.release(&id1, &p, "cap"),
        Err(ErrorCode::InvalidInput)
    ));

    // Second spawn must be rejected with `quota`.
    let (c2, o2, e2, pid2) = spawn_raw("sleep 30");
    let err = reg
        .spawn(params(&p, "cap", c2, o2, e2, pid2, 1))
        .expect_err("cap should reject");
    assert!(
        matches!(
            err,
            crate::engine::wasm::bindings::astrid::process1_1_0::host::ErrorCode::Quota
        ),
        "expected Quota, got {err:?}"
    );

    // Stop the first (SIGTERM kills `sleep`) → removes the id, frees the slot.
    let exit = reg.stop(&id1, &p, "cap", None).await.expect("stop");
    // Killed by signal OR a non-zero code, never a clean 0.
    assert_ne!(exit.exit_code, Some(0));
    assert!(reg.status(&id1, &p, "cap").is_err());

    // Slot freed: a fresh spawn now succeeds under cap = 1.
    let (c3, o3, e3, pid3) = spawn_raw("sleep 30");
    let id3 = reg
        .spawn(params(&p, "cap", c3, o3, e3, pid3, 1))
        .expect("third spawn after slot freed");
    reg.stop(&id3, &p, "cap", None).await.expect("cleanup stop");

    // Unix signal trap handling must remain functional after child-process
    // lifecycle work, not merely avoid the Mach-port handler abort.
    #[cfg(target_os = "macos")]
    {
        let module = wasmtime::Module::new(
            &_engine,
            r#"(module (func (export "answer") (result i32) i32.const 42))"#,
        )
        .expect("test module");
        let mut store = wasmtime::Store::new(&_engine, ());
        store.set_fuel(10_000).expect("test fuel");
        store.set_epoch_deadline(1);
        let instance = wasmtime::Linker::new(&_engine)
            .instantiate_async(&mut store, &module)
            .await
            .expect("instantiate after child cleanup");
        let answer = instance
            .get_typed_func::<(), i32>(&mut store, "answer")
            .expect("answer export")
            .call_async(&mut store, ())
            .await
            .expect("guest call after child cleanup");
        assert_eq!(answer, 42);
    }
}

#[tokio::test]
async fn read_since_is_non_draining_with_cursor() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::{LogCursor, LogStream};

    let reg = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let p = PrincipalId::new("alice").unwrap();
    let (child, so, se, pid) = spawn_raw("printf 'abcXYZ'; exit 0");
    let id = reg
        .spawn(params(&p, "cap", child, so, se, pid, 8))
        .expect("spawn");
    reg.wait(&id, &p, "cap", Duration::from_secs(5))
        .await
        .expect("wait");
    tokio::time::sleep(Duration::from_millis(200)).await;

    // First non-draining read from the start.
    let chunk = reg
        .read_since(
            &id,
            &p,
            "cap",
            LogStream::Stdout,
            &LogCursor { token: None },
            3,
        )
        .expect("read-since");
    assert_eq!(chunk.data, b"abc");
    assert_eq!(chunk.bytes_dropped, 0);

    // Resume from the returned cursor — non-draining, so a second read with a
    // FRESH cursor still sees the whole stream (nothing was consumed).
    let chunk2 = reg
        .read_since(&id, &p, "cap", LogStream::Stdout, &chunk.next, 100)
        .expect("read-since 2");
    assert_eq!(chunk2.data, b"XYZ");
    assert!(chunk2.drained_eof);

    let from_start = reg
        .read_since(
            &id,
            &p,
            "cap",
            LogStream::Stdout,
            &LogCursor { token: None },
            100,
        )
        .expect("read-since from start again");
    assert_eq!(from_start.data, b"abcXYZ"); // never drained

    reg.release(&id, &p, "cap").expect("release");
}

#[tokio::test]
async fn write_stdin_delivers_survives_reset_and_close_eofs() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::ErrorCode;

    let reg = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();

    // A child that echoes each stdin line back on stdout and EXITS when stdin
    // closes (`read` fails at EOF, ending the loop). `sh`'s builtin `echo`
    // writes unbuffered, so each line surfaces on stdout immediately.
    let (child, so, se, stdin, pid) =
        spawn_raw_stdin("while IFS= read -r line; do echo \"got:$line\"; done");
    let spawn_params = SpawnParams {
        creator: alice.clone(),
        capsule_id: Arc::from("cap"),
        command: "sh -c <stdin-echo>".to_string(),
        os_pid: pid,
        child,
        stdout: so,
        stderr: se,
        // keep-stdin-open: the registry retains the write end off-instance.
        stdin: Some(stdin),
        concurrent_cap: 8,
        label: None,
        overflow: None,
        log_ring_bytes: None,
        max_lifetime_ms: None,
        idle_timeout_ms: None,
        exit_retention_ms: None,
        injection_guard: None,
        process_storage_mount: None,
    };
    let id = reg
        .spawn(spawn_params)
        .expect("spawn-persistent with stdin");

    // Over-cap write is rejected before any I/O.
    assert!(matches!(
        reg.write_stdin(&id, &alice, "cap", &vec![0u8; super::MAX_STDIN_WRITE + 1])
            .await,
        Err(ErrorCode::TooLarge)
    ));

    // First write reaches the retained pipe; the child echoes it.
    let n = reg
        .write_stdin(&id, &alice, "cap", b"hello\n")
        .await
        .expect("write 1");
    assert_eq!(n, 6);
    let stdout = drain_stdout_until(&reg, &id, &alice, "cap", "got:hello").await;
    assert!(stdout.contains("got:hello"), "stdout: {stdout:?}");

    // The second write is a standalone by-id call needing ONLY (registry, id) —
    // no per-instance state — so it stands in for a write issued from a
    // DIFFERENT pooled instance after an instance reset. The pipe lives in the
    // host-owned registry, so it still reaches the same child.
    let n2 = reg
        .write_stdin(&id, &alice, "cap", b"world\n")
        .await
        .expect("write 2 (post-reset)");
    assert_eq!(n2, 6);
    let stdout = drain_stdout_until(&reg, &id, &alice, "cap", "got:world").await;
    assert!(stdout.contains("got:world"), "stdout: {stdout:?}");

    // A foreign principal cannot write — no oracle.
    assert!(matches!(
        reg.write_stdin(&id, &bob, "cap", b"x\n").await,
        Err(ErrorCode::NoSuchProcess)
    ));

    // close-stdin → child observes EOF → the read loop ends → clean exit.
    reg.close_stdin(&id, &alice, "cap").expect("close-stdin");
    let exit = reg
        .wait(&id, &alice, "cap", Duration::from_secs(5))
        .await
        .expect("wait after close-stdin");
    assert_eq!(exit.exit_code, Some(0), "child exits cleanly on stdin EOF");

    // Writing after close is rejected — the pipe is gone.
    assert!(matches!(
        reg.write_stdin(&id, &alice, "cap", b"late\n").await,
        Err(ErrorCode::Closed)
    ));

    reg.release(&id, &alice, "cap").expect("release");
}

#[cfg(unix)]
#[test]
fn group_signal_fallback_uses_the_same_positive_pid_and_signal() {
    use super::signal_target::{DeliveryError, deliver};
    use std::cell::RefCell;

    for (pid, group_ok) in [(0, false), (u32::MAX, false), (73, true), (73, false)] {
        let calls = RefCell::new(Vec::new());
        let result = deliver(
            pid,
            15u8,
            |p, s| {
                calls.borrow_mut().push(("group", p, s));
                group_ok
            },
            |p, s| {
                calls.borrow_mut().push(("process", p, s));
                Err(7u8)
            },
        );
        let observed = calls.into_inner();
        match pid {
            0 => {
                assert!(matches!(result, Err(DeliveryError::Closed)));
                assert!(observed.is_empty());
            },
            u32::MAX => {
                assert!(matches!(result, Err(DeliveryError::InvalidPid)));
                assert!(observed.is_empty());
            },
            _ if group_ok => {
                assert!(result.is_ok());
                assert_eq!(observed, [("group", 73, 15)]);
            },
            _ => {
                assert!(matches!(result, Err(DeliveryError::Send(7))));
                assert_eq!(observed, [("group", 73, 15), ("process", 73, 15)]);
            },
        }
    }
    let fallback = deliver(
        73,
        15u8,
        |_, _| false,
        |pid, signal| {
            assert_eq!((pid, signal), (73, 15));
            Ok::<(), u8>(())
        },
    );
    assert!(fallback.is_ok());
}

#[test]
fn token_collision_never_replaces_another_child() {
    use std::cell::Cell;
    use std::collections::HashMap;

    for fresh_at_end in [false, true] {
        let mut entries = HashMap::from([(7u8, (42u8, "existing"))]);
        let draws = Cell::new(0u8);
        let result = super::publication::publish(
            &mut entries,
            "pending",
            |attempt| {
                assert_eq!(attempt, draws.get());
                draws.set(attempt + 1);
                attempt
            },
            |attempt| if fresh_at_end && *attempt == 8 { 9 } else { 7 },
            |token, child| (*token, child),
        );
        assert_eq!(draws.get(), 9);
        assert_eq!(entries[&7], (42, "existing"));
        if fresh_at_end {
            assert_eq!(result, Ok(8));
            assert_eq!(entries[&9], (8, "pending"));
            assert_eq!(entries.len(), 2);
        } else {
            assert_eq!(result, Err("pending"));
            assert_eq!(entries.len(), 1);
        }
    }
}

#[tokio::test]
async fn cancelled_blocked_stdin_write_closes_the_checked_out_pipe() {
    let reg = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("blocked-writer").unwrap();
    let (child, stdout, stderr, stdin, pid) = spawn_raw_stdin("sleep 30");
    let mut spawn_params = params(&principal, "cap", child, stdout, stderr, pid, 1);
    spawn_params.stdin = Some(stdin);
    let id = reg
        .spawn(spawn_params)
        .expect("spawn child with unread stdin");

    // The child never reads stdin. A write larger than the pipe buffer must
    // remain pending until cancellation drops its future.
    {
        let data = vec![0u8; super::MAX_STDIN_WRITE];
        let write = reg.write_stdin(&id, &principal, "cap", &data);
        tokio::pin!(write);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut write)
                .await
                .is_err(),
            "unread child stdin must leave the write pending"
        );
    }

    let core = reg.resolve(&id, &principal, "cap").unwrap().core;
    assert!(
        !core.lock().unwrap().stdin_open,
        "dropped write must publish a closed stdin"
    );
    assert!(matches!(
        reg.write_stdin(&id, &principal, "cap", b"retry").await,
        Err(super::ErrorCode::Closed)
    ));
    reg.shutdown_for(&principal);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_stdin_write_unblocks_when_its_principal_is_cancelled() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::{ErrorCode, Host as _};
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    let runtime = tokio::runtime::Handle::current();
    let registry = Arc::new(PersistentProcessRegistry::new(runtime.clone()));
    let principal = PrincipalId::new("blocked-host-writer").unwrap();
    let (child, stdout, stderr, stdin, pid) = spawn_raw_stdin("sleep 30");
    let mut spawn_params = params(&principal, "cap", child, stdout, stderr, pid, 1);
    spawn_params.stdin = Some(stdin);
    let id = registry
        .spawn(spawn_params)
        .expect("spawn child with unread stdin");
    let core = registry.resolve(&id, &principal, "cap").unwrap().core;

    let mut state = minimal_host_state(runtime);
    state.principal = principal.clone();
    state.capsule_id = astrid_capsule_types::CapsuleId::from_static("cap");
    state.persistent_processes = Arc::clone(&registry);
    let cancel = state.cancel_token.clone();
    let write = tokio::task::spawn_blocking(move || {
        state.write_stdin(id, vec![0u8; super::MAX_STDIN_WRITE])
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if core.lock().unwrap().stdin.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("host write checked out stdin before retirement");
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), write)
        .await
        .expect("cancelled host write must not stall retirement")
        .expect("host task joins");
    assert!(matches!(result, Err(ErrorCode::Cancelled)));
    assert!(!core.lock().unwrap().stdin_open);
    registry.shutdown_for(&principal);
}

#[tokio::test]
async fn instance_shutdown_joins_removed_process_cleanup_across_a_cancelled_waiter() {
    use std::future::{Future as _, poll_fn};
    use std::task::Poll;

    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("non-view-caller").unwrap();
    let (child, stdout, stderr, pid) = spawn_raw("sleep 30");
    let mut spawn_params = params(&principal, "cap", child, stdout, stderr, pid, 1);

    let (cleanup_started, started) = tokio::sync::oneshot::channel();
    let (release_cleanup, released) = tokio::sync::oneshot::channel::<()>();
    spawn_params.process_storage_mount = Some(crate::context::ProcessStorageMount::new_async(
        std::path::PathBuf::new(),
        std::path::PathBuf::new(),
        move || {
            Box::pin(async move {
                let _ = cleanup_started.send(());
                let _ = released.await;
            })
        },
    ));
    let id = registry.spawn(spawn_params).unwrap();
    let resolved = registry.resolve(&id, &principal, "cap").unwrap();
    registry.shutdown_for(&principal);
    assert!(registry.resolve(&id, &principal, "cap").is_err());
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();

    {
        let wait = registry.shutdown_and_wait();
        tokio::pin!(wait);
        assert!(poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx).is_pending())).await);
    }
    let retry = registry.shutdown_and_wait();
    tokio::pin!(retry);
    assert!(poll_fn(|cx| Poll::Ready(retry.as_mut().poll(cx).is_pending())).await);
    release_cleanup.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), &mut retry)
        .await
        .unwrap();
    assert!(resolved.exit_rx.borrow().is_some());
}

#[tokio::test]
async fn engine_unload_retries_the_retained_persistent_monitor_drain() {
    use crate::engine::ExecutionEngine as _;
    use std::future::{Future as _, poll_fn};
    use std::task::Poll;

    let registry = Arc::new(PersistentProcessRegistry::new(
        tokio::runtime::Handle::current(),
    ));
    let mut engine = crate::engine::wasm::WasmEngine::new(
        toml::from_str("[package]\nname = 'unload-drain'\nversion = '0.0.1'").unwrap(),
        std::path::PathBuf::new(),
        crate::FuelLedger::default(),
        crate::FuelRateLimiter::default(),
        crate::MemoryLedger::default(),
        crate::engine::wasm::limits::CapsuleRuntimeLimits::default(),
        crate::engine::wasm::limits::HttpLimits::default(),
    );
    engine.persistent_processes = Some(Arc::clone(&registry));
    let principal = PrincipalId::new("unload-drain").unwrap();
    let (child, stdout, stderr, pid) = spawn_raw("sleep 30");
    let mut spawn_params = params(&principal, "cap", child, stdout, stderr, pid, 1);
    let (cleanup_started, started) = tokio::sync::oneshot::channel();
    let (release_cleanup, released) = tokio::sync::oneshot::channel::<()>();
    spawn_params.process_storage_mount = Some(crate::context::ProcessStorageMount::new_async(
        std::path::PathBuf::new(),
        std::path::PathBuf::new(),
        move || {
            Box::pin(async move {
                let _ = cleanup_started.send(());
                let _ = released.await;
            })
        },
    ));
    registry.spawn(spawn_params).unwrap();
    registry.shutdown_for(&principal);
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();

    {
        let unload = engine.unload();
        tokio::pin!(unload);
        assert!(poll_fn(|cx| Poll::Ready(unload.as_mut().poll(cx).is_pending())).await);
    }
    assert!(
        engine
            .persistent_processes
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, &registry))
    );
    {
        let retry = engine.unload();
        tokio::pin!(retry);
        assert!(poll_fn(|cx| Poll::Ready(retry.as_mut().poll(cx).is_pending())).await);
        release_cleanup.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), &mut retry)
            .await
            .unwrap()
            .unwrap();
    }
    assert!(engine.persistent_processes.is_none());
}
