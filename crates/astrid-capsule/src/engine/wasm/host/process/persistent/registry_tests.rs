//! Integration tests for `PersistentProcessRegistry` against REAL child
//! processes (no sandbox wrap — these exercise the registry's lifecycle:
//! reader tasks, the monitor task, ownership re-checks, caps, and reaping).

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use astrid_core::principal::PrincipalId;

use super::{ErrorCode, PersistentProcessRegistry, SpawnParams};

mod log_eof;
#[cfg(unix)]
mod rejected_launch;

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
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let chunk = reg
                .read_since(
                    &id,
                    &p,
                    "cap",
                    LogStream::Stdout,
                    &LogCursor { token: None },
                    100,
                )
                .expect("read-since while waiting for EOF");
            if chunk.drained_eof {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stdout reaches EOF");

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
        !core.lock().unwrap().stdin.is_open(),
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
            if matches!(core.lock().unwrap().stdin, super::Stdin::Writing) {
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
    assert!(!core.lock().unwrap().stdin.is_open());
    registry.shutdown_for(&principal);
}

#[tokio::test]
async fn failed_exit_observations_are_errors() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::ErrorCode;

    let (tx, mut rx) = tokio::sync::watch::channel(None);
    let elapsed = tokio::time::timeout(Duration::ZERO, super::wait_for_exit(&mut rx)).await;
    assert!(matches!(
        super::confirmed_exit(elapsed, 42),
        Err(ErrorCode::WaitTimeout)
    ));

    drop(tx);
    let closed = super::wait_for_exit(&mut rx).await;
    assert!(matches!(
        super::confirmed_exit(Ok(closed), 42),
        Err(ErrorCode::Unknown(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn stop_timeout_keeps_the_unconfirmed_entry() {
    use super::entry::Phase;
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::ErrorCode;

    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("owner").unwrap();
    let (child, stdout, stderr, pid) = spawn_raw("exec sleep 60");
    let id = registry
        .spawn(params(&principal, "cap", child, stdout, stderr, pid, 1))
        .unwrap();
    let key = registry.resolve(&id, &principal, "cap").unwrap().key;
    // Pid 0 is refused before kill or killpg, so the real monitor and its
    // channel stay open and both deadlines have to elapse. Aborting the
    // monitor would close that channel and return before either deadline.
    registry.lock().get_mut(&key).unwrap().os_pid = 0;

    let grace = Duration::from_secs(1);
    let started = tokio::time::Instant::now();
    let result = registry.stop(&id, &principal, "cap", Some(grace)).await;
    assert!(matches!(result, Err(ErrorCode::WaitTimeout)));
    assert!(started.elapsed() >= grace + super::MAX_STOP_GRACE);
    let core = registry
        .lock()
        .get(&key)
        .expect("unconfirmed entry stays")
        .core
        .clone();
    let state = core.lock().expect("core");
    assert!(matches!(state.phase, Phase::Running));
    assert!(state.exit.is_none());
    drop(state);
    registry.shutdown();
}

/// Child placed in the leader's process group. `Drop` kills that pid only,
/// never the group, then reaps it.
#[cfg(unix)]
struct GroupMember(std::process::Child);

#[cfg(unix)]
impl GroupMember {
    fn pid(&self) -> i32 {
        i32::try_from(self.0.id()).expect("member pid")
    }

    fn alive(&self) -> bool {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(self.pid()), None).is_ok()
    }
}

/// A signalled child stays a zombie until it is waited for, so `alive` is
/// still true for a dead member. Only the child itself can tell.
#[cfg(unix)]
fn assert_member_running(member: &mut GroupMember, step: &str) {
    assert!(
        matches!(member.0.try_wait(), Ok(None)),
        "{step}: a lost monitor's process group was signalled"
    );
}

#[cfg(unix)]
impl Drop for GroupMember {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawn a process-group leader, join a second child to that group, then
/// reap the leader before the registry monitor can observe it.
#[cfg(unix)]
fn reaped_leader_with_group_member() -> (
    tokio::process::Child,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
    u32,
    GroupMember,
) {
    let (leader, stdout, stderr, leader_pid, member) = group_leader_with_member();
    let leader_nix = nix::unistd::Pid::from_raw(i32::try_from(leader_pid).expect("leader pid"));
    // Reap the leader out from under the `Child` so the monitor's wait fails
    // instead of recording an exit. Kill the pid, not the group.
    nix::sys::signal::kill(leader_nix, nix::sys::signal::Signal::SIGKILL).expect("kill leader");
    nix::sys::wait::waitpid(leader_nix, None).expect("reap leader");
    assert!(
        member.alive(),
        "reaping the leader must not signal its group"
    );
    (leader, stdout, stderr, leader_pid, member)
}

/// Spawn a process-group leader and join a second child to its group.
#[cfg(unix)]
fn group_leader_with_member() -> (
    tokio::process::Child,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
    u32,
    GroupMember,
) {
    use std::os::unix::process::CommandExt as _;

    let mut leader_cmd = std::process::Command::new("sleep");
    leader_cmd
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut leader = tokio::process::Command::from(leader_cmd);
    leader.kill_on_drop(true);
    let mut leader = leader.spawn().expect("spawn group leader");
    let leader_pid = leader.id().expect("leader pid");
    let stdout = leader.stdout.take().expect("stdout");
    let stderr = leader.stderr.take().expect("stderr");
    let leader_pgid = i32::try_from(leader_pid).expect("leader pid");

    let mut member_cmd = std::process::Command::new("sleep");
    member_cmd
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(leader_pgid);
    let member = GroupMember(member_cmd.spawn().expect("spawn group member"));
    let member_pid = nix::unistd::Pid::from_raw(member.pid());
    let pgid = nix::unistd::getpgid(Some(member_pid)).expect("member pgid");
    assert_eq!(
        pgid.as_raw(),
        leader_pgid,
        "member must share the leader group"
    );
    (leader, stdout, stderr, leader_pid, member)
}

/// A signal takes a little while to land, so keep asking the member for the
/// whole budget.
#[cfg(unix)]
async fn assert_member_keeps_running(member: &mut GroupMember, budget: Duration) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        assert_member_running(member, "within the watch window");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn lost_monitor_is_terminal_and_does_not_signal() {
    use super::entry::Phase;
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
        ErrorCode, ProcessPhase, ProcessSignal,
    };

    const LOST: &str = "persistent process monitor lost the child";

    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("owner").unwrap();
    let (child, stdout, stderr, pid, mut member) = reaped_leader_with_group_member();
    let id = registry
        .spawn(params(&principal, "cap", child, stdout, stderr, pid, 1))
        .unwrap();
    let key = registry.resolve(&id, &principal, "cap").unwrap().key;

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let phase = registry
                .resolve(&id, &principal, "cap")
                .unwrap()
                .core
                .lock()
                .unwrap()
                .phase;
            if phase == Phase::Unobserved {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("monitor wait failure becomes unobserved");

    let core = registry.resolve(&id, &principal, "cap").unwrap().core;
    {
        let state = core.lock().unwrap();
        assert!(matches!(state.phase, Phase::Unobserved));
        assert!(state.exit.is_none());
    }
    assert_eq!(registry.total_live(), 0);
    let info = registry.status(&id, &principal, "cap").unwrap();
    assert!(info.os_pid.is_none());
    assert!(info.exit.is_none());
    assert!(matches!(info.phase, ProcessPhase::Exited));
    assert_member_running(&mut member, "before any call");

    registry
        .signal(&id, &principal, "cap", ProcessSignal::Term)
        .unwrap();
    assert_member_running(&mut member, "after signal");

    let waited = registry
        .wait(&id, &principal, "cap", Duration::from_secs(1))
        .await;
    assert!(matches!(waited, Err(ErrorCode::Unknown(message)) if message == LOST));
    let stopped = registry.stop(&id, &principal, "cap", None).await;
    assert!(matches!(stopped, Err(ErrorCode::Unknown(message)) if message == LOST));
    assert_member_running(&mut member, "after stop");
    assert!(registry.lock().contains_key(&key));
    {
        let state = core.lock().unwrap();
        assert!(state.exit.is_none());
        assert!(matches!(state.phase, Phase::Unobserved));
    }
    registry.release(&id, &principal, "cap").unwrap();
    assert!(matches!(
        registry.status(&id, &principal, "cap"),
        Err(ErrorCode::NoSuchProcess)
    ));
    assert_member_running(&mut member, "after release");
    // A signal takes a little while to land, so one look right after the last
    // call can miss it. Keep watching, and show that this watch does see a
    // signalled child in the same window.
    let budget = Duration::from_millis(500);
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        assert_member_running(&mut member, "within the watch window");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut control = std::process::Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the control child");
    let control_pid = nix::unistd::Pid::from_raw(i32::try_from(control.id()).expect("control pid"));
    nix::sys::signal::kill(control_pid, nix::sys::signal::Signal::SIGTERM).expect("signal control");
    let deadline = Instant::now() + budget;
    loop {
        match control.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                assert!(
                    Instant::now() < deadline,
                    "the watch must see a signalled child within the window"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            },
            Err(error) => panic!("observe the control child: {error}"),
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_stored_pid_is_signalled_only_under_the_core_lock() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::Phase;
    use super::entry::{HostSignal, send_signal, signal_running_with};

    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("owner").unwrap();
    let (child, stdout, stderr, pid) = spawn_raw("exec sleep 60");
    let id = registry
        .spawn(params(&principal, "cap", child, stdout, stderr, pid, 1))
        .unwrap();
    let resolved = registry.resolve(&id, &principal, "cap").unwrap();
    let core = Arc::clone(&resolved.core);
    let sent = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&sent);

    // SIGCONT leaves a sleeping child alone. The point is the lock.
    let was_sent = signal_running_with(
        &resolved.core,
        resolved.os_pid,
        HostSignal::Cont,
        |pid, sig| {
            assert!(
                core.try_lock().is_err(),
                "a stored pid is signalled under the core lock"
            );
            counted.fetch_add(1, Ordering::SeqCst);
            send_signal(pid, sig)
        },
    )
    .unwrap();
    assert!(was_sent);
    assert_eq!(sent.load(Ordering::SeqCst), 1);

    core.lock().unwrap().phase = Phase::Unobserved;
    let was_sent =
        signal_running_with(&resolved.core, resolved.os_pid, HostSignal::Kill, |_, _| {
            panic!("a row that is not running is never signalled")
        })
        .unwrap();
    assert!(!was_sent);
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    registry.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn retirement_does_not_signal_a_child_this_process_no_longer_owns() {
    use std::os::unix::process::ExitStatusExt as _;

    use super::entry::retire_child;

    let (mut lost, _stdout, _stderr, _pid, mut member) = reaped_leader_with_group_member();
    assert!(
        retire_child(&mut lost).await.is_err(),
        "a reaped leader has no status left to read"
    );
    // The handle's own drop kill names the reaped pid, so keep it.
    std::mem::forget(lost);
    assert_member_running(&mut member, "after retiring a lost child");
    assert_member_keeps_running(&mut member, Duration::from_millis(100)).await;

    let (mut live, _stdout, _stderr, _pid, mut member) = group_leader_with_member();
    let status = retire_child(&mut live)
        .await
        .expect("a running child is killed and reaped");
    assert_eq!(status.signal(), Some(9), "the child is killed");
    let deadline = Instant::now() + Duration::from_secs(2);
    while matches!(member.0.try_wait(), Ok(None)) {
        assert!(
            Instant::now() < deadline,
            "the group signal must reach the member"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn retirement_seen_with_a_lost_child_does_not_signal_its_group() {
    for _ in 0..8 {
        let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
        let principal = PrincipalId::new("owner").unwrap();
        let (child, stdout, stderr, pid, mut member) = reaped_leader_with_group_member();
        registry
            .spawn(params(&principal, "cap", child, stdout, stderr, pid, 1))
            .unwrap();
        // Retire the row before yielding, so the monitor's first poll sees the
        // failed wait and the retirement together.
        registry.shutdown_for(&principal);
        registry.shutdown_and_wait().await;
        assert_member_running(&mut member, "retired next to a lost child");
        assert_member_keeps_running(&mut member, Duration::from_millis(40)).await;
    }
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

    assert_eq!(registry.monitors.len(), 1);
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
    assert!(registry.monitors.is_empty());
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

#[tokio::test]
async fn stale_stop_cannot_remove_a_replacement_under_the_same_key() {
    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("stop-same-key").unwrap();
    let spawn = || {
        let (child, stdout, stderr, pid) = spawn_raw("sleep 30");
        registry
            .spawn(params(&principal, "cap", child, stdout, stderr, pid, 2))
            .unwrap()
    };

    let original_id = spawn();
    let original = registry.resolve(&original_id, &principal, "cap").unwrap();
    let replacement_id = spawn();
    let replacement = registry
        .resolve(&replacement_id, &principal, "cap")
        .unwrap();

    // Deliberately reuse the map key while the old stop still holds its core.
    let removed = {
        let mut entries = registry.lock();
        let entry = entries.remove(&replacement.key).unwrap();
        entries.insert(original.key, entry).unwrap()
    };
    super::reap_entry(removed);

    assert!(
        registry
            .remove_stopped_entry(&original.key, &original.core)
            .is_none()
    );
    assert!(registry.lock().contains_key(&original.key));
    let removed = registry
        .remove_stopped_entry(&original.key, &replacement.core)
        .unwrap();
    super::reap_entry(removed);
    registry.shutdown_and_wait().await;
}

#[tokio::test]
async fn stop_waits_for_the_monitor_cleanup_after_a_confirmed_exit() {
    assert_confirmed_stop_retains_exit(false).await;
}

#[tokio::test]
async fn stop_returns_the_confirmed_exit_when_cleanup_outlasts_the_wait() {
    assert_confirmed_stop_retains_exit(true).await;
}

async fn assert_confirmed_stop_retains_exit(cleanup_times_out: bool) {
    use std::future::{Future as _, poll_fn};
    use std::task::Poll;

    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("stop-cleanup-waiter").unwrap();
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

    let stop = registry.stop(&id, &principal, "cap", None);
    tokio::pin!(stop);
    assert!(poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx).is_pending())).await);
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();
    // The exit is confirmed and the row is removed, while the monitor's
    // cleanup is still running. stop must not return before that cleanup.
    assert!(poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx).is_pending())).await);
    assert!(registry.resolve(&id, &principal, "cap").is_err());
    if cleanup_times_out {
        tokio::time::pause();
        tokio::time::advance(super::MAX_STOP_GRACE).await;
        let exit = tokio::time::timeout(Duration::from_secs(5), &mut stop)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exit.signal, Some(15));
        release_cleanup.send(()).unwrap();
    } else {
        release_cleanup.send(()).unwrap();
        let exit = tokio::time::timeout(Duration::from_secs(5), &mut stop)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exit.signal, Some(15));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn lost_monitor_keeps_its_cleanup_until_the_row_is_released() {
    use std::future::{Future as _, poll_fn};
    use std::task::Poll;

    use crate::engine::wasm::bindings::astrid::process1_1_0::host::ErrorCode;

    use super::entry::Phase;

    let registry = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("owner").unwrap();
    let (child, stdout, stderr, pid, mut member) = reaped_leader_with_group_member();
    let mut spawn_params = params(&principal, "cap", child, stdout, stderr, pid, 1);
    let (cleanup_started, mut started) = tokio::sync::oneshot::channel();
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

    let wait = registry.wait(&id, &principal, "cap", Duration::from_secs(30));
    tokio::pin!(wait);
    assert!(poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx).is_pending())).await);
    let observed = tokio::time::timeout(Duration::from_secs(2), &mut wait)
        .await
        .expect("monitor loss wakes the existing waiter");
    assert!(matches!(
        observed,
        Err(ErrorCode::Unknown(message)) if message == "persistent process monitor lost the child"
    ));

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let phase = registry
                .resolve(&id, &principal, "cap")
                .unwrap()
                .core
                .lock()
                .unwrap()
                .phase;
            if phase == Phase::Unobserved {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("monitor wait failure becomes unobserved");

    // The monitor lost the child and owns the cleanup. It must not start
    // that cleanup while the row is registered, because the child may be
    // alive and still using what the cleanup tears down.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut started)
            .await
            .is_err(),
        "cleanup must wait for the row's release"
    );
    assert_member_running(&mut member, "after the monitor lost the child");
    registry.release(&id, &principal, "cap").unwrap();
    tokio::time::timeout(Duration::from_secs(2), started)
        .await
        .expect("release starts the cleanup")
        .unwrap();
    assert_member_running(&mut member, "after release");
    release_cleanup.send(()).unwrap();
}

/// A child that runs until it is killed, in its own process group.
#[cfg(unix)]
fn running_child() -> tokio::process::Child {
    running_child_with_stdout().0
}

/// The same child with a pipe that reaches EOF as soon as it dies, whether
/// or not anyone has reaped it.
#[cfg(unix)]
fn running_child_with_stdout() -> (tokio::process::Child, tokio::process::ChildStdout) {
    use std::os::unix::process::CommandExt as _;

    let mut command = std::process::Command::new("sleep");
    command
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0);
    let mut command = tokio::process::Command::from(command);
    command.kill_on_drop(true);
    let mut child = command.spawn().expect("spawn running child");
    let stdout = child.stdout.take().expect("child stdout");
    (child, stdout)
}

/// Only `ECHILD` means another waiter reaped the child. The pinned standard
/// library does not retry an interrupted `waitpid`, so an interruption is an
/// ordinary error and must leave the child owned.
#[cfg(unix)]
#[test]
fn only_echild_means_the_child_is_no_longer_ours() {
    use super::entry::observation_lost;
    use std::io::{Error, ErrorKind};

    use nix::errno::Errno;

    let lost = Error::from_raw_os_error(Errno::ECHILD as i32);
    assert!(observation_lost(&lost));
    let interrupted = Error::from_raw_os_error(Errno::EINTR as i32);
    assert_eq!(interrupted.kind(), ErrorKind::Interrupted);
    assert!(!observation_lost(&interrupted));
    let unobservable = Error::from_raw_os_error(Errno::EIO as i32);
    assert!(!observation_lost(&unobservable));
    assert!(!observation_lost(&Error::other("pidfd poll failed")));
}

/// An interrupted observation is asked again. Retiring on it would kill a
/// child that is still running; treating it as a loss would strand one.
#[cfg(unix)]
#[tokio::test]
async fn an_interrupted_observation_is_asked_again() {
    use super::entry::observe_exit;
    use std::io::{Error, ErrorKind};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use nix::sys::signal::Signal;
    use tokio_util::sync::CancellationToken;

    let mut child = running_child();
    let observations = Arc::new(AtomicUsize::new(0));
    let still_running = Arc::new(AtomicBool::new(false));
    let terminate = CancellationToken::new();
    let mut task = {
        let observations = Arc::clone(&observations);
        let still_running = Arc::clone(&still_running);
        let terminate = terminate.clone();
        tokio::spawn(async move {
            observe_exit(&mut child, &terminate, move |child| {
                if observations.load(Ordering::SeqCst) == 0 {
                    observations.store(1, Ordering::SeqCst);
                    return Box::pin(async { Err(Error::from(ErrorKind::Interrupted)) });
                }
                // Stored before the count the test waits on, so it is read
                // after the question that answers it.
                still_running.store(matches!(child.try_wait(), Ok(None)), Ordering::SeqCst);
                observations.store(2, Ordering::SeqCst);
                Box::pin(child.wait())
            })
            .await
        })
    };

    tokio::time::timeout(Duration::from_secs(2), async {
        while observations.load(Ordering::SeqCst) < 2 {
            tokio::select! {
                result = &mut task => {
                    panic!("the observation ended after one question: {result:?}")
                },
                () = tokio::task::yield_now() => {},
            }
        }
    })
    .await
    .expect("the interrupted observation is asked again");
    assert!(
        still_running.load(Ordering::SeqCst),
        "an interrupted observation must not retire the child"
    );
    terminate.cancel();
    let status = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("retirement finishes")
        .unwrap()
        .expect("the exit after cancellation is observed");
    assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
    assert_eq!(observations.load(Ordering::SeqCst), 2);
}

/// Any error but `ECHILD` and an interruption leaves the child owned but
/// unobserved, so the monitor retires it and records the exit that follows.
#[cfg(unix)]
#[tokio::test]
async fn an_unobservable_child_is_retired_not_lost() {
    use super::entry::observe_exit;
    use std::io::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nix::errno::Errno;
    use nix::sys::signal::Signal;
    use tokio_util::sync::CancellationToken;

    let mut child = running_child();
    let observations = AtomicUsize::new(0);
    let status = observe_exit(&mut child, &CancellationToken::new(), |_child| {
        observations.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(Error::from_raw_os_error(Errno::EIO as i32)) })
    })
    .await
    .expect("a child this process still owns is retired");
    assert_eq!(observations.load(Ordering::SeqCst), 1);
    assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
}

/// `ECHILD` is returned as the loss. The child is not asked again and not
/// killed through this handle, because its pid may have been recycled.
#[cfg(unix)]
#[tokio::test]
async fn a_reaped_child_is_returned_as_lost_and_left_alone() {
    use super::entry::observe_exit;
    use std::io::Error;

    use nix::errno::Errno;
    use tokio_util::sync::CancellationToken;

    let mut child = running_child();
    let error = observe_exit(&mut child, &CancellationToken::new(), |_| {
        Box::pin(async { Err(Error::from_raw_os_error(Errno::ECHILD as i32)) })
    })
    .await
    .expect_err("ECHILD is a lost child");
    assert_eq!(error.raw_os_error(), Some(Errno::ECHILD as i32));
    assert!(
        matches!(child.try_wait(), Ok(None)),
        "a lost observation must not retire a child that is still running"
    );
}

/// Retirement asks again after an interrupted `try_wait`, then kills a child
/// that is still running and records that exit.
#[cfg(unix)]
#[tokio::test]
async fn retirement_asks_again_after_an_interrupted_observation() {
    use super::entry::retire_child_with;
    use std::cell::Cell;
    use std::io::{Error, ErrorKind};

    use nix::sys::signal::Signal;

    let mut child = running_child();
    let questions = Cell::new(0_usize);
    let status = retire_child_with(&mut child, |child| {
        if questions.get() == 0 {
            questions.set(1);
            return Err(Error::from(ErrorKind::Interrupted));
        }
        questions.set(2);
        child.try_wait()
    })
    .await
    .expect("the interrupted question is asked again");
    assert_eq!(questions.get(), 2);
    assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
}

/// A wait that fails after the kill is answered with one more `try_wait`, so
/// an exit that is already observable is recorded.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_wait_after_the_kill_still_records_the_exit() {
    use super::entry::wait_after_kill;
    use std::io::Error;

    use nix::errno::Errno;
    use nix::sys::signal::Signal;
    use nix::unistd::Pid;

    let mut child = running_child();
    let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap());
    nix::sys::signal::kill(pid, Signal::SIGKILL).expect("kill the child");
    // Reap it here so the handle holds a status that `try_wait` returns again.
    let killed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the killed child is observed");
    assert_eq!(killed.signal(), Some(Signal::SIGKILL as i32));

    let recorded = wait_after_kill(&mut child, |_child| {
        Box::pin(async { Err(Error::from_raw_os_error(Errno::EIO as i32)) })
    })
    .await
    .expect("an observable exit is recorded after a failed wait");
    assert_eq!(recorded.signal(), Some(Signal::SIGKILL as i32));
}

/// A child that another waiter reaps while the kill is awaited is returned
/// as lost, so its handle is forgotten and its pid is not signalled.
#[cfg(unix)]
#[tokio::test]
async fn a_child_reaped_during_the_kill_wait_is_returned_as_lost() {
    use super::entry::{observation_lost, wait_after_kill};
    use std::io::Error;

    use nix::errno::Errno;
    use nix::sys::signal::Signal;
    use nix::unistd::Pid;

    let mut child = running_child();
    let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap());
    nix::sys::signal::kill(pid, Signal::SIGKILL).expect("kill the child");
    // Another waiter reaps it, so the handle's own question says ECHILD.
    nix::sys::wait::waitpid(pid, None).expect("reap the child elsewhere");
    let error = wait_after_kill(&mut child, |_child| {
        Box::pin(async { Err(Error::from_raw_os_error(Errno::EIO as i32)) })
    })
    .await
    .expect_err("a child reaped elsewhere is lost");
    assert!(observation_lost(&error), "{error:?}");
    assert_eq!(error.raw_os_error(), Some(Errno::ECHILD as i32));
    // Another waiter reaped this child, so dropping the handle would signal a
    // pid the kernel may have recycled. Forget it instead.
    std::mem::forget(child);
}

/// A child that is still running after a failed wait keeps its monitor. The
/// loop asks again until the exit is observable and never reports a loss,
/// because `start_kill` disarmed `kill_on_drop` and a published loss would
/// free the row's interlock and capacity while the child could still run.
#[cfg(unix)]
#[tokio::test]
async fn a_running_child_keeps_its_monitor_after_a_failed_wait() {
    use super::entry::wait_after_kill;
    use std::io::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nix::errno::Errno;
    use nix::sys::signal::Signal;
    use nix::unistd::Pid;

    let mut child = running_child();
    let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap());
    let observations = AtomicUsize::new(0);
    let status = wait_after_kill(&mut child, |_child| {
        if observations.fetch_add(1, Ordering::SeqCst) == 2 {
            nix::sys::signal::kill(pid, Signal::SIGKILL).expect("kill the child");
        }
        Box::pin(async { Err(Error::from_raw_os_error(Errno::EIO as i32)) })
    })
    .await
    .expect("a running child is not reported as lost");
    assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
    assert!(
        observations.load(Ordering::SeqCst) >= 3,
        "the monitor must keep asking while the child runs"
    );
}

/// A released handle that is still owned kills its child. A lost handle is
/// forgotten and signals nothing. Each child's pipe says when it died, so
/// neither answer depends on how quickly a runner reaps it.
#[cfg(unix)]
#[tokio::test]
async fn releasing_an_owned_child_kills_it_and_a_lost_one_is_left_alone() {
    use super::entry::release_unobserved;
    use nix::sys::signal::Signal;
    use nix::unistd::Pid;
    use tokio::io::AsyncReadExt as _;

    let mut buffer = [0_u8; 1];

    let (owned, mut owned_stdout) = running_child_with_stdout();
    release_unobserved(owned, false);
    let read = tokio::time::timeout(Duration::from_secs(5), owned_stdout.read(&mut buffer))
        .await
        .expect("an owned child is killed when its handle is released")
        .expect("read the owned child's pipe");
    assert_eq!(read, 0, "the pipe must end, not carry output");

    let (lost, mut lost_stdout) = running_child_with_stdout();
    let lost_pid = Pid::from_raw(i32::try_from(lost.id().unwrap()).unwrap());
    release_unobserved(lost, true);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), lost_stdout.read(&mut buffer))
            .await
            .is_err(),
        "a lost handle must not signal its pid"
    );
    // The forgotten handle is still this test's child.
    let _ = nix::sys::signal::kill(lost_pid, Signal::SIGKILL);
    let _ = nix::sys::wait::waitpid(lost_pid, None);
}
