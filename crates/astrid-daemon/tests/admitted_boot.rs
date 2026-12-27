//! Exercise actual daemon restore, CLI precedence and public native shutdown.
#![cfg(unix)]

use astrid_capsule::{CapsuleRuntimeLimits, HttpLimits};
use astrid_core::dirs::AstridHome;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct OwnedDaemon(Child);
impl Drop for OwnedDaemon {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn daemon_command(
    home: &AstridHome,
    workspace: &Path,
    log: &Path,
    override_limits: bool,
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_astrid-daemon"));
    command
        .arg("--workspace")
        .arg(workspace)
        .env("ASTRID_HOME", home.root())
        .current_dir(workspace)
        .env_remove("ASTRID_RUN_DIR")
        .env_remove("ASTRID_WORKSPACE_STATE_DIR")
        .env_remove("ASTRID_CAPSULE_HOST_BLOCKING_CONCURRENCY")
        .env_remove("ASTRID_CAPSULE_HOST_IO_CONCURRENCY")
        .env_remove("ASTRID_CAPSULE_INSTANCE_POOL_SIZE")
        .env("ASTRID_DAEMON_LOG_TARGET", "stderr")
        .env_remove("MallocStackLogging")
        .env_remove("MallocStackLoggingNoCompact")
        .env_remove("MallocStackLoggingDirectory")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(log).unwrap());
    if override_limits {
        command.args(["--host-blocking-concurrency", "11"]);
    }
    command
}

fn launch(home: &AstridHome, workspace: &Path, log: &Path, override_limits: bool) -> OwnedDaemon {
    launch_command(
        daemon_command(home, workspace, log, override_limits),
        home,
        log,
    )
}

fn launch_command(mut command: Command, home: &AstridHome, log: &Path) -> OwnedDaemon {
    let mut daemon = OwnedDaemon(command.spawn().unwrap());
    let started = Instant::now();
    while !home.ready_path().exists() {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "{}",
            std::fs::read_to_string(log).unwrap()
        );
        assert!(
            started.elapsed() < Duration::from_mins(1),
            "daemon did not become ready"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    daemon
}

fn stop(home: &AstridHome, daemon: &mut OwnedDaemon) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "shutdown_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ASTRID_TEST_BOOT_RPC", "1")
        .env("ASTRID_TEST_BOOT_PID", daemon.0.id().to_string())
        .env("ASTRID_HOME", home.root())
        .current_dir(home.root().parent().unwrap().join("workspace"))
        .env_remove("ASTRID_RUN_DIR")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("public shutdown acknowledged"));
    let started = Instant::now();
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(status.success(), "daemon shutdown failed: {status}");
            break;
        }
        assert!(
            started.elapsed() < Duration::from_mins(1),
            "daemon failed to finalize"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let names: Vec<_> = std::fs::read_dir(home.root())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from("astrid.volume")]);
}

#[test]
fn packed_public_daemon_restores_config_before_resolving_cli_limits() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut daemon = launch(&home, &workspace, &root.path().join("seed.log"), false);
    std::fs::write(
        home.root().join("config.toml"),
        "[capsule]\nhost_io_concurrency = 73\n",
    )
    .unwrap();
    std::fs::write(home.root().join("etc/config.toml"),
        "[capsule]\nhost_blocking_concurrency = 3\ninstance_pool_size = 7\n[http]\ndefault_timeout_secs = 47\n[timeouts]\nrestart_quiesce_secs = 5\n[logging]\nlevel = 'debug'\n").unwrap();
    stop(&home, &mut daemon);
    drop(daemon);
    let log = root.path().join("restored.log");
    let mut daemon = launch(&home, &workspace, &log, true);
    let text = std::fs::read_to_string(&log).unwrap();
    for expected in [
        "Resolved native boot limits",
        "blocking_concurrency=11",
        "io_concurrency=73",
        "instance_pool_size=7",
        "restart_quiesce_secs=5",
        "http_timeout_secs=47",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    stop(&home, &mut daemon);
}

#[test]
fn shutdown_child() {
    if std::env::var_os("ASTRID_TEST_BOOT_RPC").is_none() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut client = astrid_uplink::kernel_client::KernelClient::connect(
            astrid_core::PrincipalId::default(),
        )
        .await
        .unwrap();
        let response = client
            .request(astrid_core::kernel_api::KernelRequest::GetStatus)
            .await
            .unwrap();
        let astrid_core::kernel_api::KernelResponse::Status(status) = response else {
            panic!("expected owned daemon status");
        };
        let expected: u32 = std::env::var("ASTRID_TEST_BOOT_PID")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(status.pid, expected, "refusing to stop a different daemon");
        let response = client
            .request(astrid_core::kernel_api::KernelRequest::Shutdown {
                reason: Some("public boot regression".into()),
            })
            .await
            .unwrap();
        assert!(
            !matches!(
                response,
                astrid_core::kernel_api::KernelResponse::Error { .. }
            ),
            "{response:?}"
        );
        println!("public shutdown acknowledged");
    });
}

fn failed_boot(
    home: &AstridHome,
    workspace: &Path,
    log: &Path,
    file_logging: bool,
    expected: &str,
) {
    let mut command = daemon_command(home, workspace, log, false);
    if file_logging {
        command.env_remove("ASTRID_DAEMON_LOG_TARGET");
    }
    let mut daemon = OwnedDaemon(command.spawn().unwrap());
    let started = Instant::now();
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(!status.success(), "malformed policy was silently accepted");
            break;
        }
        assert!(
            started.elapsed() < Duration::from_mins(1),
            "invalid boot did not return"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !home.ready_path().exists(),
        "rejected boot published readiness"
    );
    let text = std::fs::read_to_string(log).unwrap();
    assert!(text.contains(expected), "{text}");
}

#[test]
fn unreadable_consumption_marker_prevents_daemon_readiness_and_allows_repair() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut seed = launch(&home, &workspace, &root.path().join("seed.log"), false);
    stop(&home, &mut seed);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let change_marker = |install: bool| {
        runtime.block_on(async {
            let store = astrid_storage::open_runtime_principal_store(
                &home,
                std::sync::Arc::new(|_: &astrid_storage::StateOwner| Ok(None)),
            )
            .await
            .unwrap();
            let kv = store.kv();
            if install {
                kv.set("caps:used", "invalid-token-id", vec![1])
                    .await
                    .unwrap();
            } else {
                assert!(kv.delete("caps:used", "invalid-token-id").await.unwrap());
            }
        });
    };
    change_marker(true);
    failed_boot(
        &home,
        &workspace,
        &root.path().join("marker.log"),
        false,
        "invalid token marker in caps:used",
    );
    change_marker(false);
    let mut repaired = launch(&home, &workspace, &root.path().join("repaired.log"), false);
    stop(&home, &mut repaired);
}

#[test]
fn fresh_invalid_policy_never_starts_file_logging_and_can_retry() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    astrid_core::platform_fs::create_private_directory(&workspace.join(".astrid")).unwrap();
    std::fs::write(
        workspace.join(".astrid/config.toml"),
        "[capsule]\nhost_io_concurrency = 'bad'\n",
    )
    .unwrap();
    failed_boot(
        &home,
        &workspace,
        &root.path().join("invalid.log"),
        true,
        "cannot load boot policy",
    );
    assert!(
        !home.log_dir().exists(),
        "file logging amended a failed boot"
    );
    std::fs::write(
        workspace.join(".astrid/config.toml"),
        "[capsule]\nhost_io_concurrency = 73\n",
    )
    .unwrap();
    let mut daemon = launch(&home, &workspace, &root.path().join("retry.log"), false);
    assert!(
        std::fs::read_to_string(root.path().join("retry.log"))
            .unwrap()
            .contains("io_concurrency=73")
    );
    stop(&home, &mut daemon);
}

#[test]
fn malformed_packed_policy_fails_closed_then_recovers_after_correction() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut daemon = launch(&home, &workspace, &root.path().join("seed.log"), false);
    std::fs::write(home.config_path(), "[http]\ndefault_timeout_secs = 'bad'\n").unwrap();
    stop(&home, &mut daemon);
    failed_boot(
        &home,
        &workspace,
        &root.path().join("invalid.log"),
        true,
        "cannot load boot policy",
    );
    std::fs::write(home.config_path(), "[http]\ndefault_timeout_secs = 47\n").unwrap();
    let mut daemon = launch(&home, &workspace, &root.path().join("corrected.log"), false);
    assert!(
        std::fs::read_to_string(root.path().join("corrected.log"))
            .unwrap()
            .contains("http_timeout_secs=47")
    );
    stop(&home, &mut daemon);
}

#[test]
fn packed_restart_uses_restored_logging_format() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut daemon = launch(&home, &workspace, &root.path().join("seed.log"), false);
    std::fs::write(
        home.config_path(),
        "[logging]\nformat = 'json'\nlevel = 'debug'\n[capsule]\nhost_io_concurrency = 73\n",
    )
    .unwrap();
    stop(&home, &mut daemon);
    let log = root.path().join("json.log");
    let mut daemon = launch(&home, &workspace, &log, false);
    let text = std::fs::read_to_string(log).unwrap();
    let fields = text
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|event| event["fields"]["message"] == "Resolved native boot limits")
        .expect("restored logging policy must select the JSON formatter");
    assert_eq!(fields["fields"]["io_concurrency"], 73);
    stop(&home, &mut daemon);
}

fn identity_warning_reaches_configured_logging(file_logging: bool) {
    let config = "[[identity.links]]\nplatform = 'regression'\nplatform_user_id = 'missing-user'\nastrid_user = '11111111-1111-4111-8111-111111111111'\n";
    for packed in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(root.path().join("home"));
        let workspace = root.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        if packed {
            let mut daemon = launch(&home, &workspace, &root.path().join("seed.log"), false);
            std::fs::write(home.config_path(), config).unwrap();
            stop(&home, &mut daemon);
        } else {
            astrid_core::platform_fs::create_private_directory(&workspace.join(".astrid")).unwrap();
            std::fs::write(workspace.join(".astrid/config.toml"), config).unwrap();
        }
        let log = root.path().join("warning.log");
        let mut command = daemon_command(&home, &workspace, &log, false);
        if file_logging {
            command.env_remove("ASTRID_DAEMON_LOG_TARGET");
        }
        let mut daemon = launch_command(command, &home, &log);
        let text = if file_logging {
            std::fs::read_dir(home.log_dir())
                .unwrap()
                .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            std::fs::read_to_string(&log).unwrap()
        };
        assert!(
            text.contains("Failed to apply identity link from config")
                && text.contains("11111111-1111-4111-8111-111111111111"),
            "missing identity warning (packed={packed}, file={file_logging}): {text}"
        );
        stop(&home, &mut daemon);
    }
}

#[test]
fn identity_warning_reaches_configured_stderr() {
    identity_warning_reaches_configured_logging(false);
}

#[test]
fn identity_warning_reaches_configured_file() {
    identity_warning_reaches_configured_logging(true);
}

#[test]
fn configured_identity_link_survives_public_stop_and_packed_restart() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    astrid_core::platform_fs::create_private_directory(&workspace.join(".astrid")).unwrap();
    std::fs::write(workspace.join(".astrid/config.toml"),
        "[logging]\nlevel = 'debug'\n[[identity.links]]\nplatform = 'regression'\nplatform_user_id = 'durable-user'\nastrid_user = 'configured-user'\n").unwrap();
    let log = root.path().join("identity.log");
    let mut daemon = launch(&home, &workspace, &log, false);
    assert!(
        std::fs::read_to_string(&log)
            .unwrap()
            .contains("Created user from config identity link")
    );
    stop(&home, &mut daemon);
    let mut daemon = launch(&home, &workspace, &log, false);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("Identity link from config already exists"),
        "{text}"
    );
    assert!(
        !text.contains("Created user from config identity link"),
        "{text}"
    );
    stop(&home, &mut daemon);
}

#[test]
fn explicit_boot_home_owns_pid_token_and_readiness() {
    let root = tempfile::tempdir().unwrap();
    let selected = root.path().join("selected");
    let ambient = root.path().join("ambient");
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();

    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "explicit_boot_home_child", "--nocapture"])
        .env("ASTRID_TEST_BOUND_BOOT_HOME", &selected)
        .env("ASTRID_HOME", &ambient)
        .env_remove("ASTRID_RUN_DIR")
        .current_dir(&workspace)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!ambient.exists(), "boot touched the ambient home");
}

#[test]
fn explicit_boot_home_child() {
    let Some(selected) = std::env::var_os("ASTRID_TEST_BOUND_BOOT_HOME") else {
        return;
    };
    let home = AstridHome::from_path(selected).bind_runtime_dir().unwrap();
    let _lifecycle =
        astrid_storage::principal_state::RuntimeLifecycleGuard::acquire(&home).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let workspace = std::env::current_dir().unwrap();
        let layout = astrid_core::dirs::WorkspaceLayout::default();
        let (kernel, _) = astrid_kernel::Kernel::boot_configured_in_home(
            home.clone(),
            astrid_core::SessionId::from_uuid(uuid::Uuid::new_v4()),
            workspace.clone(),
            std::collections::HashMap::new(),
            layout.clone(),
            |_| Ok((CapsuleRuntimeLimits::default(), HttpLimits::default())),
        )
        .await
        .unwrap();
        astrid_kernel::socket::write_readiness_file_in(&home, &workspace, &layout).unwrap();

        assert!(home.socket_path().exists());
        assert!(home.token_path().is_file());
        assert!(home.ready_path().is_file());
        assert_eq!(
            std::fs::read_to_string(home.pid_path())
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .parse::<u32>()
                .unwrap(),
            std::process::id()
        );
        kernel.shutdown(None).await;
    });
}

#[test]
fn unresolved_containment_refuses_boot_before_opening_shared_services() {
    use astrid_storage::principal_state::{NativeContainmentRecord, RuntimeLifecycleGuard};

    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let workspace = fixture.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let record = NativeContainmentRecord::from_bytes([0; 48]);
    {
        let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
        guard
            .native_containment_journal()
            .unwrap()
            .publish(record)
            .unwrap();
    }

    let log = fixture.path().join("refused.log");
    let status = daemon_command(&home, &workspace, &log, false)
        .status()
        .unwrap();
    assert!(!status.success());
    let log = std::fs::read_to_string(log).unwrap();
    assert!(
        log.contains("Reconcile native containment before boot"),
        "{log}"
    );
    assert!(!home.root().exists(), "boot opened the runtime home");

    let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = guard.native_containment_journal().unwrap();
    let mut seen = Vec::new();
    let error = journal
        .reconcile(|prior| {
            seen.push(prior);
            Ok(false)
        })
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(seen, [record]);
}

#[cfg(target_os = "linux")]
fn native_gate_command(program: &Path, device: u64, inode: u64) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_astrid-daemon"));
    command
        .arg(astrid_mcp::LINUX_LAUNCH_GATE_ARGUMENT)
        .arg(program)
        .arg(device.to_string())
        .arg(inode.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    command
}

#[cfg(target_os = "linux")]
fn expect_native_gate_ready(child: &mut std::process::Child) {
    use std::io::Read as _;

    let mut ready = [0];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    assert_eq!(ready, [astrid_mcp::LINUX_LAUNCH_READY]);
}

#[cfg(target_os = "linux")]
#[test]
fn shipped_native_launch_gate_preserves_protocol_input_after_release() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = tempfile::tempdir().unwrap();
    let program = fixture.path().join("echo-input.sh");
    std::fs::write(
        &program,
        b"#!/bin/sh\nIFS= read -r line\nprintf '%s\\n' \"$line\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (_pin, selected) = astrid_core::native_executable::open_executable(&program).unwrap();
    let (device, inode) = selected.components();
    let command = |inode| native_gate_command(&program, device, inode);

    let without_release = command(inode).output().unwrap();
    assert!(!without_release.status.success());
    assert_eq!(without_release.stdout, [astrid_mcp::LINUX_LAUNCH_READY]);
    let refused = command(inode ^ 1).output().unwrap();
    assert!(!refused.status.success());
    assert_eq!(refused.stdout, [] as [u8; 0]);

    let mut child = command(inode).stderr(Stdio::piped()).spawn().unwrap();
    expect_native_gate_ready(&mut child);
    let mut input = vec![astrid_mcp::LINUX_LAUNCH_RELEASE];
    let payload = b"fixture payload\n";
    input.extend_from_slice(payload);
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, payload);
}

#[cfg(target_os = "linux")]
#[test]
fn shipped_native_launch_gate_runs_the_held_script() {
    use std::io::Write as _;

    let fixture = tempfile::tempdir().unwrap();
    let program = fixture.path().join("script");
    install_native_launch_script(&program, r#"printf '%s %s\n' "$1" "$ASTRID_TEST_GREETING""#);
    let (_pin, selected) = astrid_core::native_executable::open_executable(&program).unwrap();
    let (device, inode) = selected.components();
    let mut child = native_gate_command(&program, device, inode)
        .arg("hello")
        .env("ASTRID_NATIVE_PAYLOAD_ENV_ASTRID_TEST_GREETING", "world")
        .spawn()
        .unwrap();
    expect_native_gate_ready(&mut child);
    std::fs::remove_file(&program).unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&[astrid_mcp::LINUX_LAUNCH_RELEASE])
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"hello world\n");
}

#[cfg(target_os = "linux")]
fn install_native_launch_script(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(target_os = "linux")]
const WRITE_NATIVE_MARKER: &str =
    r#"printf '%s' "${ASTRID_TEST_PAYLOAD_MARKER:?missing payload setting}" > payload-ran"#;

#[cfg(target_os = "linux")]
fn run_reported_native(
    runtime: &tokio::runtime::Runtime,
    guard: &astrid_storage::principal_state::RuntimeLifecycleGuard,
    home: &AstridHome,
    workspace: &Path,
    script: &str,
) -> astrid_mcp::McpError {
    use astrid_mcp::{McpClient, ServerConfig, ServerManager, ServersConfig};

    let manager = ServerManager::new(ServersConfig::default())
        .with_sandbox_policy(astrid_workspace::SandboxPolicy::Required);
    manager
        .bind_linux_containment(
            home.clone(),
            guard.native_containment_journal().unwrap(),
            Some(std::fs::File::open(env!("CARGO_BIN_EXE_astrid-daemon")).unwrap()),
        )
        .unwrap();
    let program = workspace.join("launch-fixture.sh");
    install_native_launch_script(&program, script);
    runtime.block_on(async {
        let client = McpClient::new(manager);
        let mut config = ServerConfig::stdio("reported-fixture", program.to_str().unwrap());
        config.cwd = Some(workspace.to_owned());
        config.allow_network = false;
        config.env.insert(
            "ASTRID_TEST_PAYLOAD_MARKER".to_owned(),
            "started".to_owned(),
        );
        let error = client
            .connect_dynamic("reported-fixture", config)
            .await
            .expect_err("fixture exits before MCP negotiation");
        client.shutdown().await.unwrap();
        error
    })
}

#[cfg(target_os = "linux")]
fn wait_for_native_fixture(child: &mut OwnedDaemon) -> std::process::ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status;
        }
        assert!(
            started.elapsed() < Duration::from_mins(1),
            "native fixture did not exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
fn assert_shipped_daemon_clears_journal(home: &AstridHome, workspace: &Path, log: &Path) {
    let mut daemon = launch(home, workspace, log, false);
    stop(home, &mut daemon);
    let guard = astrid_storage::principal_state::RuntimeLifecycleGuard::acquire(home).unwrap();
    guard
        .native_containment_journal()
        .unwrap()
        .reconcile(|_| panic!("startup must clear the quiescent scope"))
        .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a Linux host with packaged Bubblewrap and working namespaces"]
fn reported_native_mcp_process_retires_only_its_confirmed_scope() {
    use astrid_storage::principal_state::{NativeContainmentRecord, RuntimeLifecycleGuard};

    assert!(astrid_workspace::sandbox::probe_native_process_sandbox());
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let workspace = fixture.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let prior = NativeContainmentRecord::from_bytes([7; 48]);
    let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
    guard
        .native_containment_journal()
        .unwrap()
        .publish(prior)
        .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let launch_error =
        run_reported_native(&runtime, &guard, &home, &workspace, WRITE_NATIVE_MARKER);
    assert_eq!(
        std::fs::read(workspace.join("payload-ran")).unwrap_or_else(|error| {
            panic!("gated payload did not run after publication: {error}; {launch_error:?}")
        }),
        b"started"
    );
    let expected = [b"ANCJ0001".as_slice(), prior.as_bytes()].concat();
    let started = Instant::now();
    while read_committed_native_journal(&home) != expected {
        assert!(
            started.elapsed() < Duration::from_mins(1),
            "confirmed scope was not retired"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a Linux host with packaged Bubblewrap and working namespaces"]
fn reported_native_mcp_process_refuses_release_when_journal_cannot_publish() {
    use astrid_storage::principal_state::{NativeContainmentRecord, RuntimeLifecycleGuard};

    assert!(astrid_workspace::sandbox::probe_native_process_sandbox());
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let workspace = fixture.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let prior = NativeContainmentRecord::from_bytes([7; 48]);
    let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = guard.native_containment_journal().unwrap();
    journal.publish(prior).unwrap();
    let lock = home.lifecycle_lock_path().unwrap();
    let blocked_staging_name = lock.parent().unwrap().join(".native-containment.pending");
    std::fs::create_dir(&blocked_staging_name).unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let error = run_reported_native(&runtime, &guard, &home, &workspace, WRITE_NATIVE_MARKER);
    drop(runtime);
    let astrid_mcp::McpError::ServerStartFailed { reason, .. } = error else {
        panic!("expected launch admission failure: {error:?}");
    };
    let staging_error = std::io::Error::from_raw_os_error(nix::errno::Errno::EISDIR as i32);
    assert!(reason.contains(&staging_error.to_string()), "{reason}");
    assert!(!workspace.join("payload-ran").exists());
    let mut recovered = Vec::new();
    // Remove the injected obstacle only after confirming that launch refused.
    std::fs::remove_dir(blocked_staging_name).unwrap();
    journal
        .reconcile(|record| {
            recovered.push(record);
            Ok(true)
        })
        .unwrap_or_else(|error| panic!("could not inspect surviving evidence: {error}"));
    assert_eq!(
        recovered,
        [prior],
        "failed publication replaced the journal"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a Linux host with packaged Bubblewrap and working namespaces"]
fn reported_native_mcp_reaper_fences_boot_until_namespace_exit() {
    use astrid_mcp::LinuxProcessView;
    use astrid_storage::principal_state::{NativeContainmentRecord, RuntimeLifecycleGuard};
    use astrid_workspace::{ProcessSandboxConfig, SandboxPolicy};

    assert!(astrid_workspace::sandbox::probe_native_process_sandbox());
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let workspace = fixture.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let (mut command, report) = ProcessSandboxConfig::new(&workspace)
        .with_policy(SandboxPolicy::Required)
        .with_network(false)
        .sandbox_prefix()
        .unwrap()
        .expect("required Linux sandbox")
        .into_reported_command()
        .unwrap();
    let mut monitor = OwnedDaemon(
        command
            .arg("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    drop(command);
    let reaper = report.reaper_pid(Duration::from_secs(10)).unwrap().get();
    let view = LinuxProcessView::current().unwrap();
    let scope = view.capture(monitor.0.id(), reaper).unwrap();
    let record = NativeContainmentRecord::from_bytes(scope.encode());
    {
        let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
        guard
            .native_containment_journal()
            .unwrap()
            .publish(record)
            .unwrap();
    }

    let refusal_log = fixture.path().join("live-scope.log");
    let mut refused = OwnedDaemon(
        daemon_command(&home, &workspace, &refusal_log, false)
            .spawn()
            .unwrap(),
    );
    assert!(!wait_for_native_fixture(&mut refused).success());
    let log = std::fs::read_to_string(refusal_log).unwrap();
    assert!(
        log.contains("prior native containment is still live"),
        "{log}"
    );
    assert!(!home.root().exists(), "boot opened the runtime home");
    {
        let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
        let journal = guard.native_containment_journal().unwrap();
        let error = journal
            .reconcile(|prior| {
                assert_eq!(prior, record);
                scope.quiescent(view)
            })
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    drop(monitor.0.stdin.take().expect("parked payload stdin"));
    assert!(wait_for_native_fixture(&mut monitor).success());
    assert_shipped_daemon_clears_journal(&home, &workspace, &fixture.path().join("recovered.log"));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "subprocess fixture for abrupt launcher loss"]
fn abrupt_mcp_launcher_fixture() {
    use astrid_storage::principal_state::RuntimeLifecycleGuard;

    let Some(home) = std::env::var_os("ASTRID_TEST_NATIVE_LAUNCHER_HOME") else {
        return;
    };
    let home = AstridHome::from_path(home);
    let workspace = std::env::current_dir().unwrap();
    // Ordinary payload exit must take longer than the parent's recovery wait.
    let script = format!("{WRITE_NATIVE_MARKER}; exec /bin/sleep 90");
    let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let error = run_reported_native(&runtime, &guard, &home, &workspace, &script);
    panic!("native fixture exited before the parent killed its launcher: {error:?}");
}

#[cfg(target_os = "linux")]
fn read_committed_native_journal(home: &AstridHome) -> Vec<u8> {
    let lock = home.lifecycle_lock_path().unwrap();
    std::fs::read(lock.parent().unwrap().join("native-containment.v1")).unwrap()
}

#[cfg(target_os = "linux")]
fn fixture_parent_pid(pid: u32) -> u32 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|row| row.strip_prefix("PPid:"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a Linux host with packaged Bubblewrap and working namespaces"]
fn reported_native_mcp_parent_loss_preserves_scope_for_shipped_restart() {
    use astrid_mcp::{LinuxContainmentScope, LinuxProcessView};
    use astrid_storage::principal_state::RuntimeLifecycleGuard;
    use std::os::unix::process::ExitStatusExt as _;

    assert!(astrid_workspace::sandbox::probe_native_process_sandbox());
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let workspace = fixture.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let launcher_log = fixture.path().join("launcher.log");
    let mut launcher = OwnedDaemon(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "abrupt_mcp_launcher_fixture",
                "--ignored",
                "--nocapture",
            ])
            .env("ASTRID_TEST_NATIVE_LAUNCHER_HOME", home.root())
            .current_dir(&workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&launcher_log).unwrap())
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    let marker = workspace.join("payload-ran");
    while !marker.exists() {
        assert!(
            launcher.0.try_wait().unwrap().is_none() && started.elapsed() < Duration::from_mins(1),
            "gated payload did not start: {}",
            std::fs::read_to_string(&launcher_log).unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // The launcher still holds the lifecycle lock. Read the immutable
    // committed generation directly, then compare the record through the
    // native journal API after the abrupt owner exit.
    let journal_bytes = read_committed_native_journal(&home);
    let expected: [u8; 48] = journal_bytes
        .strip_prefix(b"ANCJ0001")
        .expect("containment journal header")
        .try_into()
        .expect("one exact published scope");
    let recorded = LinuxContainmentScope::decode(&expected).unwrap();
    let reaper = u32::from_be_bytes(expected[36..40].try_into().unwrap());
    let monitor = fixture_parent_pid(reaper);
    assert_eq!(fixture_parent_pid(monitor), launcher.0.id());
    let view = LinuxProcessView::current().unwrap();
    assert_eq!(view.capture(monitor, reaper).unwrap().encode(), expected);
    assert!(
        !recorded.quiescent(view).unwrap(),
        "scope ended before SIGKILL"
    );

    launcher.0.kill().unwrap();
    let status = wait_for_native_fixture(&mut launcher);
    assert_eq!(status.signal(), Some(nix::libc::SIGKILL));

    let scope = {
        let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
        let journal = guard.native_containment_journal().unwrap();
        let mut scope = None;
        let error = journal
            .reconcile(|record| {
                assert_eq!(record.as_bytes(), &expected);
                scope = Some(LinuxContainmentScope::decode(record.as_bytes())?);
                Ok(false)
            })
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        scope.expect("abrupt exit preserves the launched process's exact scope")
    };
    let started = Instant::now();
    while !scope.quiescent(view).unwrap() {
        assert!(
            started.elapsed() < Duration::from_mins(1),
            "native scope survived launcher loss"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_shipped_daemon_clears_journal(&home, &workspace, &fixture.path().join("recovered.log"));
}

#[cfg(target_os = "linux")]
#[path = "admitted_boot/deferred_mcp.rs"]
mod deferred_mcp;

#[path = "admitted_boot/native_device_fence.rs"]
mod native_device_fence;

#[path = "admitted_boot/native_mount_restart.rs"]
mod native_mount_restart;
