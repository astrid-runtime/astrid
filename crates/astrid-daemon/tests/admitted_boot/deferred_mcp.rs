use super::{AstridHome, WRITE_NATIVE_MARKER, install_native_launch_script, native_gate_command};
use astrid_core::{PrincipalId, PrincipalUid, native_executable::PackageDirectory};
use astrid_mcp::{McpError, ServerConfig, testing::test_secure_mcp_client};
use astrid_storage::{PrincipalDirectory, principal_state::RuntimeLifecycleGuard};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy)]
enum Invalidation {
    Owner,
    Lifetime,
    Executable,
}

#[test]
#[ignore = "requires a Linux host with packaged Bubblewrap and working namespaces"]
fn reported_native_mcp_release_refuses_a_replaced_principal_binding() {
    assert_release_refused(Invalidation::Owner);
}

#[test]
#[ignore = "requires a Linux host with packaged Bubblewrap and working namespaces"]
fn reported_native_mcp_release_refuses_a_cancelled_lifetime() {
    assert_release_refused(Invalidation::Lifetime);
}

#[test]
#[ignore = "requires a Linux host with packaged Bubblewrap and working namespaces"]
fn reported_native_mcp_package_gate_refuses_a_replaced_operand() {
    assert_release_refused(Invalidation::Executable);
}

#[test]
fn shipped_native_launch_gate_reports_the_replaced_package_identity() {
    let fixture = tempfile::tempdir().unwrap();
    let root = PackageDirectory::open(fixture.path()).unwrap();
    let program = root.path().join("payload.sh");
    install_native_launch_script(&program, WRITE_NATIVE_MARKER);
    let package = root.executable(&program).unwrap();
    let (_held, identity) = package.gate_pin().unwrap();
    let (device, inode) = identity.components();

    std::fs::rename(&program, root.path().join("original.sh")).unwrap();
    install_native_launch_script(&program, WRITE_NATIVE_MARKER);
    let output = native_gate_command(package.path(), device, inode)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "the gate must not acknowledge a replacement"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("native MCP payload identity changed"),
        "{output:?}"
    );
}

fn assert_release_refused(invalidate: Invalidation) {
    assert!(astrid_workspace::sandbox::probe_native_process_sandbox());
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let workspace = fixture.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let guard = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let directory = PrincipalDirectory::default();
    let principal = PrincipalId::new("original-owner").unwrap();
    let uid = PrincipalUid::from_bytes([17; 32]);
    directory.register(principal.clone(), uid).unwrap();
    let live = Arc::new(AtomicBool::new(true));

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let error = runtime.block_on(async {
        let client = test_secure_mcp_client();
        client
            .server_manager()
            .bind_linux_containment(
                home.clone(),
                guard.native_containment_journal().unwrap(),
                Some(std::fs::File::open(env!("CARGO_BIN_EXE_astrid-daemon")).unwrap()),
            )
            .unwrap();
        let root = PackageDirectory::open(&workspace).unwrap();
        let program = root.path().join("payload.sh");
        install_native_launch_script(&program, WRITE_NATIVE_MARKER);
        let executable = root.executable(&program).unwrap();
        if matches!(invalidate, Invalidation::Executable) {
            std::fs::rename(&program, root.path().join("original.sh")).unwrap();
            install_native_launch_script(&program, WRITE_NATIVE_MARKER);
        }
        let mut config = ServerConfig::stdio("parked-owner-fixture", program.to_str().unwrap());
        config.cwd = Some(workspace.clone());
        config.allow_network = false;
        config.env.insert(
            "ASTRID_TEST_PAYLOAD_MARKER".to_owned(),
            "started".to_owned(),
        );
        let error = client
            .connect_package_observed(
                "parked-owner-fixture",
                config,
                executable,
                |start| {
                    let is_live = Arc::clone(&live);
                    let parked = directory
                        .with_bound_input(&principal, uid, start, |start| {
                            start.park_principal(&directory, &principal, uid, move || {
                                is_live.load(Ordering::Acquire)
                            })
                        })
                        .unwrap_or_else(|_| panic!("initial owner should match"))?;
                    match invalidate {
                        Invalidation::Executable => {},
                        Invalidation::Owner => directory
                            .rename(uid, &principal, PrincipalId::new("renamed-owner").unwrap())
                            .unwrap(),
                        Invalidation::Lifetime => live.store(false, Ordering::Release),
                    }
                    Ok(parked)
                },
                |_| {},
            )
            .await
            .expect_err("the invalidated authority must leave the payload parked");
        client.shutdown().await.unwrap();
        error
    });
    match (invalidate, error) {
        (Invalidation::Owner, McpError::AuthorizationFailed { reason }) => {
            assert!(
                reason.contains("changed before payload release"),
                "{reason}"
            );
        },
        (Invalidation::Lifetime, McpError::AuthorizationFailed { reason }) => {
            assert!(
                reason.contains("cancelled before payload release"),
                "{reason}"
            );
        },
        // The wrapper can exit during scope observation or readiness polling.
        // The shipped-gate test checks the precise error before acknowledgement.
        (Invalidation::Executable, McpError::ServerStartFailed { .. }) => {},
        (_, error) => panic!("expected payload release refusal: {error:?}"),
    }
    assert!(!workspace.join("payload-ran").exists());
    guard
        .native_containment_journal()
        .unwrap()
        .reconcile(|_| panic!("an unauthorized release published a scope"))
        .unwrap();
}
