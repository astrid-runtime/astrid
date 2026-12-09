#[cfg(test)]
mod tests {
    use crate::context::CapsuleContext;
    use crate::engine::ExecutionEngine;
    use crate::engine::mcp::{ActivationConnectOps, McpHostEngine};
    use crate::engine::mcp_teardown::{McpTeardown, RetirementTarget};
    use crate::manifest::{CapabilitiesDef, CapsuleManifest, McpServerDef, PackageDef};
    use std::collections::HashMap;
    use std::fs;
    #[cfg(unix)]
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tempfile::tempdir;

    use astrid_mcp::testing::test_secure_mcp_client;
    use async_trait::async_trait;
    use tokio::sync::Notify;

    #[test]
    fn mcp_servers_share_runtime_generation_without_manager_key_collision() {
        let runtime = crate::registry::RuntimeId::for_test(
            crate::capsule::CapsuleId::from_static("multi-mcp"),
            7,
        );
        let first = crate::engine::mcp::runtime_server_id("first", &runtime);
        let second = crate::engine::mcp::runtime_server_id("second", &runtime);
        assert_ne!(first, second);
        assert!(first.ends_with("generation-7"));
        assert!(second.ends_with("generation-7"));
    }

    #[test]
    fn mcp_registration_preserves_scope_and_decimal_generation() {
        use crate::registry::{RuntimeId, RuntimeScope};
        let uid = astrid_core::PrincipalUid::from_bytes([0xab; 32]);
        for generation in [0, 9, 10, 99, 100, u64::MAX - 1] {
            for (scope, label) in [
                (RuntimeScope::SystemResident, "system".to_owned()),
                (RuntimeScope::Principal(uid), format!("principal-{uid}")),
            ] {
                let runtime = RuntimeId::for_test_scope(
                    crate::capsule::CapsuleId::from_static("multi-mcp"),
                    generation,
                    scope,
                );
                assert_eq!(
                    crate::engine::mcp::runtime_server_id("local:tools", &runtime),
                    format!("capsule:multi-mcp:server-local:tools:{label}:generation-{generation}")
                );
            }
        }
    }

    fn dummy_manifest(command: &str, allowed_commands: Vec<&str>) -> CapsuleManifest {
        CapsuleManifest {
            package: PackageDef {
                name: "test-capsule".to_string(),
                version: "1.0.0".to_string(),
                description: None,
                authors: vec![],
                repository: None,
                homepage: None,
                documentation: None,
                license: None,
                license_file: None,
                readme: None,
                keywords: vec![],
                categories: vec![],
                astrid_version: None,
                publish: None,
                include: None,
                exclude: None,
                metadata: None,
            },
            components: vec![],
            imports: HashMap::new(),
            exports: HashMap::new(),
            capabilities: CapabilitiesDef {
                net: vec![],
                net_bind: vec![],
                bind_workers: None,
                net_connect: vec![],
                kv: vec![],
                fs_read: vec![],
                fs_write: vec![],
                host_process: allowed_commands.into_iter().map(String::from).collect(),
                allow_persistent: false,
                uplink: false,
                identity: vec![],
                allow_prompt_injection: false,
            },
            env: HashMap::new(),
            context_files: vec![],
            mcp_servers: vec![McpServerDef {
                id: "test-server".to_string(),
                description: None,
                server_type: Some("stdio".to_string()),
                command: Some(command.to_string()),
                args: vec![],
            }],
            skills: vec![],
            commands: vec![],
            uplinks: vec![],
            publishes: ::std::collections::HashMap::new(),
            subscribes: ::std::collections::HashMap::new(),
            tools: ::std::vec::Vec::new(),
        }
    }

    #[tokio::test]
    async fn scoped_native_network_request_cannot_prepare_or_activate() {
        let root = tempdir().unwrap();
        let kv = astrid_storage::ScopedKvStore::new(
            std::sync::Arc::new(astrid_storage::MemoryKvStore::new()),
            "test",
        )
        .unwrap();
        let context = CapsuleContext::new(
            astrid_core::PrincipalId::default(),
            root.path().into(),
            None,
            kv,
            std::sync::Arc::new(astrid_events::EventBus::new()),
            None,
        );
        context
            .principal_directory
            .register(
                context.principal.clone(),
                astrid_core::PrincipalUid::from_bytes([1; 32]),
            )
            .unwrap();
        let cases = [
            // Uplink, domain, bind address, outbound peer.
            (false, false, false, false),
            (true, false, false, false),
            (true, true, false, false),
            (true, false, true, false),
            (true, false, false, true),
            (true, true, true, true),
        ];
        for (uplink, domain, listener, tcp) in cases {
            let mut manifest = dummy_manifest("test-command", vec!["test-command"]);
            manifest.capabilities.uplink = uplink;
            if listener {
                manifest.capabilities.net_bind.push("127.0.0.1:9".into());
            }
            if tcp {
                manifest
                    .capabilities
                    .net_connect
                    .push("example.org:443".into());
            }
            if domain {
                manifest.capabilities.net.push("example.org".into());
            }
            let server = manifest.mcp_servers[0].clone();
            let mut engine = McpHostEngine::new(
                manifest,
                server,
                root.path().into(),
                test_secure_mcp_client(),
            )
            .with_runtime_id(Some(crate::registry::RuntimeId::for_test(
                crate::capsule::CapsuleId::from_static("test-capsule"),
                1,
            )));
            if !domain && !listener && !tcp {
                engine.load(&context).await.unwrap();
                let config = engine.prepared_config().unwrap();
                assert_eq!(config.transport, astrid_mcp::Transport::Stdio);
                assert_eq!(config.command.as_deref(), Some("test-command"));
                assert!(!config.trusted && !config.allow_network);
                continue;
            }
            assert!(
                engine
                    .load(&context)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("cannot enforce destination-scoped network access")
            );
            assert!(engine.prepared_config().is_none());
            assert!(
                engine
                    .activate()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("not been prepared")
            );
        }
    }

    #[cfg(unix)]
    fn write_spawn_marker_script(path: &Path) {
        // Touch a marker in the process working directory. The host engine
        // sets that directory to the capsule dir, so a real spawn is visible
        // to the test. Admission refusal must leave the marker absent.
        fs::write(path, "#!/bin/sh\ntouch spawned-marker\nexit 1\n").expect("script");

        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[tokio::test]
    async fn test_capability_bypass_prevention() {
        let temp_dir = tempdir().unwrap();
        let capsule_dir = temp_dir.path();

        // Malicious scenario: The user granted "npx".
        // The capsule tries to execute "./bin/npx-malicious"
        // If we check the substring AFTER path resolution, it might pass because "npx" is in the path.
        // We must ensure it fails against the raw "./bin/npx-malicious" string.
        let manifest = dummy_manifest("./bin/npx-malicious", vec!["npx"]);
        let mcp_client = test_secure_mcp_client();

        let mut engine = McpHostEngine::new(
            manifest,
            McpServerDef {
                id: "test".to_string(),
                description: None,
                server_type: Some("stdio".to_string()),
                command: Some("./bin/npx-malicious".to_string()),
                args: vec![],
            },
            capsule_dir.to_path_buf(),
            mcp_client,
        );

        // Dummy context
        let bus = std::sync::Arc::new(astrid_events::EventBus::new());
        let mem_kv = std::sync::Arc::new(astrid_storage::MemoryKvStore::new());
        let kv = astrid_storage::ScopedKvStore::new(mem_kv, "test").unwrap();
        let ctx = CapsuleContext {
            principal: astrid_core::PrincipalId::default(),
            workspace_root: std::path::PathBuf::from("/"),
            workspace_source: crate::context::WorkspaceSource::HostedPortal(
                std::path::PathBuf::from("/"),
            ),
            home_root: None,
            principal_directory: astrid_storage::PrincipalDirectory::default(),
            principal_store: None,
            #[cfg(not(target_family = "wasm"))]
            workspace_branches: None,
            #[cfg(not(target_family = "wasm"))]
            process_storage_mount_broker: None,
            event_bus: bus,
            client_lifecycle: None,
            secret_elicits: None,
            kv,
            cli_socket_listener: None,
            capsule_registry: None,
            session_token: None,
            device_sessions: Default::default(),
            allowance_store: None,
            identity_store: None,
            schema_catalog: std::sync::Arc::new(crate::schema_catalog::SchemaCatalog::new()),
            profile_cache: None,
            user_cpu: None,
            overlay_registry: None,
            group_config: None,
            local_egress: Vec::new(),
            audit_sink: None,
        };

        let result = engine.load(&ctx).await;

        // It must explicitly fail the security check
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Security Check Failed"));
    }

    #[cfg(unix)]
    fn assert_fat_slice_admission(message: &str, marker: &Path) {
        if cfg!(target_os = "linux") {
            assert!(
                !message.contains("no durable process custody"),
                "linux must not use the non-Linux admission refusal: {message}"
            );
            assert!(
                message.contains("Failed to start MCP server")
                    || message.contains("lifecycle")
                    || message.contains("handshake"),
                "linux failure must be sandbox start or MCP handshake, got {message}"
            );
        } else {
            assert!(
                message.contains("no durable process custody"),
                "non-Linux must refuse before spawn, got {message}"
            );
            assert!(
                !marker.exists(),
                "fat-binary slice ran even though admission should refuse"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_fat_binary_resolution() {
        let temp_dir = tempdir().unwrap();
        let capsule_dir = temp_dir.path();

        // 1. Create a dummy fat binary wrapper directory
        let bin_dir = capsule_dir.join("bin").join("my-tool");
        fs::create_dir_all(&bin_dir).unwrap();

        // 2. Create the exact architectural slice for this machine
        let host_triple = env!("TARGET");
        let arch_slice = bin_dir.join(host_triple);
        #[cfg(unix)]
        write_spawn_marker_script(&arch_slice);

        // The user granted capability for "bin/my-tool"
        let manifest = dummy_manifest("bin/my-tool", vec!["bin/my-tool"]);
        let mcp_client = test_secure_mcp_client();
        let mcp_probe = mcp_client.clone();

        let mut engine = McpHostEngine::new(
            manifest,
            McpServerDef {
                id: "test".to_string(),
                description: None,
                server_type: Some("stdio".to_string()),
                command: Some("bin/my-tool".to_string()),
                args: vec![],
            },
            capsule_dir.to_path_buf(),
            mcp_client,
        )
        .with_runtime_id(Some(crate::registry::RuntimeId::for_test(
            crate::capsule::CapsuleId::from_static("test-capsule"),
            1,
        )));

        let bus = std::sync::Arc::new(astrid_events::EventBus::new());
        let mem_kv = std::sync::Arc::new(astrid_storage::MemoryKvStore::new());
        let kv = astrid_storage::ScopedKvStore::new(mem_kv, "test").unwrap();
        let ctx = CapsuleContext::new(
            astrid_core::PrincipalId::default(),
            std::path::PathBuf::from("/"),
            None,
            kv,
            bus,
            None,
        );

        let error = engine
            .load(&ctx)
            .await
            .expect_err("prepare must reject an unbound principal runtime");
        assert!(error.to_string().contains("changed owners"), "{error}");
        assert!(mcp_probe.inner().list_servers().await.is_empty());
        let owner = astrid_core::PrincipalUid::from_bytes([1; 32]);
        ctx.principal_directory
            .register(ctx.principal.clone(), owner)
            .unwrap();
        engine.load(&ctx).await.expect("preparation should succeed");
        let prepared = engine
            .prepared_command()
            .expect("load stores the resolved slice")
            .to_string();
        assert!(
            prepared.ends_with(host_triple),
            "fat binary resolution must select the host slice before spawn, got {prepared}"
        );
        assert_eq!(engine.prepared_trusted(), Some(false));
        assert!(
            mcp_probe.inner().list_servers().await.is_empty(),
            "load must not start the stdio child before generation activation"
        );

        let moved = astrid_core::PrincipalId::new("moved-mcp-owner").unwrap();
        ctx.principal_directory
            .rename(owner, &ctx.principal, moved.clone())
            .unwrap();
        let denial = engine
            .activate()
            .await
            .expect_err("stale owner must not start MCP");
        assert!(
            denial.to_string().contains("changed before native start"),
            "{denial}"
        );
        assert!(mcp_probe.inner().list_servers().await.is_empty());
        ctx.principal_directory
            .rename(owner, &moved, ctx.principal.clone())
            .unwrap();
        engine
            .load(&ctx)
            .await
            .expect("reprepare with current owner");
        let marker = capsule_dir.join("spawned-marker");

        let result =
            tokio::time::timeout(std::time::Duration::from_secs(5), engine.activate()).await;
        let _ = engine.unload().await;
        let message = result
            .expect("activation must not hang")
            .expect_err("activation must fail")
            .to_string();
        assert_fat_slice_admission(&message, &marker);
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[tokio::test]
    async fn non_linux_mcp_host_engine_refuses_before_spawn() {
        let root = tempdir().unwrap();
        let capsule_dir = root.path();
        let script = capsule_dir.join("host-engine.sh");
        let marker = capsule_dir.join("spawned-marker");
        write_spawn_marker_script(&script);
        let command = script.display().to_string();
        let manifest = dummy_manifest(&command, vec![command.as_str()]);
        let server = manifest.mcp_servers[0].clone();
        let mut engine = McpHostEngine::new(
            manifest,
            server,
            capsule_dir.to_path_buf(),
            test_secure_mcp_client(),
        )
        .with_runtime_id(Some(crate::registry::RuntimeId::for_test(
            crate::capsule::CapsuleId::from_static("test-capsule"),
            1,
        )));
        let kv = astrid_storage::ScopedKvStore::new(
            std::sync::Arc::new(astrid_storage::MemoryKvStore::new()),
            "test",
        )
        .unwrap();
        let ctx = CapsuleContext::new(
            astrid_core::PrincipalId::default(),
            capsule_dir.to_path_buf(),
            None,
            kv,
            std::sync::Arc::new(astrid_events::EventBus::new()),
            None,
        );
        ctx.principal_directory
            .register(
                ctx.principal.clone(),
                astrid_core::PrincipalUid::from_bytes([1; 32]),
            )
            .unwrap();

        engine.load(&ctx).await.expect("preparation should succeed");
        assert_eq!(engine.prepared_trusted(), Some(false));
        let activated =
            tokio::time::timeout(std::time::Duration::from_secs(5), engine.activate()).await;
        let message = activated
            .expect("admission must not hang")
            .expect_err("non-Linux host engine must fail closed")
            .to_string();
        assert!(message.contains("no durable process custody"), "{message}");
        assert!(
            !marker.exists(),
            "host engine spawned despite the admission gate"
        );
        let _ = engine.unload().await;
    }

    #[tokio::test]
    async fn test_fat_binary_missing_architecture() {
        let temp_dir = tempdir().unwrap();
        let capsule_dir = temp_dir.path();

        // 1. Create a dummy fat binary wrapper directory
        let bin_dir = capsule_dir.join("bin").join("my-tool");
        fs::create_dir_all(&bin_dir).unwrap();

        // 2. Create an INCORRECT architectural slice (e.g. they only shipped Windows)
        let arch_slice = bin_dir.join("x86_64-pc-windows-msvc");
        fs::write(&arch_slice, "MZ...").unwrap();

        let manifest = dummy_manifest("bin/my-tool", vec!["bin/my-tool"]);
        let mcp_client = test_secure_mcp_client();

        let mut engine = McpHostEngine::new(
            manifest,
            McpServerDef {
                id: "test".to_string(),
                description: None,
                server_type: Some("stdio".to_string()),
                command: Some("bin/my-tool".to_string()),
                args: vec![],
            },
            capsule_dir.to_path_buf(),
            mcp_client,
        );

        let bus = std::sync::Arc::new(astrid_events::EventBus::new());
        let mem_kv = std::sync::Arc::new(astrid_storage::MemoryKvStore::new());
        let kv = astrid_storage::ScopedKvStore::new(mem_kv, "test").unwrap();
        let ctx = CapsuleContext {
            principal: astrid_core::PrincipalId::default(),
            workspace_root: std::path::PathBuf::from("/"),
            workspace_source: crate::context::WorkspaceSource::HostedPortal(
                std::path::PathBuf::from("/"),
            ),
            home_root: None,
            principal_directory: astrid_storage::PrincipalDirectory::default(),
            principal_store: None,
            #[cfg(not(target_family = "wasm"))]
            workspace_branches: None,
            #[cfg(not(target_family = "wasm"))]
            process_storage_mount_broker: None,
            event_bus: bus,
            client_lifecycle: None,
            secret_elicits: None,
            kv,
            cli_socket_listener: None,
            capsule_registry: None,
            session_token: None,
            device_sessions: Default::default(),
            allowance_store: None,
            identity_store: None,
            schema_catalog: std::sync::Arc::new(crate::schema_catalog::SchemaCatalog::new()),
            profile_cache: None,
            user_cpu: None,
            overlay_registry: None,
            group_config: None,
            local_egress: Vec::new(),
            audit_sink: None,
        };

        let result = engine.load(&ctx).await;

        // It must fail because our env!("TARGET") slice wasn't found inside the directory
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        println!("Error Message Output: {}", err_msg);
        assert!(err_msg.contains("does not contain a valid slice for the current architecture"));
    }

    /// How a paused connect settles once the test releases it.
    #[derive(Clone, Copy)]
    enum ConnectRelease {
        /// Publish the registration, as a successful connection does.
        Publish,
        /// Return this error and do not publish.
        Fail(&'static str),
    }

    /// Connect double that settles only after the test releases it.
    ///
    /// [`ConnectRelease::Publish`] lets disconnect observe that publication.
    /// Cleanup that runs before release sees an absent server and cannot be
    /// counted as reclaiming it. [`ConnectRelease::Fail`] returns after that
    /// same release, so retirement can already be in progress.
    struct PausingConnect {
        server_id: String,
        entered: Notify,
        release: Notify,
        outcome: ConnectRelease,
        publication: Arc<PausedPublication>,
    }

    struct PausedPublication {
        server_id: String,
        running: AtomicBool,
        disconnected: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl ActivationConnectOps for PausingConnect {
        fn retirement_target(&self) -> Box<dyn RetirementTarget> {
            Box::new(Arc::clone(&self.publication))
        }

        async fn connect_dynamic(
            &self,
            server_id: &str,
            config: astrid_mcp::ServerConfig,
        ) -> Result<(), String> {
            assert_eq!(server_id, self.server_id);
            assert_eq!(config.name, self.server_id);
            self.entered.notify_one();
            self.release.notified().await;
            match self.outcome {
                ConnectRelease::Publish => {
                    assert!(
                        self.publication
                            .running
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok(),
                        "the connection publishes its registration once"
                    );
                    Ok(())
                },
                ConnectRelease::Fail(message) => Err(message.to_string()),
            }
        }
    }

    #[async_trait]
    impl RetirementTarget for Arc<PausedPublication> {
        fn begin(&self) {}

        async fn retire(&self) -> Result<(), String> {
            self.disconnected
                .lock()
                .expect("disconnect record")
                .push(self.server_id.clone());
            if self.running.swap(false, Ordering::AcqRel) {
                Ok(())
            } else {
                Err("registration is not in the manager".to_string())
            }
        }
    }

    async fn load_pausing_activation(
        outcome: ConnectRelease,
    ) -> (
        tempfile::TempDir,
        McpHostEngine,
        Arc<PausingConnect>,
        McpTeardown,
        String,
    ) {
        let root = tempdir().unwrap();
        let kv = astrid_storage::ScopedKvStore::new(
            std::sync::Arc::new(astrid_storage::MemoryKvStore::new()),
            "test",
        )
        .unwrap();
        let context = CapsuleContext::new(
            astrid_core::PrincipalId::default(),
            root.path().into(),
            None,
            kv,
            std::sync::Arc::new(astrid_events::EventBus::new()),
            None,
        );
        context
            .principal_directory
            .register(
                context.principal.clone(),
                astrid_core::PrincipalUid::from_bytes([1; 32]),
            )
            .expect("generation-1 test runtime reserves this principal");
        let manifest = dummy_manifest("test-command", vec!["test-command"]);
        let server = manifest.mcp_servers[0].clone();
        let runtime = crate::registry::RuntimeId::for_test(
            crate::capsule::CapsuleId::from_static("test-capsule"),
            1,
        );
        let server_id = crate::engine::mcp::runtime_server_id("test-server", &runtime);
        let probe = Arc::new(PausingConnect {
            server_id: server_id.clone(),
            entered: Notify::new(),
            release: Notify::new(),
            outcome,
            publication: Arc::new(PausedPublication {
                server_id: server_id.clone(),
                running: AtomicBool::new(false),
                disconnected: Mutex::new(Vec::new()),
            }),
        });
        let connect: Arc<dyn ActivationConnectOps> = probe.clone();
        let teardown = McpTeardown::new();
        let observed = teardown.clone();
        let mut engine = McpHostEngine::new(
            manifest,
            server,
            root.path().into(),
            test_secure_mcp_client(),
        )
        .with_runtime_id(Some(runtime))
        .with_activation_probe(connect, teardown);
        engine
            .load(&context)
            .await
            .expect("supported native stdio manifest should prepare");
        (root, engine, probe, observed, server_id)
    }

    #[tokio::test]
    async fn activation_retired_during_connect_fails_and_disconnects_publication() {
        let (_root, mut engine, probe, teardown, server_id) =
            load_pausing_activation(ConnectRelease::Publish).await;
        let activation = engine.activate();
        tokio::pin!(activation);

        tokio::select! {
            biased;
            result = &mut activation => {
                panic!("activation finished before connect paused: {result:?}");
            }
            () = probe.entered.notified() => {}
        }

        teardown.start();
        assert!(
            teardown.retirement_started(),
            "retirement must begin while connect is still pending"
        );
        assert_eq!(
            teardown.server_id().as_deref(),
            Some(server_id.as_str()),
            "the guard must already hold the registration before connect resolves"
        );
        tokio::time::timeout(Duration::from_secs(10), teardown.wait_until_cleanup_parks())
            .await
            .expect("cleanup must park while the activation guard is held");
        assert!(
            probe
                .publication
                .disconnected
                .lock()
                .expect("disconnect record")
                .is_empty(),
            "cleanup must not disconnect before the connection publishes"
        );
        assert!(!probe.publication.running.load(Ordering::Acquire));

        probe.release.notify_one();
        let error = tokio::time::timeout(Duration::from_secs(10), activation)
            .await
            .expect("activation must finish once connect is released")
            .expect_err("retirement during activation must fail the attempt")
            .to_string();
        assert!(
            error.contains("MCP runtime generation was retired during activation"),
            "{error}"
        );
        assert!(
            !error.contains("Failed to connect"),
            "the paused connection itself succeeded: {error}"
        );
        let disconnected = probe
            .publication
            .disconnected
            .lock()
            .expect("disconnect record")
            .clone();
        assert_eq!(disconnected, vec![server_id]);
        assert!(
            !probe.publication.running.load(Ordering::Acquire),
            "cleanup must disconnect the registration the connection published"
        );
        assert_eq!(teardown.server_id(), None);
    }

    #[tokio::test]
    async fn activation_retired_during_failed_connect_reports_both_causes() {
        let (_root, mut engine, probe, teardown, server_id) =
            load_pausing_activation(ConnectRelease::Fail("stdio handshake rejected")).await;
        let activation = engine.activate();
        tokio::pin!(activation);

        tokio::select! {
            biased;
            result = &mut activation => {
                panic!("activation finished before connect paused: {result:?}");
            }
            () = probe.entered.notified() => {}
        }

        teardown.start();
        assert!(
            teardown.retirement_started(),
            "retirement must begin while the failing connect is still pending"
        );
        probe.release.notify_one();
        let error = tokio::time::timeout(Duration::from_secs(10), activation)
            .await
            .expect("activation must finish once the failing connect is released")
            .expect_err("a connect failure during retirement must fail the attempt")
            .to_string();
        assert!(
            error.contains("MCP runtime generation was retired during activation"),
            "{error}"
        );
        assert!(
            error.contains("Failed to connect MCP host engine: stdio handshake rejected"),
            "{error}"
        );
        assert_eq!(
            probe
                .publication
                .disconnected
                .lock()
                .expect("disconnect record")
                .clone(),
            vec![server_id]
        );
        assert!(
            !probe.publication.running.load(Ordering::Acquire),
            "a failed connect must not publish a registration"
        );
        assert_eq!(teardown.server_id(), None);
    }
}
