//! Package custody must survive a name-based restart request.

use super::*;
use astrid_core::native_executable::PackageDirectory;

#[tokio::test]
async fn name_based_restart_preserves_the_pinned_insertion() {
    let dir = tempfile::tempdir().unwrap();
    let root = PackageDirectory::open(dir.path()).unwrap();
    let program = root.path().join("fixture");
    std::fs::write(&program, b"fixture").unwrap();
    let package = root.executable(&program).unwrap();
    let missing_command = root.path().join("missing-static-program");
    let mut configs = ServersConfig::default();
    configs.servers.insert(
        "alias".to_owned(),
        ServerConfig::stdio("alias", missing_command.to_str().unwrap())
            .trusted()
            .with_restart_policy(RestartPolicy::Always),
    );
    let manager = ServerManager::new(configs.clone());
    let registration = manager
        .register_with_package(
            "alias",
            ServerConfig::stdio("alias", program.to_str().unwrap()),
            Some(package),
        )
        .await
        .unwrap();

    assert!(matches!(
        manager.restart("alias", handler(), None).await,
        Err(McpError::AuthorizationFailed { reason })
            if reason == "native MCP package restart requires its capsule owner"
    ));
    assert!(
        !manager
            .restart_if_allowed("alias", handler(), None)
            .await
            .unwrap()
    );
    let current = manager.registration("alias").await.unwrap();
    assert!(Arc::ptr_eq(&registration, &current));
    assert_eq!(current.package().unwrap().path(), program);

    let ordinary = ServerManager::new(configs);
    ordinary
        .register(
            "alias",
            ServerConfig::stdio("alias", program.to_str().unwrap()),
        )
        .await
        .unwrap();
    assert!(ordinary.should_restart("alias").await);
    let error = ordinary
        .restart("alias", handler(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(error, McpError::ServerStartFailed { .. }),
        "{error:?}"
    );
    assert!(ordinary.registration("alias").await.is_none());
}
