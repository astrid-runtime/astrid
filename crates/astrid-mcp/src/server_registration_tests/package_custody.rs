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
    let manager = ServerManager::new(manual_configs());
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
        Err(McpError::AuthorizationFailed { .. })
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
}
