use std::sync::Arc;
use std::time::Duration;

use super::*;

fn handler() -> Arc<CapabilitiesHandler> {
    Arc::new(CapabilitiesHandler::new())
}

fn manual_configs() -> ServersConfig {
    let mut stored = ServerConfig::sse("canonical", "https://example.invalid/mcp")
        .with_restart_policy(RestartPolicy::Always);
    stored.description = Some("keep".to_owned());
    let mut configs = ServersConfig::default();
    configs.servers.insert("alias".to_owned(), stored);
    configs
}

fn assert_static_config_preserved(manager: &ServerManager) {
    assert_eq!(manager.configured_count(), 1);
    let config = manager.get_config("alias").expect("static entry remains");
    assert_eq!(config.name, "canonical");
    assert_eq!(config.description.as_deref(), Some("keep"));
    assert!(manager.get_config("canonical").is_none());
}

async fn replace_alias(manager: &ServerManager) -> Arc<Registration> {
    let mut running = manager.running.write().await;
    running.insert(
        "alias".to_owned(),
        RunningServer::new(ServerConfig::sse(
            "alias",
            "https://replacement.invalid/mcp",
        )),
    );
    Arc::clone(
        &running
            .get("alias")
            .expect("replacement occupies the name")
            .registration,
    )
}

#[tokio::test]
async fn static_map_key_is_the_registry_identity() {
    let manager = ServerManager::new(manual_configs());
    let registration = manager
        .start_registration("alias")
        .await
        .expect("manual key should register");

    assert_eq!(registration.key(), "alias");
    assert_eq!(registration.config().name, "canonical");
    assert_static_config_preserved(&manager);
    assert!(manager.is_running("alias").await);
    assert!(!manager.is_running("canonical").await);

    let mismatch = ServerConfig::stdio("canonical", "echo");
    let Err(error) = manager.register("alias", mismatch).await else {
        panic!("dynamic registration still requires the key and config name to match");
    };
    assert!(matches!(error, McpError::ConfigError(_)));
}

#[tokio::test]
async fn publish_marks_only_the_registration_that_started_it() {
    let manager = ServerManager::new(manual_configs());
    let registration = manager.start_registration("alias").await.expect("register");
    registration.fabricate_success(4);

    manager
        .connect_server(&registration, handler(), None)
        .await
        .expect("publish onto the same registration");

    assert_static_config_preserved(&manager);
    let running = manager.running.read().await;
    let server = running.get("alias").expect("registration remains");
    assert!(Arc::ptr_eq(&server.registration, &registration));
    assert!(server.ready);
    assert_eq!(server.marker, 4);
}

#[tokio::test]
async fn publish_does_not_install_into_a_replacement() {
    let manager = Arc::new(ServerManager::new(manual_configs()));
    let registration = manager.start_registration("alias").await.expect("register");
    registration.fabricate_success(11);
    let mut pause = registration.arm_publish_pause();
    let connecting = {
        let manager = Arc::clone(&manager);
        let registration = Arc::clone(&registration);
        tokio::spawn(async move { manager.connect_server(&registration, handler(), None).await })
    };

    tokio::time::timeout(Duration::from_secs(2), pause.wait_until_reached())
        .await
        .expect("publish waits before taking the registry slot");
    let replacement = replace_alias(&manager).await;
    pause.resume();

    let error = connecting
        .await
        .expect("connect task")
        .expect_err("the original handshake lost the name");
    assert!(matches!(error, McpError::ServerNotRunning { .. }));
    assert_static_config_preserved(&manager);
    let running = manager.running.read().await;
    let server = running.get("alias").expect("replacement remains");
    assert!(Arc::ptr_eq(&server.registration, &replacement));
    assert!(!server.ready);
    assert_eq!(server.marker, 0);
}

#[tokio::test]
async fn failed_handshake_removes_only_its_own_registration() {
    let manager = ServerManager::new(manual_configs());
    let registration = manager.start_registration("alias").await.expect("register");

    let error = manager
        .connect_server(&registration, handler(), None)
        .await
        .expect_err("sse handshake is unsupported");
    assert!(matches!(error, McpError::ConfigError(_)));
    assert!(manager.registration("alias").await.is_none());
    assert_static_config_preserved(&manager);
}

#[tokio::test]
async fn failed_handshake_does_not_remove_a_replacement() {
    let manager = Arc::new(ServerManager::new(manual_configs()));
    let registration = manager.start_registration("alias").await.expect("register");
    let mut pause = registration.arm_publish_pause();
    let connecting = {
        let manager = Arc::clone(&manager);
        let registration = Arc::clone(&registration);
        tokio::spawn(async move { manager.connect_server(&registration, handler(), None).await })
    };

    tokio::time::timeout(Duration::from_secs(2), pause.wait_until_reached())
        .await
        .expect("failed dial waits before cleanup");
    let replacement = replace_alias(&manager).await;
    pause.resume();

    let error = connecting
        .await
        .expect("connect task")
        .expect_err("original dial failed");
    assert!(matches!(error, McpError::ConfigError(_)));
    assert_static_config_preserved(&manager);
    let current = manager
        .registration("alias")
        .await
        .expect("replacement remains registered");
    assert!(Arc::ptr_eq(&current, &replacement));
}

#[tokio::test]
async fn startup_does_not_touch_a_registration_it_does_not_own() {
    let manager = ServerManager::new(manual_configs());
    let original = manager.start_registration("alias").await.expect("register");
    let replacement = replace_alias(&manager).await;

    let error = manager
        .connect_server(&original, handler(), None)
        .await
        .expect_err("the name belongs to the replacement");
    assert!(matches!(error, McpError::ServerNotRunning { .. }));
    assert_static_config_preserved(&manager);
    let current = manager.registration("alias").await.expect("replacement");
    assert!(Arc::ptr_eq(&current, &replacement));
    let running = manager.running.read().await;
    let server = running.get("alias").expect("replacement server");
    assert!(!server.ready);
    assert_eq!(server.marker, 0);
}

enum RestartPath {
    Explicit,
    Policy,
}

async fn restart_against_replacement(path: RestartPath) {
    let manager = Arc::new(ServerManager::new(manual_configs()));
    manager
        .start_registration("alias")
        .await
        .expect("initial registration");
    let mut pause = manager.arm_restart_pause();
    let manager_for_restart = Arc::clone(&manager);
    let task = match path {
        RestartPath::Explicit => {
            tokio::spawn(async move { manager_for_restart.restart("alias", handler(), None).await })
        },
        RestartPath::Policy => tokio::spawn(async move {
            manager_for_restart
                .restart_if_allowed("alias", handler(), None)
                .await
                .map(drop)
        }),
    };

    tokio::time::timeout(Duration::from_secs(2), pause.wait_until_reached())
        .await
        .expect("restart waits after detaching the old registration");
    assert!(
        !manager.is_running("alias").await,
        "the old registration is detached before a replacement is inserted"
    );
    let replacement = manager
        .start_registration("alias")
        .await
        .expect("replacement occupies the vacated name");
    pause.resume();

    let error = task
        .await
        .expect("restart task")
        .expect_err("restart must not take the replacement's slot");
    assert!(matches!(error, McpError::ServerAlreadyRunning { .. }));
    assert_static_config_preserved(&manager);
    let current = manager.registration("alias").await.expect("replacement");
    assert!(Arc::ptr_eq(&current, &replacement));
}

#[tokio::test]
async fn restart_does_not_delete_a_replacement() {
    restart_against_replacement(RestartPath::Explicit).await;
}

#[tokio::test]
async fn policy_restart_does_not_delete_a_replacement() {
    restart_against_replacement(RestartPath::Policy).await;
}
