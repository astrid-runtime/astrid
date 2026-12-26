use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::sync::Mutex;
#[cfg(unix)]
use tracing::field::{Field, Visit};
#[cfg(unix)]
use tracing::span::{Attributes, Id, Record};
#[cfg(unix)]
use tracing::{Event, Metadata, Subscriber};

use super::*;

#[cfg(unix)]
use super::tests::{
    RELUCTANT_DESCENDANT_PID_ENV, RELUCTANT_FIXTURE_ENV, assert_process_terminated,
};
#[cfg(unix)]
use nix::sys::signal::{Signal, kill, killpg};
#[cfg(unix)]
use nix::unistd::{Pid, getpgid, getpgrp};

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
async fn superseded_registration_never_starts_its_process() {
    let temp = tempfile::tempdir().expect("tempdir");
    let logs = temp.path().join("logs");
    let manager =
        Arc::new(ServerManager::new(ServersConfig::default()).with_capsule_log_dir(logs.clone()));
    let old = manager
        .register("alias", ServerConfig::stdio("alias", "unused").trusted())
        .await
        .expect("register original");
    let mut pause = old.arm_start_pause();
    let connecting = tokio::spawn({
        let manager = Arc::clone(&manager);
        let old = Arc::clone(&old);
        async move { manager.connect_server(&old, handler(), None).await }
    });
    tokio::time::timeout(Duration::from_secs(2), pause.wait_until_reached())
        .await
        .expect("connection passed the initial observation");
    let replacement = replace_alias(&manager).await;
    pause.resume();
    let result = tokio::time::timeout(Duration::from_secs(2), connecting)
        .await
        .expect("connection finishes")
        .expect("connection task");

    assert!(matches!(result, Err(McpError::ServerNotRunning { .. })));
    assert!(!logs.exists());
    let current = manager
        .registration("alias")
        .await
        .expect("replacement remains");
    assert!(Arc::ptr_eq(&current, &replacement));
}

#[cfg(unix)]
async fn park_unpublished_child(
    manager: &Arc<ServerManager>,
    name: &str,
) -> (
    Arc<Registration>,
    tokio::task::JoinHandle<McpResult<()>>,
    Pid,
    registration::PausePermit,
) {
    let home = tempfile::tempdir().unwrap();
    let pid_path = home.path().join("child.pid");
    let mut config = ServerConfig::stdio(name, "/bin/sh").trusted();
    config.args = vec![
        "-c".to_owned(),
        "printf '%s' \"$$\" > \"$1\"; while :; do sleep 1; done".to_owned(),
        "fixture".to_owned(),
        pid_path.to_string_lossy().into_owned(),
    ];
    let registration = manager.register(name, config).await.unwrap();
    let mut paused = registration.arm_handshake_pause();
    let connecting = tokio::spawn({
        let manager = Arc::clone(manager);
        let registration = Arc::clone(&registration);
        async move { manager.connect_server(&registration, handler(), None).await }
    });
    tokio::time::timeout(Duration::from_secs(2), paused.wait_until_reached())
        .await
        .unwrap();
    let pid = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(text) = std::fs::read_to_string(&pid_path)
                && let Ok(pid) = text.parse::<i32>()
            {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        manager
            .running
            .read()
            .await
            .get(name)
            .unwrap()
            .service
            .is_none()
    );
    (registration, connecting, Pid::from_raw(pid), paused)
}

#[cfg(unix)]
#[tokio::test]
async fn stop_waits_for_the_child_before_handshake_publication() {
    let name = "pending-stop";
    let manager = Arc::new(ServerManager::new(ServersConfig::default()));
    let (_, connecting, pid, _pause) = park_unpublished_child(&manager, name).await;
    tokio::time::timeout(Duration::from_secs(6), manager.stop(name))
        .await
        .unwrap()
        .unwrap();
    assert_process_terminated(pid);
    assert!(!manager.is_running(name).await);
    assert!(matches!(
        connecting.await.unwrap(),
        Err(McpError::ServerNotRunning { .. })
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn exact_stop_reaps_unpublished_child_after_name_reuse() {
    let name = "pending-stop";
    let manager = Arc::new(ServerManager::new(ServersConfig::default()));
    let (registration, connecting, pid, _pause) = park_unpublished_child(&manager, name).await;
    let previous = manager.running.write().await.remove(name).unwrap();
    let replacement = manager
        .register(name, ServerConfig::stdio(name, "unused"))
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(6),
        manager.stop_registration(&registration),
    )
    .await
    .unwrap()
    .unwrap();
    assert_process_terminated(pid);
    assert!(Arc::ptr_eq(
        &manager.registration(name).await.unwrap(),
        &replacement
    ));
    drop(previous);
    assert!(matches!(
        connecting.await.unwrap(),
        Err(McpError::ServerNotRunning { .. })
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_reaps_detached_child_while_its_transport_owner_is_parked() {
    let name = "detached-at-shutdown";
    let manager = Arc::new(ServerManager::new(ServersConfig::default()));
    let (_, connecting, pid, pause) = park_unpublished_child(&manager, name).await;
    let detached = manager.running.write().await.remove(name).unwrap();
    let replacement = manager
        .register(name, ServerConfig::stdio(name, "unused"))
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(&replacement, &detached.registration));

    tokio::time::timeout(Duration::from_secs(6), manager.shutdown())
        .await
        .expect("detached process must not depend on its waiting transport")
        .unwrap();
    assert_process_terminated(pid);
    assert!(!connecting.is_finished(), "handshake is still parked");

    pause.resume();
    assert!(
        tokio::time::timeout(Duration::from_secs(6), connecting)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    drop(detached);
}

#[cfg(unix)]
mod pipe_setup_failure {
    use super::*;
    use process_wrap::tokio::{ChildWrapper, CommandWrap, CommandWrapper};
    use std::future::Future;
    use std::io;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::oneshot;

    #[derive(Debug)]
    struct MissingStdout {
        pid: Arc<AtomicU32>,
        entered: Option<oneshot::Sender<()>>,
        release: Option<oneshot::Receiver<()>>,
        report_success: bool,
    }

    #[derive(Debug)]
    struct HeldCleanup {
        child: Box<dyn ChildWrapper>,
        entered: Option<oneshot::Sender<()>>,
        release: Option<oneshot::Receiver<()>>,
        report_success: bool,
    }

    impl ChildWrapper for HeldCleanup {
        fn inner(&self) -> &dyn ChildWrapper {
            self.child.as_ref()
        }
        fn inner_mut(&mut self) -> &mut dyn ChildWrapper {
            self.child.as_mut()
        }
        fn into_inner(self: Box<Self>) -> Box<dyn ChildWrapper> {
            self.child
        }

        fn kill(&mut self) -> Box<dyn Future<Output = io::Result<()>> + Send + '_> {
            Box::new(async {
                if let Some(entered) = self.entered.take() {
                    let _ = entered.send(());
                }
                if let Some(release) = self.release.take() {
                    let _ = release.await;
                }
                Box::into_pin(self.child.kill()).await?;
                if self.report_success {
                    Ok(())
                } else {
                    Err(io::Error::other("fixture cleanup confirmation missing"))
                }
            })
        }
    }

    impl CommandWrapper for MissingStdout {
        fn pre_spawn(
            &mut self,
            command: &mut tokio::process::Command,
            _: &CommandWrap,
        ) -> io::Result<()> {
            command.stdout(Stdio::null());
            Ok(())
        }

        fn wrap_child(
            &mut self,
            child: Box<dyn ChildWrapper>,
            _: &CommandWrap,
        ) -> io::Result<Box<dyn ChildWrapper>> {
            self.pid.store(
                child.id().expect("spawned child has a PID"),
                Ordering::Release,
            );
            Ok(Box::new(HeldCleanup {
                child,
                entered: self.entered.take(),
                release: self.release.take(),
                report_success: self.report_success,
            }))
        }
    }

    struct PendingChild {
        connecting: tokio::task::JoinHandle<McpResult<()>>,
        release: oneshot::Sender<()>,
        pid: Pid,
    }

    async fn fail_before_pipes(manager: &Arc<ServerManager>, report_success: bool) -> PendingChild {
        let name = "pipe-failure";
        let registration = manager
            .register(name, ServerConfig::stdio(name, "/bin/sh").trusted())
            .await
            .unwrap();
        let child_pid = Arc::new(AtomicU32::new(0));
        let (entered, started_cleanup) = oneshot::channel();
        let (release, blocked_cleanup) = oneshot::channel();
        let missing_pipe = MissingStdout {
            pid: Arc::clone(&child_pid),
            entered: Some(entered),
            release: Some(blocked_cleanup),
            report_success,
        };
        let connecting = tokio::spawn({
            let manager = Arc::clone(manager);
            async move {
                manager
                    .connect_server_with_stdio_start(&registration, handler(), None, move |start| {
                        let mut command = tokio::process::Command::new("/bin/sh");
                        command.args(["-c", "while :; do sleep 1; done"]);
                        let mut wrapped = crate::server_process::wrap_process_tree(command);
                        wrapped.wrap(missing_pipe);
                        start.spawn(wrapped)
                    })
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), started_cleanup)
            .await
            .unwrap()
            .unwrap();
        let pid = i32::try_from(child_pid.load(Ordering::Acquire)).unwrap();
        assert!(pid > 1);
        PendingChild {
            connecting,
            release,
            pid: Pid::from_raw(pid),
        }
    }

    #[tokio::test]
    async fn start_failure_waits_for_the_child_whose_pipe_setup_failed() {
        let manager = Arc::new(ServerManager::new(ServersConfig::default()));
        let name = "pipe-failure";
        let PendingChild {
            mut connecting,
            release,
            pid,
        } = fail_before_pipes(&manager, true).await;
        let previous = manager.running.write().await.remove(name).unwrap();
        let replacement = manager
            .register(name, ServerConfig::stdio(name, "unused"))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut connecting)
                .await
                .is_err()
        );
        release.send(()).unwrap();

        let error = tokio::time::timeout(Duration::from_secs(6), connecting)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(matches!(error, McpError::ServerStartFailed { .. }));
        assert!(error.to_string().contains("child stdout was unavailable"));
        assert!(Arc::ptr_eq(
            &manager.registration(name).await.unwrap(),
            &replacement
        ));
        drop(previous);
        assert_process_terminated(pid);
    }

    #[tokio::test]
    async fn shutdown_waits_for_cleanup_after_the_registration_is_detached() {
        let manager = Arc::new(ServerManager::new(ServersConfig::default()));
        let PendingChild {
            connecting,
            release,
            pid,
        } = fail_before_pipes(&manager, true).await;
        let detached = manager
            .running
            .write()
            .await
            .remove("pipe-failure")
            .unwrap();
        let mut shutdown = Box::pin(manager.shutdown());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut shutdown)
                .await
                .is_err()
        );
        assert!(
            manager
                .register("late", ServerConfig::stdio("late", "unused"))
                .await
                .is_err()
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(6), shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_process_terminated(pid);
        assert!(connecting.await.unwrap().is_err());
        drop(detached);
    }
    #[tokio::test]
    async fn dropping_shutdown_waiter_keeps_its_drain_and_result() {
        let manager = Arc::new(ServerManager::new(ServersConfig::default()));
        let PendingChild {
            connecting,
            release,
            pid,
        } = fail_before_pipes(&manager, false).await;
        let mut shutdown = Box::pin(manager.shutdown());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut shutdown)
                .await
                .is_err()
        );
        let mut completion = manager.shutdown_completion();
        drop(shutdown);
        release.send(()).unwrap();

        // Observe the original drain before starting another shutdown call.
        let result =
            tokio::time::timeout(Duration::from_secs(6), completion.wait_for(Option::is_some))
                .await
                .unwrap()
                .unwrap()
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap_err()
                .clone();
        assert!(result.contains("fixture cleanup confirmation missing"));
        let repeated = manager.shutdown().await.unwrap_err();
        assert!(matches!(repeated, McpError::ConnectionFailed(reason) if reason == result));
        assert_process_terminated(pid);
        assert!(connecting.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn shutdown_reports_an_unconfirmed_detached_child() {
        let manager = Arc::new(ServerManager::new(ServersConfig::default()));
        let PendingChild {
            connecting,
            release,
            pid,
        } = fail_before_pipes(&manager, false).await;
        let detached = manager
            .running
            .write()
            .await
            .remove("pipe-failure")
            .unwrap();
        release.send(()).unwrap();
        let error = tokio::time::timeout(Duration::from_secs(6), manager.shutdown())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("fixture cleanup confirmation missing")
        );
        assert!(connecting.await.unwrap().is_err());
        assert_process_terminated(pid);
        drop(detached);
    }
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

#[cfg(unix)]
fn tracked_group(group: Pid) -> Option<Pid> {
    (group != getpgrp() && group.as_raw() > 1).then_some(group)
}

#[cfg(unix)]
fn foreign_fixture_group(descendant: Pid) -> Option<Pid> {
    getpgid(Some(descendant)).ok().and_then(tracked_group)
}

#[cfg(unix)]
fn line_is_live_fixture(line: &str, group: i32) -> bool {
    let mut fields = line.split_whitespace();
    let Some(pgid) = fields.next().and_then(|field| field.parse::<i32>().ok()) else {
        return false;
    };
    let Some(state) = fields.next() else {
        return false;
    };
    pgid == group
        && !state.starts_with('Z')
        && (line.contains("reluctant_mcp_server_fixture") || line.contains("astrid-mcp-descendant"))
}

#[cfg(unix)]
fn group_still_runs_fixture(group: Pid) -> bool {
    let Ok(output) = std::process::Command::new("/bin/ps")
        .args(["-axww", "-o", "pgid=,state=,command="])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line_is_live_fixture(line, group.as_raw()))
}

/// Aborts a detached connect task and kills only this fixture's foreign group.
///
/// The fixture traps `SIGTERM`. Dropping `OwnedProcessTransport` only
/// schedules a kill that a panic or runtime shutdown can lose, and dropping
/// the connect task detaches it. On drop, signal the recorded group only when
/// it is still executable and its command is this fixture.
#[cfg(unix)]
#[must_use = "drop aborts the connect task and kills the fixture group"]
struct LiveFixtureGuard {
    group: Option<Pid>,
    task: Option<tokio::task::JoinHandle<McpResult<()>>>,
}

#[cfg(unix)]
impl LiveFixtureGuard {
    fn new(task: tokio::task::JoinHandle<McpResult<()>>) -> Self {
        Self {
            group: None,
            task: Some(task),
        }
    }

    fn watch(&mut self, descendant: Pid) {
        self.group = foreign_fixture_group(descendant);
    }

    fn watches_foreign_group(&self) -> bool {
        self.group.is_some()
    }

    fn take_task(&mut self) -> tokio::task::JoinHandle<McpResult<()>> {
        self.task
            .take()
            .expect("connect task is still owned by the cleanup guard")
    }
}

#[cfg(unix)]
impl Drop for LiveFixtureGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let Some(group) = self.group.take() {
            terminate_live_fixture_group(group);
        }
    }
}

#[cfg(unix)]
fn terminate_live_fixture_group(group: Pid) {
    if tracked_group(group).is_none() || !group_still_runs_fixture(group) {
        return;
    }
    // Recheck immediately before the signal. `ps` is only a snapshot, and
    // `killpg` must not target the test process group or a reserved id.
    if let Some(group) = tracked_group(group) {
        let _ = killpg(group, Signal::SIGKILL);
    }
}

#[cfg(unix)]
fn reluctant_fixture_config(
    executable: &std::path::Path,
    pid_file: &std::path::Path,
) -> ServerConfig {
    let mut config = ServerConfig::stdio("alias", executable.to_string_lossy()).trusted();
    config.args = vec![
        "--ignored".to_string(),
        "--exact".to_string(),
        "server::tests::reluctant_mcp_server_fixture".to_string(),
        "--quiet".to_string(),
        "--nocapture".to_string(),
        "--test-threads=1".to_string(),
    ];
    config
        .env
        .insert(RELUCTANT_FIXTURE_ENV.to_string(), "1".to_string());
    config.env.insert(
        RELUCTANT_DESCENDANT_PID_ENV.to_string(),
        pid_file.to_string_lossy().into_owned(),
    );
    config
}

#[cfg(unix)]
async fn wait_for_descendant_pid(pid_file: &std::path::Path) -> Pid {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !pid_file.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fixture descendant should report its pid");
    let recorded = std::fs::read_to_string(pid_file).expect("read descendant pid");
    let descendant_pid = recorded
        .trim()
        .parse::<i32>()
        .expect("parse descendant pid");
    Pid::from_raw(descendant_pid)
}

#[cfg(unix)]
#[tokio::test]
async fn retry_closes_the_prior_service_before_reusing_its_registration() {
    let home = tempfile::tempdir().unwrap();
    let pid_file = home.path().join("child.pid");
    let executable = std::env::current_exe().unwrap();
    let manager = ServerManager::new(ServersConfig::default());
    let registration = manager
        .register("alias", reluctant_fixture_config(&executable, &pid_file))
        .await
        .unwrap();
    manager
        .connect_server(&registration, handler(), None)
        .await
        .unwrap();
    let descendant = wait_for_descendant_pid(&pid_file).await;
    {
        let running = manager.running.read().await;
        running
            .get("alias")
            .unwrap()
            .service
            .as_ref()
            .unwrap()
            .cancellation_token()
            .cancel();
    }
    registration.fabricate_success(19);
    tokio::time::timeout(
        Duration::from_secs(8),
        manager.connect_server(&registration, handler(), None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_process_terminated(descendant);
    let running = manager.running.read().await;
    let current = running.get("alias").unwrap();
    assert_eq!(current.marker, 19);
    assert!(current.service.is_none());
    assert!(Arc::ptr_eq(&current.registration, &registration));
}

#[cfg(unix)]
#[test]
fn fixture_cleanup_tracks_only_a_foreign_process_group() {
    assert!(tracked_group(Pid::from_raw(0)).is_none());
    assert!(tracked_group(Pid::from_raw(1)).is_none());
    assert!(tracked_group(Pid::from_raw(-1)).is_none());
    assert!(tracked_group(getpgrp()).is_none());

    let raw = getpgrp().as_raw();
    let foreign_raw = if raw == i32::MAX {
        2
    } else {
        raw.saturating_add(1).max(2)
    };
    let foreign = Pid::from_raw(foreign_raw);
    if foreign != getpgrp() {
        assert_eq!(tracked_group(foreign), Some(foreign));
    }
}

#[cfg(unix)]
#[test]
fn fixture_cleanup_identifies_only_a_live_fixture_command() {
    let group = 4_242;
    assert!(line_is_live_fixture(
        "4242 Ss /tmp/astrid server::tests::reluctant_mcp_server_fixture --quiet",
        group
    ));
    assert!(line_is_live_fixture(
        "4242 S /bin/sh -c trap astrid-mcp-descendant /tmp/descendant.pid",
        group
    ));
    assert!(!line_is_live_fixture(
        "4242 Z /bin/sh astrid-mcp-descendant",
        group
    ));
    assert!(!line_is_live_fixture(
        "4242 Z+ /bin/sh astrid-mcp-descendant",
        group
    ));
    assert!(!line_is_live_fixture(
        "4243 S /bin/sh astrid-mcp-descendant",
        group
    ));
    assert!(!line_is_live_fixture("4242 R /usr/bin/sleep 30", group));
    assert!(!line_is_live_fixture("not a process row", group));
}

#[cfg(unix)]
#[derive(Clone)]
struct ConnectionLogSubscriber {
    messages: Arc<Mutex<Vec<String>>>,
}

#[cfg(unix)]
struct ConnectionLog {
    messages: Arc<Mutex<Vec<String>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

#[cfg(unix)]
impl ConnectionLog {
    fn install() -> Self {
        let messages = Arc::new(Mutex::new(Vec::new()));
        let guard = tracing::subscriber::set_default(ConnectionLogSubscriber {
            messages: Arc::clone(&messages),
        });
        Self {
            messages,
            _guard: guard,
        }
    }

    fn established_count(&self) -> usize {
        self.messages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|message| message.contains("MCP connection established"))
            .count()
    }
}

#[cfg(unix)]
struct MessageVisitor(Option<String>);

#[cfg(unix)]
impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0 = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" && self.0.is_none() {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

#[cfg(unix)]
impl Subscriber for ConnectionLogSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = MessageVisitor(None);
        event.record(&mut visitor);
        if let Some(message) = visitor.0 {
            self.messages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(message);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[cfg(unix)]
#[tokio::test]
async fn lost_race_closes_a_real_orphaned_process_tree() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pid_file = temp.path().join("descendant.pid");
    let executable = std::env::current_exe().expect("current test executable");
    let config = reluctant_fixture_config(&executable, &pid_file);
    let manager = Arc::new(ServerManager::new(manual_configs()));
    let registration = manager
        .register("alias", config)
        .await
        .expect("register the real fixture");
    let log = ConnectionLog::install();
    let mut pause = registration.arm_publish_pause();
    let mut cleanup = LiveFixtureGuard::new({
        let manager = Arc::clone(&manager);
        let registration = Arc::clone(&registration);
        tokio::spawn(async move { manager.connect_server(&registration, handler(), None).await })
    });

    tokio::time::timeout(Duration::from_secs(30), pause.wait_until_reached())
        .await
        .expect("the real handshake finishes and waits before publishing");
    let descendant = wait_for_descendant_pid(&pid_file).await;
    cleanup.watch(descendant);
    assert!(
        cleanup.watches_foreign_group(),
        "fixture process group must differ from the test process"
    );
    assert!(kill(descendant, None).is_ok());
    {
        let running = manager.running.read().await;
        let original = running.get("alias").expect("original slot");
        assert!(Arc::ptr_eq(&original.registration, &registration));
        assert!(!original.ready, "the dialed session is not published yet");
    }

    let replacement = replace_alias(&manager).await;
    pause.resume();
    let error = cleanup
        .take_task()
        .await
        .expect("connect task")
        .expect_err("the real handshake lost the name");
    assert!(matches!(error, McpError::ServerNotRunning { .. }));
    assert_eq!(
        log.established_count(),
        0,
        "a handshake that loses its name must not report a connection"
    );
    assert_process_terminated(descendant);
    assert_static_config_preserved(&manager);

    let current = manager
        .registration("alias")
        .await
        .expect("replacement remains registered");
    assert!(Arc::ptr_eq(&current, &replacement));
    assert!(
        !manager
            .running
            .read()
            .await
            .get("alias")
            .expect("replacement")
            .ready
    );
}

#[cfg(target_os = "linux")]
#[path = "server_registration_tests/package_custody.rs"]
mod package_custody;

#[tokio::test]
async fn note_restart_does_not_account_against_a_replacement() {
    let manager = ServerManager::new(manual_configs());
    let original = manager.start_registration("alias").await.expect("register");
    let replacement = replace_alias(&manager).await;

    super::registration::note_restart(&manager, &original, 3, Some(std::time::Instant::now()))
        .await;

    let running = manager.running.read().await;
    let server = running.get("alias").expect("replacement");
    assert!(Arc::ptr_eq(&server.registration, &replacement));
    assert_eq!(server.restart_count, 0);
    assert!(server.last_restart_attempt.is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn published_session_logs_the_connection_once() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pid_file = temp.path().join("descendant.pid");
    let executable = std::env::current_exe().expect("current test executable");
    let config = reluctant_fixture_config(&executable, &pid_file);
    let manager = Arc::new(ServerManager::new(ServersConfig::default()));
    let registration = manager
        .register("alias", config)
        .await
        .expect("register the real fixture");
    let log = ConnectionLog::install();
    let mut cleanup = LiveFixtureGuard::new({
        let manager = Arc::clone(&manager);
        let registration = Arc::clone(&registration);
        tokio::spawn(async move { manager.connect_server(&registration, handler(), None).await })
    });
    let descendant = wait_for_descendant_pid(&pid_file).await;
    cleanup.watch(descendant);
    let result = tokio::time::timeout(Duration::from_secs(30), cleanup.take_task())
        .await
        .expect("handshake finishes")
        .expect("connect task");
    assert!(
        result.is_ok(),
        "publication should succeed before the connection is logged: {result:?}"
    );
    assert_eq!(log.established_count(), 1);
    manager
        .stop("alias")
        .await
        .expect("stop the published server");
    assert_process_terminated(descendant);
}

#[tokio::test]
async fn occupied_dynamic_name_is_refused_before_verification() {
    let manager = ServerManager::new(ServersConfig::default());
    manager
        .register("alias", ServerConfig::stdio("alias", "echo").trusted())
        .await
        .expect("first registration");
    let _ = crate::config::take_binary_verifications();

    let Err(error) = manager
        .register(
            "alias",
            ServerConfig::stdio("alias", "missing-mcp-binary").with_hash("not-a-blake3-hash"),
        )
        .await
    else {
        panic!("occupied name was registered");
    };

    assert_eq!(
        crate::config::take_binary_verifications(),
        0,
        "an occupied dynamic name must be refused before binary verification, got {error}"
    );
    assert!(
        matches!(
            error,
            McpError::ServerAlreadyRunning { ref name } if name == "alias"
        ),
        "occupied dynamic registration returned {error}"
    );
    let current = manager
        .registration("alias")
        .await
        .expect("original remains");
    assert_eq!(current.config().command.as_deref(), Some("echo"));
}

#[cfg(unix)]
#[tokio::test]
async fn startup_handshake_uses_the_bounded_catalog_fetch() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pid_file = temp.path().join("descendant.pid");
    let executable = std::env::current_exe().expect("current test executable");
    let config = reluctant_fixture_config(&executable, &pid_file);
    let manager = Arc::new(ServerManager::new(ServersConfig::default()));
    let registration = manager
        .register("alias", config)
        .await
        .expect("register the real fixture");
    // Two bytes still pay for the retained `[]` and leave a two-byte page
    // budget. The fixture's empty tools page is larger, so this startup must
    // fail closed. A one-byte limit never reaches `tools/list`.
    let mut cleanup = LiveFixtureGuard::new({
        let manager = Arc::clone(&manager);
        let registration = Arc::clone(&registration);
        tokio::spawn(async move {
            // The limit does not cross `spawn`, and the handshake future is
            // boxed so this task stays under the large-future lint.
            Box::pin(crate::catalog_fetch::with_frame_limit(2, async move {
                manager.connect_server(&registration, handler(), None).await
            }))
            .await
        })
    });
    let descendant = wait_for_descendant_pid(&pid_file).await;
    cleanup.watch(descendant);
    let result = tokio::time::timeout(Duration::from_secs(30), cleanup.take_task())
        .await
        .expect("handshake finishes")
        .expect("connect task");
    let error = result.expect_err("the bounded catalog fetch must reject the empty page");
    assert!(
        error
            .to_string()
            .contains("MCP tool catalog exceeds the aggregate stdio frame budget"),
        "startup did not apply the frame budget: {error}"
    );
    assert!(
        manager.registration("alias").await.is_none(),
        "a catalog that exceeds the startup budget must not stay registered"
    );
    assert_process_terminated(descendant);
}
