//! Test-only process projection launcher.
//!
//! Production `mount_for` calls the no-op lease hooks on the broker. Failure
//! injection and the stalled control socket stay here so the broker module
//! does not carry the test scaffold.

use super::{
    Arc, AtomicBool, KernelProcessStorageMountBroker, Ordering, PathBuf,
    StorageProviderServiceLaunchV1, process_launch,
};

#[derive(Clone, Copy)]
pub(crate) struct TestLauncherConfig {
    pub(crate) launch_call: usize,
    pub(crate) lease_attempt: Option<usize>,
    pub(crate) before_lease: bool,
    /// Fail inside `complete_provider_handshake` instead of returning before it.
    pub(crate) fail_handshake: bool,
}

pub(super) struct TestProcessLauncher {
    fail_at: usize,
    calls: std::sync::atomic::AtomicUsize,
    clean_failure: AtomicBool,
    wedge: std::sync::Mutex<Option<TestLaunchWedge>>,
    fail_lease_at: Option<usize>,
    lease_attempts: std::sync::atomic::AtomicUsize,
    fail_before_lease: AtomicBool,
    fail_handshake: bool,
}

struct TestLaunchWedge {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

fn injected_launch_error(
    residual_child: Option<tokio::process::Child>,
) -> process_launch::ProcessProviderLaunchError {
    process_launch::ProcessProviderLaunchError {
        message: "injected process provider launch failure".to_owned(),
        residual_child,
        stderr_task: None,
    }
}

fn spawn_handshake_failure_child() -> tokio::process::Child {
    let mut command = tokio::process::Command::new("/bin/sleep");
    command
        .args(["30"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    command.spawn().expect("spawn handshake failure provider")
}

fn spawn_injected_provider(program: &str, args: &[&str]) -> tokio::process::Child {
    let mut command = tokio::process::Command::new(program);
    command.args(args).kill_on_drop(true);
    command.spawn().expect("spawn injected process provider")
}

fn spawn_stalled_control(control_path: &std::path::Path) -> tokio::task::JoinHandle<()> {
    use tokio::io::AsyncReadExt as _;

    let listener = astrid_core::local_transport::bind(control_path)
        .expect("bind injected provider control socket");
    tokio::spawn(async move {
        loop {
            let Ok(mut stream) = astrid_core::local_transport::accept(&listener).await else {
                break;
            };
            let mut saw_newline = false;
            let mut byte = [0_u8; 1];
            for _ in 0..8192 {
                match stream.read(&mut byte).await {
                    Ok(1) if byte[0] == b'\n' => {
                        saw_newline = true;
                        break;
                    },
                    Ok(1) => {},
                    _ => break,
                }
            }
            // Hold the accepted STOP stream open. Replying ready would fail the
            // protocol immediately and let rollback return while the socket was
            // still live. Abort drops this task, the read fails, and STOP can
            // kill, reap, and observe an absent socket.
            if saw_newline {
                std::future::pending::<()>().await;
            }
        }
    })
}

impl TestProcessLauncher {
    #[expect(
        clippy::result_large_err,
        reason = "rollback must receive the residual child inside the production launch error"
    )]
    fn launch(
        &self,
        launch: &StorageProviderServiceLaunchV1,
    ) -> Result<tokio::process::Child, process_launch::ProcessProviderLaunchError> {
        let call = self.calls.fetch_add(1, Ordering::AcqRel);
        if call < self.fail_at {
            return Ok(spawn_injected_provider("/usr/bin/true", &[]));
        }
        if self.clean_failure.load(Ordering::Acquire) {
            return Err(injected_launch_error(None));
        }
        let child = spawn_injected_provider("/bin/sleep", &["30"]);
        self.arm_stalled_socket(&launch.control_path);
        Err(injected_launch_error(Some(child)))
    }

    fn arm_stalled_socket(&self, control_path: &std::path::Path) {
        let task = spawn_stalled_control(control_path);
        *self.wedge.lock().expect("test launch wedge") = Some(TestLaunchWedge {
            path: control_path.to_path_buf(),
            task,
        });
    }
}

impl KernelProcessStorageMountBroker {
    pub(super) fn install_test_launcher(&self, fail_at: usize) {
        self.install_test_launcher_config(TestLauncherConfig {
            launch_call: fail_at,
            lease_attempt: None,
            before_lease: false,
            fail_handshake: false,
        });
    }

    pub(super) fn install_handshake_failure_launcher(&self) {
        self.install_test_launcher_config(TestLauncherConfig {
            launch_call: usize::MAX,
            lease_attempt: None,
            before_lease: false,
            fail_handshake: true,
        });
    }

    pub(super) fn install_test_launcher_config(&self, config: TestLauncherConfig) {
        let launcher = Arc::new(TestProcessLauncher {
            fail_at: config.launch_call,
            calls: std::sync::atomic::AtomicUsize::new(0),
            clean_failure: AtomicBool::new(false),
            wedge: std::sync::Mutex::new(None),
            fail_lease_at: config.lease_attempt,
            lease_attempts: std::sync::atomic::AtomicUsize::new(0),
            fail_before_lease: AtomicBool::new(config.before_lease),
            fail_handshake: config.fail_handshake,
        });
        *self.launcher.lock().expect("test launcher lock") = Some(launcher);
    }

    pub(super) fn launch_calls(&self) -> usize {
        self.launcher
            .lock()
            .expect("test launcher lock")
            .as_ref()
            .map_or(0, |launcher| launcher.calls.load(Ordering::Acquire))
    }

    pub(super) fn lease_attempts(&self) -> usize {
        self.launcher
            .lock()
            .expect("test launcher lock")
            .as_ref()
            .map_or(0, |launcher| {
                launcher.lease_attempts.load(Ordering::Acquire)
            })
    }

    pub(super) fn pre_lease_failure_armed(&self) -> bool {
        self.launcher
            .lock()
            .expect("test launcher lock")
            .as_ref()
            .is_some_and(|launcher| launcher.fail_before_lease.load(Ordering::Acquire))
    }

    pub(super) fn take_pre_lease_failure(&self) -> bool {
        let guard = self.launcher.lock().expect("test launcher lock");
        guard
            .as_ref()
            .is_some_and(|launcher| launcher.fail_before_lease.swap(false, Ordering::AcqRel))
    }

    pub(super) fn reject_injected_lease(&self) -> Result<(), String> {
        let guard = self.launcher.lock().expect("test launcher lock");
        let Some(launcher) = guard.as_ref() else {
            return Ok(());
        };
        let attempt = launcher.lease_attempts.fetch_add(1, Ordering::AcqRel);
        if launcher.fail_lease_at == Some(attempt) {
            return Err("injected process projection lease failure".to_owned());
        }
        Ok(())
    }

    pub(super) async fn release_test_launch_wedge(&self) {
        let wedge = self
            .launcher
            .lock()
            .expect("test launcher lock")
            .as_ref()
            .and_then(|launcher| launcher.wedge.lock().expect("test launch wedge").take());
        if let Some(wedge) = wedge {
            let _ = std::fs::remove_file(wedge.path);
            wedge.task.abort();
            let _ = wedge.task.await;
        }
    }

    pub(super) fn reset_test_launcher_for_clean_failure(&self) {
        let guard = self.launcher.lock().expect("test launcher lock");
        let launcher = guard.as_ref().expect("test launcher is installed");
        launcher.calls.store(0, Ordering::Release);
        launcher.clean_failure.store(true, Ordering::Release);
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(super) fn launcher_installed(&self) -> bool {
        self.launcher.lock().expect("test launcher lock").is_some()
    }

    /// First launch enters the production handshake with a live child whose
    /// stdout is closed and whose control socket accepts STOP and never answers.
    pub(super) fn take_handshake_failure_child(
        &self,
        launch: &StorageProviderServiceLaunchV1,
    ) -> Option<tokio::process::Child> {
        let launcher = self.launcher.lock().expect("test launcher lock").clone()?;
        if !launcher.fail_handshake {
            return None;
        }
        let call = launcher.calls.fetch_add(1, Ordering::AcqRel);
        if call > 0 {
            return None;
        }
        launcher.arm_stalled_socket(&launch.control_path);
        Some(spawn_handshake_failure_child())
    }

    pub(super) async fn injected_process_launch(
        &self,
        launch: &StorageProviderServiceLaunchV1,
    ) -> Option<Result<tokio::process::Child, process_launch::ProcessProviderLaunchError>> {
        let launcher = self.launcher.lock().expect("test launcher lock").clone()?;
        let mut result = launcher.launch(launch);
        if let Ok(child) = &mut result {
            child.wait().await.expect("reap injected ready provider");
        }
        Some(result)
    }
}
