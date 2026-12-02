//! RMCP stdio transport over an Astrid-owned process-wrap 10 child.

use std::future::Future;
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use process_wrap::tokio::{ChildWrapper, CommandWrap};
use rmcp::service::{RoleClient, RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::watch;
use tracing::warn;

#[cfg(all(test, unix))]
mod admission_tests;
mod cleanup_handoff;
#[cfg(target_os = "linux")]
pub(crate) mod launch_release_policy;
#[cfg(target_os = "linux")]
pub(crate) mod linux_scope;
mod pipe;
mod pipe_policy;
mod registration_receipt;
use pipe::{PipeGate, PipeWriter};

/// RMCP's child transport waits this long for a cooperative child after
/// closing protocol writes before forcing tree termination. Preserve the
/// upstream contract rather than inventing a second Astrid timeout.
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct OwnedProcessTransport {
    transport: AsyncRwTransport<RoleClient, ChildStdout, PipeWriter<ChildStdin>>,
    termination: ProcessTermination,
}

impl OwnedProcessTransport {
    #[cfg(test)]
    pub(crate) fn new(command: CommandWrap) -> io::Result<Self> {
        Self::new_observed(command, |_| {})
    }

    pub(crate) fn new_observed(
        command: CommandWrap,
        observe: impl FnOnce(ProcessTermination),
    ) -> io::Result<Self> {
        Self::new_observed_with_admission(command, observe, |_, _, _| Ok(()))
            .map(|(transport, ())| transport)
    }

    pub(crate) fn new_observed_with_admission<A>(
        command: CommandWrap,
        observe: impl FnOnce(ProcessTermination),
        admit: impl FnOnce(Option<u32>, &mut ChildStdin, ProcessAdmission) -> io::Result<A>,
    ) -> io::Result<(Self, A)> {
        Self::park_observed(command, observe)?.admit(admit)
    }

    pub(crate) fn park_observed(
        mut command: CommandWrap,
        observe: impl FnOnce(ProcessTermination),
    ) -> io::Result<ParkedProcess> {
        command
            .command_mut()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let child = command.spawn()?;
        // The command may still hold an inherited control-stream writer.
        // Close the parent's copy before an admission callback reads to EOF.
        drop(command);
        let pid = child.id();
        let (outcome, observed) = watch::channel(None);
        let (request, requested) = watch::channel(None);
        let termination = ProcessTermination {
            observed,
            request,
            pipe: PipeGate::new(),
        };
        let ((mut child, termination, outcome, requested), ()) =
            registration_receipt::retain((child, termination, outcome, requested), |launched| {
                observe(launched.1.clone());
            });
        let pipes = take_stdio(child.as_mut());
        // The actor owns this child even while negotiation or an independent
        // retirement caller owns the transport and its pipe endpoints.
        #[cfg(target_os = "linux")]
        let (reaper, observed_reaper) = tokio::sync::oneshot::channel();
        tokio::spawn(finish_process(
            child,
            outcome,
            requested,
            #[cfg(target_os = "linux")]
            observed_reaper,
        ));
        let (stdout, stdin) = pipes.inspect_err(|_| termination.force())?;
        Ok(ParkedProcess {
            pid,
            stdout,
            stdin,
            pending: PendingAdmission(Some(termination)),
            admission: ProcessAdmission {
                #[cfg(target_os = "linux")]
                reaper,
            },
        })
    }

    pub(crate) fn termination(&self) -> ProcessTermination {
        self.termination.clone()
    }

    async fn graceful_shutdown(&mut self) -> io::Result<()> {
        self.termination.seal_writes();
        let closed = self.transport.close().await;
        let shutdown = if closed.is_ok() {
            Shutdown::Graceful
        } else {
            Shutdown::Force
        };
        self.termination.request(shutdown);
        let exited = self.termination.wait().await;
        closed.and(exited)
    }
}

/// A spawned process with retained cleanup and its protocol pipes still owned.
pub(crate) struct ParkedProcess {
    pid: Option<u32>,
    stdout: ChildStdout,
    stdin: ChildStdin,
    pending: PendingAdmission,
    admission: ProcessAdmission,
}

impl ParkedProcess {
    #[cfg(target_os = "linux")]
    pub(crate) fn monitor_pid(&self) -> Option<u32> {
        self.pid
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn launch_stdout(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd as _;

        self.stdout.as_fd()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn cleanup_receipt(&self) -> io::Result<ProcessTermination> {
        self.pending
            .0
            .clone()
            .ok_or_else(|| io::Error::other("parked process is missing its cleanup receipt"))
    }

    pub(crate) fn admit<A>(
        self,
        admit: impl FnOnce(Option<u32>, &mut ChildStdin, ProcessAdmission) -> io::Result<A>,
    ) -> io::Result<(OwnedProcessTransport, A)> {
        let Self {
            pid,
            stdout,
            mut stdin,
            mut pending,
            admission,
        } = self;
        let admitted = admit(pid, &mut stdin, admission)?;
        let termination = pending
            .0
            .take()
            .ok_or_else(|| io::Error::other("parked process is missing its cleanup receipt"))?;
        Ok((
            OwnedProcessTransport {
                transport: AsyncRwTransport::new(
                    stdout,
                    PipeWriter::new(stdin, termination.pipe.clone()),
                ),
                termination,
            },
            admitted,
        ))
    }
}

// Receipt observers may outlive admission. Always force a parked child if
// its owner is cancelled before transferring the pipes.
struct PendingAdmission(Option<ProcessTermination>);

impl Drop for PendingAdmission {
    fn drop(&mut self) {
        if let Some(receipt) = &self.0 {
            receipt.force();
        }
    }
}

/// Admission transfers reaper observation to the exact cleanup actor.
pub(crate) struct ProcessAdmission {
    #[cfg(target_os = "linux")]
    reaper: tokio::sync::oneshot::Sender<linux_scope::ReaperExit>,
}

#[cfg(target_os = "linux")]
impl ProcessAdmission {
    pub(crate) fn bind_reaper(self, reaper: linux_scope::ReaperExit) -> io::Result<()> {
        self.reaper
            .send(reaper)
            .map_err(|_| io::Error::other("native cleanup ended before reaper binding"))
    }
}

type TerminationOutcome = Result<(), Arc<io::Error>>;

/// Shutdown authority and observation for one exact spawned native process.
#[derive(Clone)]
pub(crate) struct ProcessTermination {
    observed: watch::Receiver<Option<TerminationOutcome>>,
    request: watch::Sender<Option<Shutdown>>,
    pipe: PipeGate,
}

impl ProcessTermination {
    pub(crate) fn finished_successfully(&self) -> bool {
        matches!(&*self.observed.borrow(), Some(Ok(())))
    }

    fn request(&self, mode: Shutdown) {
        self.request
            .send_if_modified(|requested| cleanup_handoff::request(requested, mode));
    }

    pub(crate) fn force(&self) {
        self.seal_writes();
        self.request(Shutdown::Force);
    }

    pub(crate) fn seal_writes(&self) {
        self.pipe.seal();
    }

    pub(crate) async fn wait(&self) -> io::Result<()> {
        let mut outcome = self.observed.clone();
        let observed = outcome
            .wait_for(Option::is_some)
            .await
            .map_err(|_| io::Error::other("MCP cleanup ended without a termination result"))?;
        let result = observed
            .as_ref()
            .cloned()
            .ok_or_else(|| io::Error::other("missing MCP termination result"))?;
        result.map_err(|error| io::Error::new(error.kind(), error))
    }
}

#[derive(Clone, Copy)]
enum Shutdown {
    Graceful,
    Force,
}

async fn finish_process(
    mut child: Box<dyn ChildWrapper>,
    outcome: watch::Sender<Option<TerminationOutcome>>,
    mut requests: watch::Receiver<Option<Shutdown>>,
    #[cfg(target_os = "linux")] reaper: tokio::sync::oneshot::Receiver<linux_scope::ReaperExit>,
) {
    let shutdown = requests
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|requested| *requested)
        .unwrap_or(Shutdown::Force);
    let result = async {
        if let Shutdown::Graceful = shutdown {
            match tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, child.wait()).await {
                Ok(Ok(status)) => {
                    tracing::info!(?status, "MCP child exited gracefully");
                    return Ok(());
                },
                Ok(Err(error)) => {
                    warn!(error = %error, "MCP child wait failed before forced cleanup");
                },
                Err(_) => {},
            }
        }
        Box::into_pin(child.kill()).await
    }
    .await;
    #[cfg(target_os = "linux")]
    let result = match result {
        Ok(()) => match reaper.await {
            Ok(reaper) => reaper.wait().await,
            Err(_) => Ok(()),
        },
        Err(error) => Err(error),
    };
    if let Err(error) = &result {
        warn!(error = %error, "Could not confirm cleanup of MCP child process tree");
    }
    drop(child);
    outcome.send_replace(Some(result.map_err(Arc::new)));
}

fn take_stdio(child: &mut dyn ChildWrapper) -> io::Result<(ChildStdout, ChildStdin)> {
    let stdin = child
        .stdin()
        .take()
        .ok_or_else(|| io::Error::other("MCP child stdin was unavailable or already taken"))?;
    let stdout = child
        .stdout()
        .take()
        .ok_or_else(|| io::Error::other("MCP child stdout was unavailable or already taken"))?;
    Ok((stdout, stdin))
}

impl Drop for OwnedProcessTransport {
    fn drop(&mut self) {
        self.termination.force();
    }
}

impl Transport<RoleClient> for OwnedProcessTransport {
    type Error = io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.transport.send(item)
    }

    fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleClient>>> + Send {
        self.transport.receive()
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.graceful_shutdown()
    }
}
