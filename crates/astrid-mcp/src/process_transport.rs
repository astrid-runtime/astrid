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

mod cleanup_handoff;
mod registration_receipt;

/// RMCP's child transport waits this long for a cooperative child after
/// closing protocol writes before forcing tree termination. Preserve the
/// upstream contract rather than inventing a second Astrid timeout.
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct OwnedProcessTransport {
    cleanup: Option<ProcessCleanup>,
    transport: AsyncRwTransport<RoleClient, ChildStdout, ChildStdin>,
    termination: ProcessTermination,
}

impl OwnedProcessTransport {
    #[cfg(test)]
    pub(crate) fn new(command: CommandWrap) -> io::Result<Self> {
        Self::new_observed(command, |_| {})
    }

    pub(crate) fn new_observed(
        mut command: CommandWrap,
        observe: impl FnOnce(ProcessTermination),
    ) -> io::Result<Self> {
        command
            .command_mut()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let child = command.spawn()?;
        let (outcome, termination) = watch::channel(None);
        let ((mut child, termination), ()) =
            registration_receipt::retain((child, ProcessTermination(termination)), |launched| {
                observe(launched.1.clone());
            });
        let (stdout, stdin) = match take_stdio(child.as_mut()) {
            Ok(pipes) => pipes,
            Err(error) => {
                finish_process(child, outcome, Shutdown::Force);
                return Err(error);
            },
        };
        Ok(Self {
            cleanup: Some(ProcessCleanup { child, outcome }),
            transport: AsyncRwTransport::new(stdout, stdin),
            termination,
        })
    }

    pub(crate) fn termination(&self) -> ProcessTermination {
        self.termination.clone()
    }

    fn begin_shutdown(&mut self, shutdown: Shutdown) {
        let _ = cleanup_handoff::schedule(&mut self.cleanup, shutdown, |work, mode| {
            let ProcessCleanup { child, outcome } = work;
            finish_process(child, outcome, mode);
        });
    }

    async fn graceful_shutdown(&mut self) -> io::Result<()> {
        let closed = self.transport.close().await;
        let shutdown = if closed.is_ok() {
            Shutdown::Graceful
        } else {
            Shutdown::Force
        };
        self.begin_shutdown(shutdown);
        let exited = self.termination.wait().await;
        closed.and(exited)
    }
}

type TerminationOutcome = Result<(), Arc<io::Error>>;

struct ProcessCleanup {
    child: Box<dyn ChildWrapper>,
    outcome: watch::Sender<Option<TerminationOutcome>>,
}

/// Wait for the native cleanup task associated with one exact spawned transport.
#[derive(Clone)]
pub(crate) struct ProcessTermination(watch::Receiver<Option<TerminationOutcome>>);

impl ProcessTermination {
    pub(crate) fn finished_successfully(&self) -> bool {
        matches!(&*self.0.borrow(), Some(Ok(())))
    }

    pub(crate) async fn wait(&self) -> io::Result<()> {
        let mut outcome = self.0.clone();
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

enum Shutdown {
    Graceful,
    Force,
}

fn finish_process(
    mut child: Box<dyn ChildWrapper>,
    outcome: watch::Sender<Option<TerminationOutcome>>,
    shutdown: Shutdown,
) {
    tokio::spawn(async move {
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
        if let Err(error) = &result {
            warn!(error = %error, "Could not confirm cleanup of MCP child process tree");
        }
        drop(child);
        outcome.send_replace(Some(result.map_err(Arc::new)));
    });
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
        self.begin_shutdown(Shutdown::Force);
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
