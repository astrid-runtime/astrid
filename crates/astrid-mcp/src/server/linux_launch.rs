//! Hosted Linux launch authority, installed before capsule activation.

use std::fs::File;
use std::io;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use astrid_core::dirs::AstridHome;
use astrid_storage::principal_state::{NativeContainmentJournal, NativeContainmentRecord};
use astrid_workspace::sandbox::LinuxSandboxLaunchReport;
use tokio::process::ChildStdin;

use super::{NativeLaunchLifetime, ServerManager};
use crate::process_transport::launch_release_policy::{
    self, GateReady, Launch, ReleaseError, ReleaseSink, WriteAttempt,
};
use crate::process_transport::linux_scope::ReaperExit;
use crate::process_transport::{OwnedProcessTransport, ParkedProcess, ProcessTermination};
use crate::{LinuxContainmentScope, LinuxProcessView};

mod ready;
#[cfg(test)]
mod tests;

/// Internal dispatch argument for the trusted daemon payload gate.
pub const LINUX_LAUNCH_GATE_ARGUMENT: &str = "--astrid-internal-native-launch-v3";

/// Internal gate command for an authenticated image on a private read-only mount.
pub const LINUX_SEALED_LAUNCH_GATE_ARGUMENT: &str = "--astrid-internal-native-launch-v4";
pub(super) const GATE_TARGET: &str = "/tmp/.astrid-native-launch-v3";
// This is local wrapper setup, before any protocol negotiation or guest work.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct LinuxLaunch {
    pub(super) home: AstridHome,
    pub(super) control: PathBuf,
    pub(super) gate: Option<Arc<File>>,
    journal: Arc<NativeContainmentJournal>,
}

impl ServerManager {
    /// Whether native untrusted starts use the hosted gate contract.
    #[must_use]
    pub fn has_hosted_linux_launch(&self) -> bool {
        self.linux_launch.get().is_some()
    }

    /// Bind the hosted Linux daemon's lifecycle authority before native launches.
    ///
    /// # Errors
    /// Refuses a missing control directory or a second binding. A missing
    /// trusted gate disables hosted untrusted native launches.
    pub fn bind_linux_containment(
        &self,
        home: AstridHome,
        journal: NativeContainmentJournal,
        gate: Option<File>,
    ) -> io::Result<()> {
        let lock = home.lifecycle_lock_path()?;
        let control = lock
            .parent()
            .map(Path::to_owned)
            .ok_or_else(|| io::Error::other("missing native lifecycle control directory"))?;
        let gate = gate.map(Arc::new);
        self.linux_launch
            .set(LinuxLaunch {
                home,
                control,
                gate,
                journal: Arc::new(journal),
            })
            .map_err(|_| io::Error::other("native containment is already bound"))
    }
}

pub(super) struct ObservedLaunch {
    record: NativeContainmentRecord,
    reaper: ReaperExit,
    ready: GateReady,
}

impl LinuxLaunch {
    pub(super) fn observe(
        report: LinuxSandboxLaunchReport,
        monitor: Option<u32>,
        stdout: BorrowedFd<'_>,
    ) -> io::Result<ObservedLaunch> {
        let monitor = monitor.ok_or_else(|| io::Error::other("missing Bubblewrap monitor PID"))?;
        let deadline = Instant::now()
            .checked_add(LAUNCH_TIMEOUT)
            .ok_or_else(|| io::Error::other("invalid native launch deadline"))?;
        let reaper = report.reaper_pid(LAUNCH_TIMEOUT)?.get();
        let (scope, reaper) = LinuxProcessView::current()?.capture_reaper(monitor, reaper)?;
        let record = NativeContainmentRecord::from_bytes(scope.encode());
        let ready = ready::read(stdout, deadline)?;
        Ok(ObservedLaunch {
            record,
            reaper,
            ready,
        })
    }

    pub(super) fn admit(
        &self,
        process: ParkedProcess,
        observed: ObservedLaunch,
        lifetime: &NativeLaunchLifetime,
    ) -> io::Result<OwnedProcessTransport> {
        let ObservedLaunch {
            record,
            reaper,
            ready,
        } = observed;
        let cleanup = process.cleanup_receipt()?;
        let mut published = false;
        let result = process.admit(|_, stdin, admission| {
            launch_release_policy::publish_then_release(
                &mut JournalRelease {
                    journal: &self.journal,
                    stdin,
                    lifetime,
                    published: &mut published,
                },
                &record,
                ready,
                |_| admission.bind_reaper(reaper),
            )
        });
        if published {
            self.retire_after_cleanup(record, cleanup);
        }
        result.map(|(transport, ())| transport)
    }

    fn retire_after_cleanup(&self, record: NativeContainmentRecord, receipt: ProcessTermination) {
        let journal = Arc::clone(&self.journal);
        tokio::spawn(async move {
            if receipt.wait().await.is_ok() {
                drop(tokio::task::spawn_blocking(move || {
                    let result = journal.retire_quiescent(record, |selected| {
                        LinuxContainmentScope::decode(selected.as_bytes())?
                            .quiescent(LinuxProcessView::current()?)
                    });
                    if let Err(error) = result {
                        tracing::warn!(%error, "Could not retire confirmed native containment");
                    }
                }));
            }
        });
    }
}

struct JournalRelease<'a> {
    journal: &'a NativeContainmentJournal,
    stdin: &'a mut ChildStdin,
    lifetime: &'a NativeLaunchLifetime,
    published: &'a mut bool,
}

impl Launch<NativeContainmentRecord, io::Error> for JournalRelease<'_> {
    fn publish(&mut self, record: &NativeContainmentRecord) -> io::Result<()> {
        self.journal.publish(*record)?;
        *self.published = true;
        Ok(())
    }

    fn release(&mut self, _record: &NativeContainmentRecord) -> io::Result<()> {
        let lifetime = self.lifetime;
        lifetime.while_live(|()| {
            launch_release_policy::write_release(self).map_err(|error| match error {
                ReleaseError::Incomplete => io::Error::new(
                    io::ErrorKind::WriteZero,
                    "native launch gate was not released",
                ),
                ReleaseError::Io(error) => error.into(),
            })
        })
    }
}

impl ReleaseSink<rustix::io::Errno> for JournalRelease<'_> {
    fn write_byte(&mut self, byte: u8) -> WriteAttempt<rustix::io::Errno> {
        match rustix::io::write(&*self.stdin, &[byte]) {
            Err(rustix::io::Errno::INTR) => WriteAttempt::Interrupted,
            outcome => WriteAttempt::Returned(outcome),
        }
    }
}
