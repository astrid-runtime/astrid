//! Hosted Linux launch authority, installed before capsule activation.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use astrid_core::dirs::AstridHome;
use astrid_storage::principal_state::{NativeContainmentJournal, NativeContainmentRecord};
use astrid_workspace::sandbox::LinuxSandboxLaunchReport;
use tokio::process::ChildStdin;

use super::ServerManager;
use crate::process_transport::launch_release_policy::{
    self, Launch, ReleaseError, ReleaseSink, WriteAttempt,
};
use crate::process_transport::linux_scope::ReaperExit;
use crate::process_transport::{ProcessAdmission, ProcessTermination};
use crate::{LinuxContainmentScope, LinuxProcessView};

/// Internal dispatch argument for the trusted daemon payload gate.
pub const LINUX_LAUNCH_GATE_ARGUMENT: &str = "--astrid-internal-native-launch-v2";
pub(super) const GATE_TARGET: &str = "/tmp/.astrid-native-launch-v2";
// This is local wrapper setup, before any protocol negotiation or guest work.
const REPORT_DEADLINE: Duration = Duration::from_secs(10);

pub(super) struct LinuxLaunch {
    pub(super) home: AstridHome,
    pub(super) control: PathBuf,
    pub(super) gate: Option<Arc<File>>,
    journal: Arc<NativeContainmentJournal>,
}

impl ServerManager {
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
}

impl LinuxLaunch {
    pub(super) fn admit(
        &self,
        report: LinuxSandboxLaunchReport,
        monitor: Option<u32>,
        stdin: &mut ChildStdin,
        admission: ProcessAdmission,
    ) -> io::Result<NativeContainmentRecord> {
        self.release(Self::observe(report, monitor)?, stdin, admission)
    }

    pub(super) fn observe(
        report: LinuxSandboxLaunchReport,
        monitor: Option<u32>,
    ) -> io::Result<ObservedLaunch> {
        let monitor = monitor.ok_or_else(|| io::Error::other("missing Bubblewrap monitor PID"))?;
        let reaper = report.reaper_pid(REPORT_DEADLINE)?.get();
        let (scope, reaper) = LinuxProcessView::current()?.capture_reaper(monitor, reaper)?;
        let record = NativeContainmentRecord::from_bytes(scope.encode());
        Ok(ObservedLaunch { record, reaper })
    }

    pub(super) fn release(
        &self,
        observed: ObservedLaunch,
        stdin: &mut ChildStdin,
        admission: ProcessAdmission,
    ) -> io::Result<NativeContainmentRecord> {
        let ObservedLaunch { record, reaper } = observed;
        launch_release_policy::publish_then_release(
            &mut JournalRelease {
                journal: &self.journal,
                stdin,
            },
            &record,
            |_| admission.bind_reaper(reaper),
        )?;
        Ok(record)
    }

    pub(super) fn retire_after_cleanup(
        &self,
        record: NativeContainmentRecord,
        receipt: ProcessTermination,
        payload_pin: File,
    ) {
        let journal = Arc::clone(&self.journal);
        tokio::spawn(async move {
            let exited = receipt.wait().await;
            // Keep the selected inode allocated until this process is done.
            drop(payload_pin);
            if exited.is_ok() {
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
}

impl Launch<NativeContainmentRecord, io::Error> for JournalRelease<'_> {
    fn publish(&mut self, record: &NativeContainmentRecord) -> io::Result<()> {
        self.journal.publish(*record)
    }

    fn release(&mut self, _record: &NativeContainmentRecord) -> io::Result<()> {
        launch_release_policy::write_release(self).map_err(|error| match error {
            ReleaseError::Incomplete => io::Error::new(
                io::ErrorKind::WriteZero,
                "native launch gate was not released",
            ),
            ReleaseError::Io(error) => error.into(),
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
