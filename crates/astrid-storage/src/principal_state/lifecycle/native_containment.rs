//! Durable native process evidence under the same lock as daemon admission.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::sync::{Arc, Mutex};

use cap_std::fs::{Dir, OpenOptions, OpenOptionsExt as _};

mod policy;

const LIVE: &str = "native-containment.v1";
const STAGING: &str = ".native-containment.pending";
const HEADER: &[u8; 8] = b"ANCJ0001";

/// Exact native process-scope record stored by the lifecycle journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeContainmentRecord([u8; 48]);

impl NativeContainmentRecord {
    /// Construct the record from the platform adapter's versioned encoding.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }

    /// Return the exact platform encoding, without decoding or normalization.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

/// An anchored journal handle that retains the native home lifecycle lock.
///
/// All handles issued by the same guard serialize publication and recovery.
pub struct NativeContainmentJournal {
    directory: Dir,
    serial: Arc<Mutex<()>>,
    _lifecycle: File,
}

impl NativeContainmentJournal {
    pub(super) fn new(directory: Dir, serial: Arc<Mutex<()>>, lifecycle: File) -> Self {
        Self {
            directory,
            serial,
            _lifecycle: lifecycle,
        }
    }

    /// Append one exact record durably before its corresponding payload is released.
    ///
    /// # Errors
    /// Returns an error on invalid journal framing, lock poisoning, or any
    /// failed write, replacement or synchronization. The caller must refuse release.
    pub fn publish(&self, record: NativeContainmentRecord) -> io::Result<()> {
        let _guard = self.lock()?;
        self.replace(|stage| {
            policy::append_record(
                &mut self.committed_records()?,
                &mut policy::AppendRecords::new(StagedRecords(stage), *record.as_bytes()),
            )
        })
    }

    /// Retire the exact record if it is still quiescent under the writer lock.
    /// A live or uncertain observation leaves the journal unchanged.
    /// # Errors
    /// Returns an error on failed observation, invalid framing, lock poisoning,
    /// or a failed replacement.
    pub fn retire_quiescent(
        &self,
        record: NativeContainmentRecord,
        is_quiescent: impl FnOnce(NativeContainmentRecord) -> io::Result<bool>,
    ) -> io::Result<()> {
        let _guard = self.lock()?;
        let mut selected = None;
        self.scan(|prior| {
            if !policy::keep_after_retirement(prior.as_bytes(), record.as_bytes()) {
                selected = Some(prior);
            }
            Ok(())
        })?;
        let Some(selected) = selected else {
            return Ok(());
        };
        policy::after_observation(is_quiescent(selected), || {
            self.replace(|stage| {
                self.scan(|prior| {
                    if policy::keep_after_retirement(prior.as_bytes(), selected.as_bytes()) {
                        stage.write_all(prior.as_bytes())?;
                    }
                    Ok(())
                })
                .map(|_| ())
            })
        })
    }

    /// Verify every recovered record before opening admission on a new boot.
    ///
    /// Any failed or live observation preserves the entire prior authority.
    /// The observer runs under the journal writer lock.
    ///
    /// # Errors
    /// Returns an error if any scope is live, any observation or durable
    /// update fails, or the recovered journal is invalid.
    pub fn reconcile(
        &self,
        is_quiescent: impl FnMut(NativeContainmentRecord) -> io::Result<bool>,
    ) -> io::Result<()> {
        let _guard = self.lock()?;
        policy::reconcile_records(
            &mut self.committed_records()?,
            &mut policy::RecoveryVisitor(ObserveScopes(is_quiescent)),
            &mut ResetJournal(self),
        )
    }

    fn lock(&self) -> io::Result<std::sync::MutexGuard<'_, ()>> {
        self.serial
            .lock()
            .map_err(|_| io::Error::other("native containment journal lock poisoned"))
    }

    fn scan(
        &self,
        visit: impl FnMut(NativeContainmentRecord) -> io::Result<()>,
    ) -> io::Result<bool> {
        policy::scan_records(&mut self.committed_records()?, &mut VisitRecords(visit))
    }

    fn committed_records(&self) -> io::Result<CommittedRecords> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = match self.directory.open_with(LIVE, &options) {
            Ok(file) => file.into_std(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(CommittedRecords(None));
            },
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(invalid_journal());
        }
        let mut reader = BufReader::new(file);
        let mut header = [0; HEADER.len()];
        reader.read_exact(&mut header)?;
        if &header != HEADER {
            return Err(invalid_journal());
        }
        Ok(CommittedRecords(Some(reader)))
    }

    fn replace(
        &self,
        fill: impl FnOnce(&mut BufWriter<cap_std::fs::File>) -> io::Result<()>,
    ) -> io::Result<()> {
        // A crash before the rename can leave only preparatory data here.
        // No reader uses this name as authority.
        match self.directory.remove_file(STAGING) {
            Ok(()) => {},
            Err(error) if error.kind() == io::ErrorKind::NotFound => {},
            Err(error) => return Err(error),
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut stage = BufWriter::new(self.directory.open_with(STAGING, &options)?);
        let result = (|| {
            stage.write_all(HEADER)?;
            fill(&mut stage)?;
            policy::publish_staging(
                &mut StagedPublication {
                    directory: &self.directory,
                    stage: &mut stage,
                },
                STAGING,
                LIVE,
            )
        })();
        if result.is_err() {
            let _ = self.directory.remove_file(STAGING);
        }
        result
    }
}

struct CommittedRecords(Option<BufReader<File>>);

impl policy::RecordReader<io::Error> for CommittedRecords {
    fn first(&mut self) -> io::Result<Option<u8>> {
        let Some(reader) = &mut self.0 else {
            return Ok(None);
        };
        let mut byte = [0; 1];
        match reader.read_exact(&mut byte) {
            Ok(()) => Ok(Some(byte[0])),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn remainder(&mut self) -> io::Result<[u8; 47]> {
        let reader = self.0.as_mut().ok_or_else(invalid_journal)?;
        let mut bytes = [0; 47];
        reader.read_exact(&mut bytes)?;
        Ok(bytes)
    }
}

struct ObserveScopes<F>(F);

impl<F: FnMut(NativeContainmentRecord) -> io::Result<bool>> policy::RecoveryObserver<io::Error>
    for ObserveScopes<F>
{
    fn observe(&mut self, record: [u8; 48]) -> policy::RecoveryObservation<io::Error> {
        policy::RecoveryObservation::classify((self.0)(NativeContainmentRecord(record)), || {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "prior native containment is still live",
            )
        })
    }
}

struct VisitRecords<F>(F);

impl<F: FnMut(NativeContainmentRecord) -> io::Result<()>> policy::RecordVisitor<io::Error>
    for VisitRecords<F>
{
    fn visit(&mut self, record: [u8; 48]) -> io::Result<()> {
        (self.0)(NativeContainmentRecord(record))
    }
}

struct ResetJournal<'a>(&'a NativeContainmentJournal);

impl policy::JournalReset<io::Error> for ResetJournal<'_> {
    fn reset(&mut self) -> io::Result<()> {
        self.0.replace(|_| Ok(()))
    }
}

struct StagedRecords<'a>(&'a mut BufWriter<cap_std::fs::File>);

impl policy::RecordWriter<io::Error> for StagedRecords<'_> {
    fn write(&mut self, record: [u8; 48]) -> io::Result<()> {
        self.0.write_all(&record)
    }
}

struct StagedPublication<'a> {
    directory: &'a Dir,
    stage: &'a mut BufWriter<cap_std::fs::File>,
}

impl policy::JournalPublication<io::Error> for StagedPublication<'_> {
    fn flush(&mut self) -> io::Result<()> {
        self.stage.flush()
    }

    fn sync_file(&mut self) -> io::Result<()> {
        self.stage.get_ref().sync_all()
    }

    fn rename(&mut self, staged: &str, live: &str) -> io::Result<()> {
        self.directory.rename(staged, self.directory, live)
    }

    fn sync_directory(&mut self) -> io::Result<()> {
        self.directory.open(".")?.sync_all()
    }
}

fn invalid_journal() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native containment journal",
    )
}

#[cfg(test)]
mod tests;
