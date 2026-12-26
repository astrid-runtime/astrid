//! One finalization path, shared by graceful daemon exit and CLI recovery.

mod handoff;
#[cfg(unix)]
mod native_containment;
mod outcome;
#[cfg(unix)]
pub use native_containment::{NativeContainmentJournal, NativeContainmentRecord};
pub(in crate::principal_state) mod staging;

use std::fs::File;
use std::io::{self, Write as _};
use std::sync::Arc;
use std::time::Instant;

use astrid_core::dirs::AstridHome;

use super::{StateOwner, native_io, open_runtime_principal_store_for_pack};
use crate::{KvQuotaResolver, StorageError, StorageResult};

fn report_finalization_phase(started: Option<Instant>, phase: &'static str, success: Option<bool>) {
    let Some(started) = started else {
        return;
    };
    // Tracing can recreate the retired log tree. Only use the existing stderr
    // descriptor here, and never let diagnostic I/O failure interrupt close.
    let _ = writeln!(
        std::io::stderr().lock(),
        "retained finalization phase={phase} elapsed_ns={} success={success:?}",
        started.elapsed().as_nanos()
    );
}

/// Fence a runtime from before boot until its host projection is retired.
///
/// The fence is outside the runtime root: deleting `run/` cannot let a new
/// daemon bypass it by opening a replacement lock inode. Drop never deletes
/// the lock file. Callers must drain and drop their task runtime before finish.
pub struct RuntimeLifecycleGuard {
    home: AstridHome,
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "retain the OS lifecycle lock until finalization")
    )]
    lock: File,
    #[cfg(unix)]
    control_directory: cap_std::fs::Dir,
    #[cfg(unix)]
    native_journal_serial: Arc<std::sync::Mutex<()>>,
}

impl RuntimeLifecycleGuard {
    /// Acquire exclusive lifecycle ownership without creating the runtime root.
    ///
    /// # Errors
    /// Refuses a competing daemon/finalizer or an unsafe control directory.
    /// On Unix, failure to sync the enclosing filesystem namespace also refuses acquisition.
    pub fn acquire(home: &AstridHome) -> io::Result<Self> {
        Self::acquire_with(
            home,
            #[cfg(unix)]
            |path| native_io::sync_directory(path).map_err(io::Error::other),
        )
    }

    fn acquire_with(
        home: &AstridHome,
        #[cfg(unix)] mut sync_enclosing: impl FnMut(&std::path::Path) -> io::Result<()>,
    ) -> io::Result<Self> {
        home.validate_run_dir()?;
        let path = home.lifecycle_lock_path()?;
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("lifecycle lock has no parent"))?;
        native_io::ensure_private_directory(parent).map_err(io::Error::other)?;
        let directory = cap_std::fs::Dir::open_ambient_dir(parent, cap_std::ambient_authority())?;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("lifecycle lock has no name"))?;
        if directory
            .symlink_metadata(name)
            .is_ok_and(|metadata| !metadata.is_file() || metadata.is_symlink())
        {
            return Err(io::Error::other("lifecycle lock is not a regular file"));
        }
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let lock = directory.open_with(name, &options)?.into_std();
        lock.try_lock().map_err(|error| {
            let kind = match &error {
                std::fs::TryLockError::WouldBlock => io::ErrorKind::WouldBlock,
                std::fs::TryLockError::Error(error) => error.kind(),
            };
            io::Error::new(kind, format!("runtime is running or finalizing: {error}"))
        })?;
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt as _;
            use std::os::unix::fs::MetadataExt as _;

            let enclosing = parent
                .parent()
                .ok_or_else(|| io::Error::other("lifecycle control directory has no parent"))?;
            let device = directory.dir_metadata()?.dev();
            for ancestor in enclosing.ancestors() {
                if std::fs::metadata(ancestor)?.dev() != device {
                    // The platform supplies the mount of the control filesystem.
                    break;
                }
                // Existing entries can belong to a previous failed acquisition.
                // Sync them again from the control directory outward.
                sync_enclosing(ancestor)?;
            }
        }
        Ok(Self {
            home: home.clone(),
            lock,
            #[cfg(unix)]
            control_directory: directory,
            #[cfg(unix)]
            native_journal_serial: Arc::default(),
        })
    }

    /// Open the containment journal anchored to this exact lifecycle lock.
    ///
    /// # Errors
    /// Returns an error if the control directory or lifecycle descriptor cannot be duplicated.
    #[cfg(unix)]
    pub fn native_containment_journal(&self) -> io::Result<NativeContainmentJournal> {
        Ok(NativeContainmentJournal::new(
            self.control_directory.try_clone()?,
            Arc::clone(&self.native_journal_serial),
            self.lock.try_clone()?,
        ))
    }

    /// Pack final host writes and leave exactly the durable volume.
    ///
    /// The kernel and every task using its projection must already be stopped.
    /// A failure preserves recoverable host files and never reports completion.
    /// Repeating this after a successful graceful exit is harmless.
    ///
    /// # Errors
    /// Returns a storage error if opening, publishing, or retirement fails.
    pub async fn finish(self) -> StorageResult<()> {
        if !self
            .home
            .storage_volume_path()
            .try_exists()
            .map_err(|error| StorageError::Internal(error.to_string()))?
        {
            return Ok(());
        }
        let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
        let store = open_runtime_principal_store_for_pack(&self.home, quota).await?;
        // Pack owns the single rollback-safe reserve → RETIRING → commit path.
        store.pack_and_retire_runtime_projection(&self.home)?;
        Ok(())
    }
}

/// Exclusive finalization custody after former runtime handles are closed.
///
/// This token deliberately cannot be cloned. Dropping it closes the engine,
/// including when runtime teardown or final publication fails.
#[must_use = "finish the durable home after stopping the task runtime"]
pub struct RuntimeFinalization {
    store: super::RuntimePrincipalStore,
    shutdown_error: Option<StorageError>,
}

impl super::RuntimePrincipalStore {
    pub(super) fn require_volume_binding(&self, home: &AstridHome) -> StorageResult<()> {
        let volume = self.volume_binding.upgrade().ok_or_else(|| {
            StorageError::Connection("retained runtime volume is already closed".into())
        })?;
        volume
            .require_current_binding(&home.storage_volume_path())
            .map_err(|error| {
                StorageError::Connection(format!("validate retained runtime volume: {error}"))
            })
    }

    #[cfg(any(unix, windows))]
    pub(super) fn retirement_volume_file(&self, home: &AstridHome) -> StorageResult<File> {
        let volume = self.volume_binding.upgrade().ok_or_else(|| {
            StorageError::Connection("retained runtime volume is already closed".into())
        })?;
        volume
            .retirement_file(&home.storage_volume_path())
            .map_err(|error| {
                StorageError::Connection(format!("capture retained runtime volume: {error}"))
            })
    }
}

impl RuntimeFinalization {
    /// Borrow the transferred packing owner for focused handoff assertions.
    #[cfg(test)]
    pub(crate) fn store_for_test(&self) -> &super::RuntimePrincipalStore {
        &self.store
    }

    /// Retain an ancillary shutdown failure until packing and close complete.
    ///
    /// Custody must survive an old projection's close error. Finalization still
    /// packs late host writes, then reports the earlier failure to its caller.
    pub fn record_shutdown_error(&mut self, error: StorageError) {
        outcome::record(&mut self.shutdown_error, error, |previous, error| {
            StorageError::Internal(format!("{previous}; additionally: {error}"))
        });
    }
}

impl Drop for RuntimeFinalization {
    fn drop(&mut self) {
        // Close invalidates every surviving projection, even on error. Never
        // trace here: finalization may already have retired the log directory.
        let _ = self.store.engine.close();
    }
}

/// Open-store custody retained across task-runtime teardown before handoff.
///
/// Clone the live [`super::RuntimePrincipalStore`] without closing it. Dropping
/// this token without [`Self::handoff_for_finalization`] closes the original
/// engine. A successful handoff transfers into [`RuntimeFinalization`] and must
/// not close the fresh owner.
#[must_use = "hand off after the task runtime stops, or drop to close the engine"]
pub struct PendingRuntimeFinalization {
    store: Option<super::RuntimePrincipalStore>,
    home: AstridHome,
    shutdown_error: Option<StorageError>,
}

impl PendingRuntimeFinalization {
    /// Retain an ancillary shutdown failure until handoff and packing complete.
    pub fn record_shutdown_error(&mut self, error: StorageError) {
        outcome::record(&mut self.shutdown_error, error, |previous, error| {
            StorageError::Internal(format!("{previous}; additionally: {error}"))
        });
    }

    /// Transfer authority after producers have joined, typically after runtime drop.
    ///
    /// The live store stays in this token until transfer succeeds. A failed
    /// handoff therefore still drops custody and closes the original engine.
    /// Ancillary shutdown errors are preserved on both success and failure.
    ///
    /// # Errors
    /// Fails on a wrong home, active commits, or a durable flush failure.
    pub fn handoff_for_finalization(mut self) -> StorageResult<RuntimeFinalization> {
        let Some(store) = self.store.as_ref() else {
            return Err(StorageError::Connection(
                "pending runtime custody is already released".into(),
            ));
        };
        match store.handoff_for_finalization(&self.home) {
            Ok(mut finalization) => {
                // Successful transfer already closed the old engine. Drop the
                // retained clone without running abandonment close again.
                let _ = self.store.take();
                if let Some(error) = self.shutdown_error.take() {
                    finalization.record_shutdown_error(error);
                }
                Ok(finalization)
            },
            Err(error) => {
                // Keep store installed so Drop closes the original engine.
                Err(outcome::failed_handoff(
                    error,
                    self.shutdown_error.take(),
                    |error, earlier| {
                        StorageError::Connection(format!(
                            "{error}; earlier shutdown failed: {earlier}"
                        ))
                    },
                ))
            },
        }
    }
}

impl Drop for PendingRuntimeFinalization {
    fn drop(&mut self) {
        // Abandonment must close the still-authoritative engine. Successful
        // handoff takes the store out first so the fresh owner stays open.
        if let Some(store) = self.store.take() {
            let _ = store.engine.close();
        }
    }
}

impl RuntimeLifecycleGuard {
    /// Finalize the retained store after its task runtime has stopped.
    ///
    /// # Errors
    /// Rejects a different home, replaced volume, or unsafe host projection.
    /// Failures before retirement preserve host files. Later errors retain
    /// the durable volume and any surviving projection for recovery.
    pub fn finish_retained(self, mut finalization: RuntimeFinalization) -> StorageResult<()> {
        // Capture the filter before packing; do not dispatch through a tracing
        // subscriber after the log projection has been retired.
        let diagnostic = tracing::enabled!(tracing::Level::DEBUG).then(Instant::now);
        report_finalization_phase(diagnostic, "pack.begin", None);
        // Keep shutdown-error aggregation: do not `?` past require_volume_binding.
        let packed = match finalization.store.require_volume_binding(&self.home) {
            Err(error) => Err(error),
            Ok(()) => finalization
                .store
                .pack_and_retire_runtime_projection(&self.home),
        };
        report_finalization_phase(diagnostic, "pack.done", Some(packed.is_ok()));
        report_finalization_phase(diagnostic, "close.begin", None);
        let closed = finalization.store.engine.close().map_err(|error| {
            StorageError::Connection(format!("close finalized runtime volume: {error}"))
        });
        report_finalization_phase(diagnostic, "close.done", Some(closed.is_ok()));
        let shutdown_error = finalization.shutdown_error.take();
        report_finalization_phase(diagnostic, "drop.begin", None);
        drop(finalization);
        report_finalization_phase(diagnostic, "drop.done", None);
        let finalized = outcome::pack_and_close(packed, closed, |pack, close| {
            StorageError::Connection(format!(
                "{pack}; additionally failed to close retained storage: {close}"
            ))
        });
        outcome::finish(
            finalized,
            shutdown_error,
            |error, earlier| {
                StorageError::Connection(format!("{error}; earlier shutdown failed: {earlier}"))
            },
            |error| {
                StorageError::Internal(format!(
                    "durable home packed and closed; earlier shutdown failed: {error}"
                ))
            },
        )
    }
}

#[cfg(all(test, windows))]
mod private_birth_tests;

#[cfg(test)]
mod tests;
