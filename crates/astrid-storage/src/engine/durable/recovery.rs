//! Authoritative startup and in-process recovery for the durable engine.

#[cfg(test)]
mod tests;

#[path = "index/rebuild.rs"]
mod rebuild;

use super::wal::{durable_error as wal_durable_error, recover_wal};
use super::{
    ARENA_FILE, ArenaReader, DurableEngine, DurableError, DurableFiles, DurableInner, DurableWal,
    FaultInjector, FaultPoint, INDEX_FILE, IndexState, LIFECYCLE_CLOSED, LIFECYCLE_USABLE,
    MutexGuard, PersistentObjectIdentity, PrincipalCodec, ROOT_FILE, RecoveredStore,
    RecoveryLimits, Seek, SeekFrom, SharedIdentity, SharedPrincipalCodec, WAL_FILE, io, io_error,
    open_rw_capability, recover_arena, recover_index, recover_interrupted_compaction,
    recover_root_history, recover_roots, replace_index, replace_volume_index,
    sync_store_directory_capability,
};
use crate::volume::AstridVolume;
use std::collections::BTreeSet;

type RecoveredWal<P, I, C> = (RecoveredStore<P>, Option<DurableWal<P, I, C>>);
use std::path::Path;
use std::sync::Arc;

use super::frontier::{WalBindingError, bind_recovery_wal};
use super::read_admission::RecoveryScope;

pub(super) fn recover_store<P, I, C>(
    store_root: &cap_std::fs::Dir,
    principal_codec: &SharedPrincipalCodec<C>,
    identity: &SharedIdentity<I>,
    limits: RecoveryLimits,
    create_wal: bool,
    expected_wal: Option<&same_file::Handle>,
    faults: &dyn FaultInjector,
) -> Result<RecoveredWal<P, I, C>, DurableError>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    let bound_wal = if let Some(expected) = expected_wal {
        let wal = open_optional_native_wal(store_root, false)?;
        Some(require_native_wal_binding(wal, expected)?)
    } else {
        None
    };
    recover_interrupted_compaction(store_root, principal_codec, identity, limits)?;
    let recovered =
        super::representations::RepresentationStore::open_for_recovery(store_root, limits)?;
    let (mut representations, generation_zero) = match recovered {
        Some((store, placements)) => (Some(store), placements.into_index()?),
        None => (None, super::representations::GenerationZeroIndex::default()),
    };
    let protected_arena_len = generation_zero.protected_len();
    let mut arena = open_rw_capability(store_root, Path::new(ARENA_FILE), true)?;
    let mut roots = open_rw_capability(store_root, Path::new(ROOT_FILE), true)?;
    let mut index_cache = open_rw_capability(store_root, Path::new(INDEX_FILE), true).ok();
    sync_store_directory_capability(store_root)?;
    let wal_file = if expected_wal.is_some() {
        bound_wal
    } else {
        open_optional_native_wal(store_root, create_wal)?
    };
    if wal_file.is_some() {
        sync_store_directory_capability(store_root)?;
    }
    let scheme = identity.scheme();
    let arena_len = arena
        .metadata()
        .map_err(|source| io_error("read object-arena metadata", source))?
        .len();
    let cached = index_cache
        .as_mut()
        .and_then(|file| recover_index(file, &mut arena, scheme, limits, arena_len));
    let state = rebuild::select(
        cached,
        || scan_index_state(&mut arena, identity, limits, protected_arena_len),
        |state| {
            drop(index_cache.take());
            index_cache = Some(replace_index(store_root, state, scheme, faults)?);
            Ok(())
        },
    )?;
    let (index, arena_tail) = (state.objects, state.arena_tail);
    generation_zero.validate(&index)?;
    let mut index = index;
    let wal_writer = if let Some(wal_file) = wal_file {
        Some(replay_transaction_wal(
            wal_file,
            &mut arena,
            &mut roots,
            &mut index,
            representations.as_mut(),
            identity,
            principal_codec,
            limits,
        )?)
    } else {
        None
    };
    let (roots_by_principal, validated) = recover_roots(
        &mut roots,
        &mut arena,
        &index,
        principal_codec,
        identity,
        limits,
    )?;
    let arena_len = arena
        .metadata()
        .map_err(|source| io_error("read recovered arena metadata", source))?
        .len();
    arena
        .seek(SeekFrom::End(0))
        .map_err(|source| io_error("seek object arena", source))?;
    roots
        .seek(SeekFrom::End(0))
        .map_err(|source| io_error("seek root journal", source))?;
    let arena_reader = arena
        .try_clone()
        .map_err(|source| io_error("clone object arena for positional reads", source))?;
    Ok((
        RecoveredStore {
            roots_by_principal,
            index,
            validated,
            files: DurableFiles {
                arena,
                roots,
                index_cache,
                arena_len,
                arena_tail,
            },
            representations,
            arena_reader,
        },
        wal_writer,
    ))
}

pub(super) fn recover_volume<P, I, C>(
    volume: &Arc<dyn AstridVolume>,
    principal_codec: &SharedPrincipalCodec<C>,
    identity: &SharedIdentity<I>,
    limits: RecoveryLimits,
    create_wal: bool,
    faults: &dyn FaultInjector,
) -> Result<RecoveredWal<P, I, C>, DurableError>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    volume
        .check_backing()
        .map_err(|source| io_error("validate recovery volume backing", source))?;
    let (mut arena, mut roots, (mut index_cache, wal_file)) =
        super::recovery_barrier::open_recovery_regions_with_wal(
            volume,
            |selected| super::File::volume(Arc::clone(selected), ARENA_FILE, true),
            |selected| super::File::volume(Arc::clone(selected), ROOT_FILE, true),
            |selected| {
                let index_cache = super::File::volume(Arc::clone(selected), INDEX_FILE, true).ok();
                let wal = open_optional_volume_wal(selected, create_wal)?;
                Ok((index_cache, wal))
            },
        )?;
    volume
        .sync()
        .map_err(|source| io_error("flush Astrid volume namespace", source))?;
    let recovered =
        super::representations::RepresentationStore::open_volume_for_recovery(volume, limits)?;
    let (mut representations, generation_zero) = match recovered {
        Some((store, placements)) => (Some(store), placements.into_index()?),
        None => (None, super::representations::GenerationZeroIndex::default()),
    };
    let protected_arena_len = generation_zero.protected_len();
    let (index, arena_tail) = recover_volume_index(
        volume,
        &mut arena,
        &mut index_cache,
        identity,
        limits,
        protected_arena_len,
        faults,
    )?;
    generation_zero.validate(&index)?;
    let mut index = index;
    let wal_writer = if let Some(wal_file) = wal_file {
        Some(replay_transaction_wal(
            wal_file,
            &mut arena,
            &mut roots,
            &mut index,
            representations.as_mut(),
            identity,
            principal_codec,
            limits,
        )?)
    } else {
        None
    };
    let (roots_by_principal, validated) = recover_roots(
        &mut roots,
        &mut arena,
        &index,
        principal_codec,
        identity,
        limits,
    )?;
    let arena_len = arena
        .metadata()
        .map_err(|source| io_error("read recovered arena metadata", source))?
        .len();
    arena
        .seek(SeekFrom::End(0))
        .map_err(|source| io_error("seek object arena", source))?;
    roots
        .seek(SeekFrom::End(0))
        .map_err(|source| io_error("seek root journal", source))?;
    let arena_reader = arena
        .try_clone()
        .map_err(|source| io_error("clone object arena for positional reads", source))?;
    Ok((
        RecoveredStore {
            roots_by_principal,
            index,
            validated,
            files: DurableFiles {
                arena,
                roots,
                index_cache,
                arena_len,
                arena_tail,
            },
            representations,
            arena_reader,
        },
        wal_writer,
    ))
}

fn recover_volume_index<I>(
    volume: &Arc<dyn AstridVolume>,
    arena: &mut super::File,
    index_cache: &mut Option<super::File>,
    identity: &SharedIdentity<I>,
    limits: RecoveryLimits,
    protected_arena_len: u64,
    faults: &dyn FaultInjector,
) -> Result<
    (
        std::collections::BTreeMap<crate::storage_model::ObjectId, super::ArenaLocation>,
        Option<super::ArenaLocation>,
    ),
    DurableError,
>
where
    I: PersistentObjectIdentity,
{
    let scheme = identity.scheme();
    let arena_len = arena
        .metadata()
        .map_err(|source| io_error("read object-arena metadata", source))?
        .len();
    let cached = index_cache
        .as_mut()
        .and_then(|file| recover_index(file, arena, scheme, limits, arena_len));
    if cached.is_none() {
        drop(index_cache.take());
    }
    let state = rebuild::select(
        cached,
        || scan_index_state(arena, identity, limits, protected_arena_len),
        |state| {
            *index_cache = Some(replace_volume_index(
                Arc::clone(volume),
                state,
                scheme,
                faults,
            )?);
            volume
                .sync()
                .map_err(|source| io_error("flush rebuilt volume index", source))
        },
    )?;
    Ok((state.objects, state.arena_tail))
}

fn scan_index_state<I: PersistentObjectIdentity>(
    arena: &mut super::File,
    identity: &SharedIdentity<I>,
    limits: RecoveryLimits,
    protected_arena_len: u64,
) -> Result<IndexState, DurableError> {
    let (objects, arena_tail) = recover_arena(arena, identity, limits, protected_arena_len)?;
    let arena_len = arena
        .metadata()
        .map_err(|source| io_error("read recovered arena metadata", source))?
        .len();
    Ok(IndexState {
        arena_len,
        arena_tail,
        objects,
    })
}

fn require_native_wal_binding(
    wal: Option<super::File>,
    expected: &same_file::Handle,
) -> Result<super::File, DurableError> {
    let native = match wal {
        Some(super::File::Native(file)) => Some(file),
        _ => None,
    };
    bind_recovery_wal(native, |file| {
        let current = same_file::Handle::from_file(file.try_clone()?)?;
        Ok(&current == expected)
    })
    .map(super::File::Native)
    .map_err(|error| match error {
        WalBindingError::Missing => {
            DurableError::InvalidRepresentationState("native WAL disappeared before recovery")
        },
        WalBindingError::Changed => {
            DurableError::InvalidRepresentationState("native WAL backing changed before recovery")
        },
        WalBindingError::Identify(source) => io_error("identify reopened native WAL", source),
    })
}

fn open_optional_native_wal(
    store_root: &cap_std::fs::Dir,
    create_wal: bool,
) -> Result<Option<super::File>, DurableError> {
    if create_wal {
        return open_rw_capability(store_root, Path::new(WAL_FILE), true).map(Some);
    }
    match open_rw_capability(store_root, Path::new(WAL_FILE), false) {
        Ok(file) => Ok(Some(file)),
        Err(DurableError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        },
        Err(error) => Err(error),
    }
}

fn open_optional_volume_wal(
    volume: &Arc<dyn AstridVolume>,
    create_wal: bool,
) -> Result<Option<super::File>, DurableError> {
    let region = crate::volume::VolumeRegion::new(WAL_FILE)
        .map_err(|source| io_error("validate WAL volume region", source))?;
    let exists = volume
        .region_exists(&region)
        .map_err(|source| io_error("probe WAL volume region", source))?;
    if !exists && !create_wal {
        return Ok(None);
    }
    super::File::volume(Arc::clone(volume), WAL_FILE, true).map(Some)
}

#[allow(clippy::too_many_arguments)]
fn replay_transaction_wal<P, I, C>(
    wal_file: super::File,
    arena: &mut super::File,
    roots: &mut super::File,
    index: &mut std::collections::BTreeMap<crate::storage_model::ObjectId, super::ArenaLocation>,
    representations: Option<&mut super::representations::RepresentationStore>,
    identity: &SharedIdentity<I>,
    codec: &SharedPrincipalCodec<C>,
    limits: RecoveryLimits,
) -> Result<DurableWal<P, I, C>, DurableError>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    let mut wal_validated = BTreeSet::new();
    let root_history = recover_root_history::<P, _, _>(roots, codec, identity.scheme(), limits)?;
    recover_wal(
        wal_file,
        arena,
        roots,
        index,
        &mut wal_validated,
        root_history,
        representations,
        identity.clone(),
        codec.clone(),
        limits,
    )
}

#[cfg(test)]
thread_local! {
    pub(super) static WAL_RETIREMENT_TEST_HOOK: std::cell::Cell<Option<fn(bool)>> =
        const { std::cell::Cell::new(None) };
}

pub(super) fn checkpoint_recovered_wal<P, I, C>(
    (recovered, wal): RecoveredWal<P, I, C>,
    volume: Option<&Arc<dyn AstridVolume>>,
) -> Result<RecoveredWal<P, I, C>, DurableError>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    super::lifecycle::validate_flush_backing(
        &recovered.files,
        recovered.representations.as_ref(),
        volume,
    )?;
    super::recovery_barrier::retire_recovered_wal(recovered, wal, |writer| {
        let matches = writer.backing().get_ref().matches_volume(volume);
        super::recovery_barrier::checkpoint_matching_wal(
            writer,
            matches,
            DurableError::InvalidRepresentationState(
                "recovered WAL disagrees with the recovery volume",
            ),
            |mut writer| {
                #[cfg(test)]
                WAL_RETIREMENT_TEST_HOOK.with(|hook| {
                    if let Some(hook) = hook.get() {
                        hook(false);
                    }
                });
                writer.checkpoint().map_err(wal_durable_error)?;
                #[cfg(test)]
                WAL_RETIREMENT_TEST_HOOK.with(|hook| {
                    if let Some(hook) = hook.get() {
                        hook(true);
                    }
                });
                Ok(writer)
            },
        )
    })
}

struct CanonicalFiles<'a> {
    arena: &'a mut super::File,
    roots: &'a mut super::File,
    representations: Option<&'a mut super::representations::RepresentationStore>,
    faults: Option<&'a dyn FaultInjector>,
}

impl super::recovery_barrier::Files for CanonicalFiles<'_> {
    type Error = DurableError;

    fn representations_present(&self) -> bool {
        self.representations.is_some()
    }

    fn sync(&mut self, target: super::recovery_barrier::Target) -> Result<(), DurableError> {
        use super::recovery_barrier::Target;
        let (file, replay_label, recovery_label, point, injected) = match target {
            Target::Arena => (
                &mut *self.arena,
                "flush WAL-replayed object arena",
                "flush recovered object arena",
                FaultPoint::BeforeInProcessRecoveryArenaFlush,
                "injected recovery arena-flush I/O failure",
            ),
            Target::Roots => (
                &mut *self.roots,
                "flush WAL-replayed root journal",
                "flush recovered root journal",
                FaultPoint::BeforeInProcessRecoveryRootFlush,
                "injected recovery root-flush I/O failure",
            ),
            Target::Representations => {
                if let Some(representations) = self.representations.as_deref_mut() {
                    representations.flush()?;
                }
                return Ok(());
            },
        };
        let label = if let Some(faults) = self.faults {
            if faults.should_fail(point) {
                return Err(io_error(recovery_label, io::Error::other(injected)));
            }
            recovery_label
        } else {
            replay_label
        };
        file.sync_data().map_err(|source| io_error(label, source))
    }
}

pub(super) fn prepare_recovered_files<W>(
    arena: &mut super::File,
    roots: &mut super::File,
    representations: Option<&mut super::representations::RepresentationStore>,
    faults: Option<&dyn FaultInjector>,
    wal: W,
) -> Result<super::recovery_barrier::Prepared<W>, DurableError> {
    use super::recovery_barrier::{Error, stabilize};
    stabilize(
        &mut CanonicalFiles {
            arena,
            roots,
            representations,
            faults,
        },
        wal,
    )
    .map_err(|error| match error {
        Error::Arena(e) | Error::Roots(e) | Error::Representations(e) => e,
    })
}

impl<P, I, C> DurableEngine<P, I, C>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    /// Recover a poisoned engine in place while retaining its singleton lock.
    ///
    /// Healthy engines return `Ok(false)` without taking the mutation mutex.
    /// A poisoned engine drops its stale data-file handles, replays the same
    /// authoritative recovery path used at process startup, clears disposable
    /// caches, and returns `Ok(true)`. Only I/O failures are retried according
    /// to the configured bounded policy; corruption and model failures fail
    /// immediately. A later operation may try again after the external fault
    /// is repaired.
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::Closed`] after explicit close, or the last
    /// recovery error while leaving the engine poisoned and retryable.
    pub fn recover_if_required(&self) -> Result<bool, DurableError> {
        match self.lifecycle.load(std::sync::atomic::Ordering::Acquire) {
            LIFECYCLE_USABLE => return Ok(false),
            LIFECYCLE_CLOSED => return Err(DurableError::Closed),
            _ => {},
        }

        // Cancel/join outside `inner` first. Worker-only atomic poison must still
        // heal here: reconcile into `inner.poisoned` before `recover_locked`.
        let mut arbiter = super::checkpoint_worker::cancel_join_checkpoint_worker(
            self.checkpoint_arbiter.as_ref(),
            self.lifecycle.as_ref(),
        );
        arbiter.bump_custody()?;
        let mut inner = self.inner.lock();
        let lifecycle = self.lifecycle.load(std::sync::atomic::Ordering::Acquire);
        if lifecycle == LIFECYCLE_CLOSED {
            return Err(DurableError::Closed);
        }
        if lifecycle == super::LIFECYCLE_REQUIRES_RECOVERY || inner.poisoned {
            inner.poisoned = true;
        } else if inner.files.is_some() {
            return Ok(false);
        } else {
            return Err(DurableError::Closed);
        }
        let recovered = self.recover_locked(&mut inner);
        drop(inner);
        drop(arbiter);
        recovered
    }

    pub(super) fn recover_locked(&self, inner: &mut DurableInner<P>) -> Result<bool, DurableError> {
        if !inner.poisoned {
            return if inner.files.is_some() {
                Ok(false)
            } else {
                Err(DurableError::Closed)
            };
        }
        if inner.lock.is_none() {
            return Err(DurableError::Closed);
        }

        let mut wal = self.wal.lock();
        if let Some(super::File::Native(file)) = wal.as_ref().map(|wal| wal.backing().get_ref()) {
            let expected = file
                .try_clone()
                .and_then(same_file::Handle::from_file)
                .map_err(|source| io_error("identify previous native WAL", source))?;
            inner.recovery_native_wal = Some(expected);
            if let Some(previous) = wal.take() {
                // Drop a poisoned writer without flushing staged bytes into recovery.
                drop(previous.into_inner().into_parts());
            }
        } else {
            drop(wal.take());
        }
        drop(wal);
        drop(inner.files.take());
        drop(inner.representations.take());
        drop(self.arena_reader.write().take());
        self.object_cache.clear();
        let previous_generation = inner.arena_generation;
        let attempts = self.recovery_policy.attempts().get();
        let mut last_error = None;
        for attempt in 0..attempts {
            let recovered = if self
                .faults
                .should_fail(FaultPoint::BeforeInProcessRecoveryOpen)
            {
                Err(io_error(
                    "reopen durable engine after failed write",
                    io::Error::other("injected recovery I/O failure"),
                ))
            } else {
                self.recover_media(inner.recovery_native_wal.as_ref())
                    .and_then(|(mut recovered, wal)| {
                        let prepared = prepare_recovered_files(
                            &mut recovered.files.arena,
                            &mut recovered.files.roots,
                            recovered.representations.as_mut(),
                            Some(self.faults.as_ref()),
                            wal,
                        )?;
                        let volume = self.volume.read().clone();
                        prepared.finish(|wal| {
                            checkpoint_recovered_wal((recovered, wal), volume.as_ref())
                        })
                    })
            };
            let recovered = super::recovery_barrier::publish_recovered(recovered, |(state, _)| {
                self.published_roots.replace(&state.roots_by_principal)
            });
            let installed = super::recovery_barrier::install_before_ready(
                recovered,
                |(recovered, wal)| {
                    inner.roots_by_principal = recovered.roots_by_principal;
                    inner.index = recovered.index;
                    inner.pending_index_locations.clear();
                    inner.pending_direct_objects.clear();
                    inner.pending_wal = super::wal::PendingWalOverlay::default();
                    inner.validated = recovered.validated;
                    inner.files = Some(recovered.files);
                    inner.representations = recovered
                        .representations
                        .map(super::checkpoint_worker::wrap_representations);
                    *self.wal.lock() = wal;
                    inner.recovery_native_wal = None;
                    inner.poisoned = false;
                    let reader =
                        ArenaReader::recovered(recovered.arena_reader, previous_generation);
                    inner.arena_generation = reader.generation();
                    *self.arena_reader.write() = Some(reader);
                },
                |()| {
                    self.lifecycle
                        .store(LIFECYCLE_USABLE, std::sync::atomic::Ordering::Release);
                },
            );
            match installed {
                Ok(()) => return Ok(true),
                Err(error) => {
                    let retryable = matches!(error, DurableError::Io { .. });
                    last_error = Some(error);
                    if !retryable || attempt.saturating_add(1) == attempts {
                        break;
                    }
                    if !self.recovery_policy.backoff().is_zero() {
                        std::thread::sleep(self.recovery_policy.backoff());
                    }
                },
            }
        }
        Err(last_error.unwrap_or(DurableError::RequiresRecovery))
    }

    fn recover_media(
        &self,
        expected_wal: Option<&same_file::Handle>,
    ) -> Result<RecoveredWal<P, I, C>, DurableError> {
        let volume = self.volume.read();
        match (
            self.directory.as_deref(),
            self.directory_capability.as_deref(),
            volume.as_ref(),
        ) {
            (Some(_), Some(directory), None) => recover_store(
                directory,
                &self.principal_codec,
                &self.identity,
                self.limits,
                self.transaction_wal.is_enabled(),
                expected_wal,
                self.faults.as_ref(),
            ),
            (None, None, Some(volume)) => recover_volume(
                volume,
                &self.principal_codec,
                &self.identity,
                self.limits,
                self.transaction_wal.is_enabled(),
                self.faults.as_ref(),
            ),
            _ => Err(DurableError::InvalidRepresentationState(
                "durable engine media configuration is inconsistent",
            )),
        }
    }

    pub(super) fn lock_usable(&self) -> Result<MutexGuard<'_, DurableInner<P>>, DurableError> {
        self.lock_usable_with(&mut RecoveryScope::new())
    }

    pub(super) fn lock_usable_with(
        &self,
        recovery: &mut RecoveryScope,
    ) -> Result<MutexGuard<'_, DurableInner<P>>, DurableError> {
        use super::root_transition::{GuardState, guard_state};

        let state = |inner: &DurableInner<P>| {
            let lifecycle = self.lifecycle.load(std::sync::atomic::Ordering::Acquire);
            guard_state(
                lifecycle == super::LIFECYCLE_CLOSED,
                lifecycle == super::LIFECYCLE_REQUIRES_RECOVERY,
                inner.poisoned,
            )
        };
        let inner = self.inner.lock();
        let needs_recovery = match state(&inner) {
            GuardState::Closed => return Err(DurableError::Closed),
            GuardState::Recover => true,
            GuardState::Ready => false,
        };
        if needs_recovery {
            if !recovery.try_enter() {
                return Err(DurableError::RequiresRecovery);
            }
            // Never join a checkpoint worker while holding `inner`: the worker only
            // try_locks the arbiter, but may hold the physical mutex. Release inner,
            // cancel/join under the arbiter, then re-lock and recheck before recovering.
            drop(inner);
            let mut arbiter = super::checkpoint_worker::cancel_join_checkpoint_worker(
                self.checkpoint_arbiter.as_ref(),
                self.lifecycle.as_ref(),
            );
            arbiter.bump_custody()?;
            let mut inner = self.inner.lock();
            match state(&inner) {
                GuardState::Closed => return Err(DurableError::Closed),
                GuardState::Recover => {
                    inner.poisoned = true;
                    self.recover_locked(&mut inner)?;
                },
                GuardState::Ready => {},
            }
            drop(arbiter);
            super::ensure_usable(&inner)?;
            return Ok(inner);
        }
        super::ensure_usable(&inner)?;
        Ok(inner)
    }
}
