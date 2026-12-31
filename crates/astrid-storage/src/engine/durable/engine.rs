use super::format::read_current_indexed_object;
use super::read_admission;
use super::{
    ARENA_FILE, ARENA_MAGIC, Arc, BTreeMap, BTreeSet, ClosureObjects, DurableEngine, DurableError,
    DurableInner, FaultPoint, InsertOutcome, LIFECYCLE_REQUIRES_RECOVERY, LIFECYCLE_USABLE,
    ModelError, ObjectCacheStats, ObjectId, ObjectRecord, PersistentObjectIdentity, Prepared,
    PrincipalCodec, PrincipalUsage, ProjectionCacheEntry, ProjectionCacheKey, ROOT_FILE,
    RecoveryScope, RootSnapshot, RootState, RootTransaction, append_frame, canonical_record_bytes,
    encode_object_frame, ensure_payload_limit, io_error, live_files_mut, materialize_closure,
    read_indexed_object, read_indexed_objects, usage_from_closure, validate_incremental_closure,
};
use crate::engine::{KvIdentitySession, ProjectionObserver, ProjectionPhase};
use crate::storage_model::ObjectIdentity;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StandaloneRole {
    Represented,
    Bootstrap,
}

impl<P, I, C> DurableEngine<P, I, C>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    #[cfg(test)]
    pub(crate) fn durable_region_len(&self, name: &str) -> Result<u64, DurableError> {
        let inner = self.lock_usable()?;
        let files = inner.files.as_ref().ok_or(DurableError::Closed)?;
        let file = match name {
            ARENA_FILE => &files.arena,
            ROOT_FILE => &files.roots,
            _ => {
                return Err(DurableError::InvalidRepresentationState(
                    "unknown durable test region",
                ));
            },
        };
        file.metadata()
            .map(|metadata| metadata.len())
            .map_err(|source| io_error("read durable test region metadata", source))
    }

    /// Compute the logical identity of a canonical object.
    #[must_use]
    pub fn identify(&self, record: &ObjectRecord) -> ObjectId {
        self.identity.identify(record)
    }

    pub(crate) fn captured_identity_session(&self) -> KvIdentitySession<'_>
    where
        I: Send + Sync,
    {
        KvIdentitySession::bind(&self.identity, &self.preparation_authority)
    }

    /// Return one immutable object through the principal-accounted decoded
    /// cache.
    ///
    /// Cache policy never changes read correctness. A bypass or miss performs
    /// the ordinary positional frame read and full validation before the
    /// resulting record can be retained.
    ///
    /// # Errors
    ///
    /// Returns a recovery error when authoritative reopen cannot complete, or
    /// a frame/identity error when the arena cannot supply the requested object.
    pub fn object_for(
        &self,
        principal: &P,
        id: ObjectId,
    ) -> Result<Option<ObjectRecord>, DurableError> {
        read_admission::owned_read(self.shared_object_for(principal, id))
    }

    /// Return one immutable object through the principal-accounted decoded
    /// cache without cloning its allocation.
    ///
    /// Cache policy never changes read correctness. A bypass or miss performs
    /// the ordinary positional frame read and full validation before the
    /// resulting record can be retained.
    ///
    /// # Errors
    ///
    /// Returns a recovery error when authoritative reopen cannot complete, or
    /// a frame/identity error when the arena cannot supply the requested object.
    pub fn shared_object_for(
        &self,
        principal: &P,
        id: ObjectId,
    ) -> Result<Option<Arc<ObjectRecord>>, DurableError> {
        read_admission::read_until_current(
            principal,
            id,
            RecoveryScope::new(),
            |mut recovery, owner, id| {
                let cached = read_admission::probe_object(
                    self.lifecycle.load(std::sync::atomic::Ordering::Acquire),
                    DurableError::Closed,
                    owner,
                    id,
                    || self.lock_usable_with(&mut recovery).map(|_| ()),
                    |owner, object| self.object_cache.get(owner, object),
                )?;
                Ok((recovery, cached))
            },
            |mut recovery, owner, id| {
                let attempt = read_admission::with_object_snapshot(
                    id,
                    (&mut recovery, self),
                    |(recovery, store), requested| {
                        let snapshot = read_admission::capture_guarded(
                            store.lock_usable_with(recovery),
                            requested,
                            |inner, requested| {
                                super::wal::read_snapshot(
                                    inner.pending_wal.object_index(),
                                    &inner.index,
                                    inner.arena_generation,
                                    requested,
                                )
                            },
                        )?;
                        Ok(((recovery, store), snapshot))
                    },
                    |(recovery, store), snapshot| {
                        read_admission::attempt_snapshot(
                            owner,
                            snapshot,
                            |generation, object, location| {
                                let reader_guard = store.arena_reader.read();
                                let reader = reader_guard.as_ref().ok_or(DurableError::Closed)?;
                                read_current_indexed_object(
                                    reader,
                                    generation,
                                    object,
                                    location,
                                    &store.identity,
                                    store.limits,
                                )
                            },
                            |owner, object, generation, record| {
                                store.retain_loaded_object_if_current_with(
                                    owner, object, generation, record, recovery,
                                )
                            },
                        )
                    },
                )?;
                Ok((recovery, attempt))
            },
        )
    }

    /// Return immutable objects in request order through the
    /// principal-accounted decoded cache.
    ///
    /// Cache misses are resolved from one index snapshot. Physically adjacent
    /// arena frames are read as one span and each frame retains its complete
    /// checksum, identity, and canonical decode validation.
    ///
    /// # Errors
    ///
    /// Returns a recovery error when authoritative reopen cannot complete, or
    /// a frame/identity error when the arena cannot supply a requested object.
    pub fn objects_for(
        &self,
        principal: &P,
        ids: &[ObjectId],
    ) -> Result<Vec<Option<ObjectRecord>>, DurableError> {
        self.shared_objects_for(principal, ids).map(|records| {
            records
                .into_iter()
                .map(|record| record.map(|record| record.as_ref().clone()))
                .collect()
        })
    }

    /// Return immutable objects in request order through shared cache
    /// allocations.
    ///
    /// Cache misses are resolved from one index snapshot. Physically adjacent
    /// arena frames are read as one span and each frame retains its complete
    /// checksum, identity, and canonical decode validation.
    ///
    /// # Errors
    ///
    /// Returns a recovery error when authoritative reopen cannot complete, or
    /// a frame/identity error when the arena cannot supply a requested object.
    pub fn shared_objects_for(
        &self,
        principal: &P,
        ids: &[ObjectId],
    ) -> Result<Vec<Option<Arc<ObjectRecord>>>, DurableError> {
        let mut recovery = RecoveryScope::new();
        self.ensure_cached_read_usable_with(&mut recovery)?;
        let mut batch = super::batch_slots::prepare(principal, ids, |owner, id| {
            self.object_cache.get(owner, id)
        });
        if batch.missing.is_empty() {
            return Ok(batch.records);
        }

        loop {
            let snapshot = super::batch_slots::capture_guarded(
                self.lock_usable_with(&mut recovery),
                &batch.missing,
                |inner, missing| super::batch_slots::BatchSnapshot {
                    misses: super::batch_slots::capture_misses(
                        missing,
                        |id| {
                            inner
                                .pending_wal
                                .get_object(&id)
                                .map(|object| object.record().clone())
                        },
                        |id| inner.index.get(&id).copied(),
                    ),
                    generation: inner.arena_generation,
                },
            )?;
            let reader_guard = self.arena_reader.read();
            let Some(reader) = reader_guard.as_ref() else {
                return Err(DurableError::Closed);
            };
            let Some(batch_read) =
                super::batch_slots::BatchRead::begin(snapshot.generation, reader.generation())
            else {
                continue;
            };
            let mut loaded = read_indexed_objects(
                &reader.file,
                &snapshot.misses.locations,
                &self.identity,
                self.limits,
            )?;
            super::batch_slots::merge_pending(
                &mut loaded,
                snapshot.misses.pending,
                vstd::prelude::Ghost::assume_new(),
            );
            drop(reader_guard);
            let Some((_inner, permit)) = super::batch_slots::confirm_guarded(
                self.lock_usable_with(&mut recovery),
                batch_read,
                |inner| inner.arena_generation,
            )?
            else {
                continue;
            };
            super::batch_slots::publish_all(
                permit,
                &mut batch,
                principal,
                ids,
                super::batch_slots::publication_rows(loaded, vstd::prelude::Ghost::assume_new()),
                |owner, object, record| {
                    super::batch_slots::retain_fetched(record, |shared| {
                        let _ = self.object_cache.insert_shared(owner, object, &shared);
                    })
                },
                vstd::prelude::Ghost::assume_new(),
            );
            return Ok(batch.records);
        }
    }

    #[cfg(test)]
    pub(super) fn retain_loaded_object_if_current(
        &self,
        principal: &P,
        id: ObjectId,
        generation: u64,
        record: ObjectRecord,
    ) -> Result<Option<Arc<ObjectRecord>>, DurableError> {
        self.retain_loaded_object_if_current_with(
            principal,
            id,
            generation,
            record,
            &mut RecoveryScope::new(),
        )
    }

    fn retain_loaded_object_if_current_with(
        &self,
        principal: &P,
        id: ObjectId,
        generation: u64,
        record: ObjectRecord,
        recovery: &mut RecoveryScope,
    ) -> Result<Option<Arc<ObjectRecord>>, DurableError> {
        read_admission::retain_guarded(
            self.lock_usable_with(recovery),
            principal,
            id,
            generation,
            record,
            |inner, principal, id, generation, record| {
                read_admission::retain_indexed(
                    principal,
                    id,
                    (generation, inner.arena_generation),
                    record,
                    &inner.index,
                    inner.pending_wal.object_index(),
                    |owner, key, loaded| self.object_cache.insert(owner, key, loaded),
                )
            },
        )
    }

    fn ensure_cached_read_usable(&self) -> Result<(), DurableError> {
        self.ensure_cached_read_usable_with(&mut RecoveryScope::new())
    }

    fn ensure_cached_read_usable_with(
        &self,
        recovery: &mut RecoveryScope,
    ) -> Result<(), DurableError> {
        self.with_usable_cache(recovery, || ())
    }

    fn with_usable_cache<T>(
        &self,
        recovery: &mut RecoveryScope,
        probe: impl FnOnce() -> T,
    ) -> Result<T, DurableError> {
        read_admission::with_usable_cache(
            self.lifecycle.load(std::sync::atomic::Ordering::Acquire),
            DurableError::Closed,
            || self.lock_usable_with(recovery).map(|_| ()),
            probe,
        )
    }

    pub(super) fn mark_requires_recovery(&self, inner: &mut DurableInner<P>) {
        inner.poisoned = true;
        self.lifecycle.store(
            LIFECYCLE_REQUIRES_RECOVERY,
            std::sync::atomic::Ordering::Release,
        );
    }

    /// Return privileged cache diagnostics.
    #[must_use]
    pub fn object_cache_stats(&self) -> ObjectCacheStats {
        self.object_cache.stats()
    }

    /// Return the bytes currently charged to one principal.
    ///
    /// This is kernel/operator accounting and must not be exposed to guests,
    /// because cache residency is a performance detail.
    #[must_use]
    pub fn object_cache_principal_charge(&self, principal: &P) -> u64 {
        self.object_cache.principal_charge(principal)
    }

    /// Evict decoded objects until the latest external memory targets hold.
    ///
    /// Cache exhaustion never changes authoritative reads; discarded entries
    /// are reconstructed and verified from the arena on demand.
    pub fn reclaim_object_cache(&self) {
        self.object_cache.reclaim();
    }

    /// Adjust total reconstructible cache residency and reclaim immediately.
    /// External governed leases and explicit per-principal budgets still apply.
    /// Discarded entries are reconstructed and verified from durable storage.
    pub fn set_object_cache_capacity(&self, capacity: crate::engine::ObjectCacheCapacity) {
        self.object_cache.set_capacity(capacity);
    }

    /// Load one projection-owned process-local accelerator from governed
    /// cache memory.
    ///
    /// A disabled budget, eviction, missing object association, or type
    /// mismatch returns `None`. The authoritative object path is unaffected.
    #[must_use]
    pub fn projection_cache(
        &self,
        principal: &P,
        object: ObjectId,
        key: ProjectionCacheKey,
    ) -> Option<ProjectionCacheEntry> {
        self.ensure_cached_read_usable().ok()?;
        self.object_cache.projection(principal, object, key)
    }

    /// Retain one projection-owned process-local accelerator under the same
    /// total and per-principal budgets as decoded immutable objects.
    ///
    /// Returns `false` when policy declines retention. Projection correctness
    /// must not depend on this value remaining resident.
    pub fn retain_projection_cache(
        &self,
        principal: &P,
        object: ObjectId,
        key: ProjectionCacheKey,
        value: ProjectionCacheEntry,
    ) -> bool {
        if self.ensure_cached_read_usable().is_err() {
            return false;
        }
        self.object_cache
            .retain_projection(principal, object, key, value)
    }

    /// Discard one projection-owned accelerator and release its cache charge.
    pub fn discard_projection_cache(
        &self,
        principal: &P,
        object: ObjectId,
        key: ProjectionCacheKey,
    ) -> bool {
        if self.ensure_cached_read_usable().is_err() {
            return false;
        }
        self.object_cache.discard_projection(principal, object, key)
    }

    /// Persist one standalone immutable object outside a principal root.
    ///
    /// This narrow path exists for store-level bootstrap evidence referenced
    /// by `store.meta`, such as the in-band format specification. The object
    /// must not own another object; graph publication remains a root
    /// transaction. Successful insertion flushes the arena and, on a hosted
    /// volume, crosses the container durability fence before returning. Equal
    /// already-present retries that write no bytes skip that fence.
    ///
    /// # Errors
    ///
    /// Returns a model, encoding, I/O, recovery-required, or bootstrap-shape
    /// error. An I/O failure poisons this engine instance.
    pub fn persist_standalone_object(
        &self,
        record: &ObjectRecord,
    ) -> Result<(ObjectId, InsertOutcome), DurableError> {
        self.persist_standalone(record, StandaloneRole::Represented)
    }

    /// Persist terminal format evidence through the independent bootstrap path.
    ///
    /// The format-amendment caller must first authorize the predecessor. This
    /// retains the ordinary collision, flush and volume-fence guarantees while
    /// keeping bootstrap evidence outside the relocatable direct catalogue.
    pub(crate) fn persist_bootstrap_object(
        &self,
        record: &ObjectRecord,
    ) -> Result<(ObjectId, InsertOutcome), DurableError> {
        if record.kind() != crate::storage_model::ObjectKind::Evidence
            || record.class() != crate::storage_model::ObjectClass::Metadata
            || record.logical_bytes() != 0
            || !record.references().is_empty()
        {
            return Err(DurableError::InvalidRepresentationState(
                "bootstrap specification must be terminal metadata evidence",
            ));
        }
        self.persist_standalone(record, StandaloneRole::Bootstrap)
    }

    fn persist_standalone(
        &self,
        record: &ObjectRecord,
        role: StandaloneRole,
    ) -> Result<(ObjectId, InsertOutcome), DurableError> {
        if record.owning_references().next().is_some() {
            return Err(DurableError::BootstrapObjectOwnsState);
        }
        let id = self.identify(record);
        let mut inner = self.lock_usable()?;
        if let Some(location) = inner.index.get(&id).copied() {
            return self.persist_existing_standalone(&mut inner, id, location, record, role);
        }
        self.persist_new_standalone(&mut inner, id, record, role)
    }

    fn persist_existing_standalone(
        &self,
        inner: &mut DurableInner<P>,
        id: ObjectId,
        location: super::ArenaLocation,
        record: &ObjectRecord,
        role: StandaloneRole,
    ) -> Result<(ObjectId, InsertOutcome), DurableError> {
        let (existing, needs_flush) = {
            let files = live_files_mut(&mut inner.files)?;
            let existing =
                read_indexed_object(&files.arena, id, location, &self.identity, self.limits)?;
            (existing, location.offset >= files.arena_len)
        };
        if &existing != record {
            return Err(ModelError::ObjectCollision(id).into());
        }
        let payload = encode_object_frame(self.identity.scheme(), id, &existing)?;
        let shared = inner.representations.clone();
        let mut representations = super::checkpoint_worker::lock_live_representations(
            shared.as_ref(),
            self.lifecycle.as_ref(),
        )?;
        let mut poison =
            super::checkpoint_worker::PublicationPoison::armed(self.lifecycle.as_ref());
        let appended = if role == StandaloneRole::Represented {
            if let Some(store) = representations.as_mut()
                && !store.contains_direct(id)
            {
                match store.describe_direct(
                    id,
                    canonical_record_bytes(&payload, self.identity.scheme())?,
                    location,
                ) {
                    Ok(object) => vec![object],
                    Err(error) => {
                        self.mark_requires_recovery(inner);
                        poison.disarm();
                        return Err(error);
                    },
                }
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let representation_update = match self.append_pending_direct_update(
            inner,
            representations.as_deref_mut(),
            &appended,
        ) {
            Ok(update) => update,
            Err(error) => {
                self.mark_requires_recovery(inner);
                poison.disarm();
                return Err(error);
            },
        };
        if needs_flush || representation_update.is_some() {
            match Self::flush_standalone(
                inner,
                representations.as_deref_mut(),
                representation_update,
            ) {
                Ok(arena_len) if needs_flush => {
                    if let Err(error) = self.advance_index_frontier(inner, arena_len) {
                        self.mark_requires_recovery(inner);
                        poison.disarm();
                        return Err(error);
                    }
                },
                Ok(_) => {},
                Err(error) => {
                    self.mark_requires_recovery(inner);
                    poison.disarm();
                    return Err(error);
                },
            }
            if let Err(error) = self.finish_standalone_publication(inner) {
                self.mark_requires_recovery(inner);
                poison.disarm();
                return Err(error);
            }
        }
        poison.disarm();
        Ok((id, InsertOutcome::AlreadyPresent))
    }

    fn persist_new_standalone(
        &self,
        inner: &mut DurableInner<P>,
        id: ObjectId,
        record: &ObjectRecord,
        role: StandaloneRole,
    ) -> Result<(ObjectId, InsertOutcome), DurableError> {
        let payload = encode_object_frame(self.identity.scheme(), id, record)?;
        ensure_payload_limit(ARENA_FILE, 0, payload.len(), self.limits)?;
        let previous_arena_len = live_files_mut(&mut inner.files)?.arena_len;
        let location = match (|| {
            let files = live_files_mut(&mut inner.files)?;
            append_frame(&mut files.arena, ARENA_MAGIC, &payload)
        })() {
            Ok(location) => location,
            Err(error) => {
                self.mark_requires_recovery(inner);
                return Err(error);
            },
        };
        let shared = inner.representations.clone();
        let mut representations = super::checkpoint_worker::lock_live_representations(
            shared.as_ref(),
            self.lifecycle.as_ref(),
        )?;
        let mut poison =
            super::checkpoint_worker::PublicationPoison::armed(self.lifecycle.as_ref());
        let appended = if role == StandaloneRole::Represented {
            if let Some(store) = representations.as_mut() {
                match store.describe_direct(
                    id,
                    canonical_record_bytes(&payload, self.identity.scheme())?,
                    location,
                ) {
                    Ok(object) => vec![object],
                    Err(error) => {
                        self.mark_requires_recovery(inner);
                        poison.disarm();
                        return Err(error);
                    },
                }
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let representation_update = match self.append_pending_direct_update(
            inner,
            representations.as_deref_mut(),
            &appended,
        ) {
            Ok(update) => update,
            Err(error) => {
                self.mark_requires_recovery(inner);
                poison.disarm();
                return Err(error);
            },
        };
        let arena_len = match Self::flush_standalone(
            inner,
            representations.as_deref_mut(),
            representation_update,
        ) {
            Ok(arena_len) => arena_len,
            Err(error) => {
                self.mark_requires_recovery(inner);
                poison.disarm();
                return Err(error);
            },
        };
        super::arena_index::publish(
            &mut inner.index,
            &mut inner.pending_index_locations,
            id,
            location,
        );
        inner.validated.insert(id);
        debug_assert_eq!(
            previous_arena_len,
            live_files_mut(&mut inner.files)?.arena_len
        );
        if let Err(error) = self.advance_index_frontier(inner, arena_len) {
            self.mark_requires_recovery(inner);
            poison.disarm();
            return Err(error);
        }
        if let Err(error) = self.finish_standalone_publication(inner) {
            self.mark_requires_recovery(inner);
            poison.disarm();
            return Err(error);
        }
        poison.disarm();
        Ok((id, InsertOutcome::Inserted))
    }

    pub(super) fn finish_standalone_publication(
        &self,
        inner: &mut DurableInner<P>,
    ) -> Result<(), DurableError> {
        if let Err(error) = self.sync_volume() {
            self.mark_requires_recovery(inner);
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn flush_standalone(
        inner: &mut DurableInner<P>,
        representations: Option<&mut super::representations::RepresentationStore>,
        representation_update: Option<super::representations::PendingRepresentationUpdate>,
    ) -> Result<u64, DurableError> {
        let files = live_files_mut(&mut inner.files)?;
        files
            .arena
            .sync_data()
            .map_err(|source| io_error("flush standalone object frame", source))?;
        if let (Some(store), Some(update)) = (representations, representation_update) {
            store.publish_direct_update(update)?;
        }
        files
            .arena
            .metadata()
            .map_err(|source| io_error("read standalone arena metadata", source))
            .map(|metadata| metadata.len())
    }

    /// Return the current durable root for one principal.
    ///
    /// # Errors
    ///
    /// Returns a recovery error when authoritative reopen cannot complete.
    pub fn root(&self, principal: &P) -> Result<Option<RootState>, DurableError> {
        super::root_transition::read_guarded(principal, self.lock_usable(), |inner, owner| {
            super::root_transition::published(&inner.roots_by_principal, owner)
        })
    }

    // Keep the writer guard until the synchronous effect returns. The effect
    // must not re-enter this engine.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn while_root_current<T>(
        &self,
        owner: &P,
        expected: RootState,
        effect: impl FnOnce() -> T,
    ) -> Result<Option<T>, DurableError> {
        let inner = self.lock_usable()?;
        let observed = super::root_transition::published(&inner.roots_by_principal, owner);
        let result = expected.while_current(observed, effect);
        drop(inner);
        Ok(result)
    }

    // Both observations must survive under one writer guard. Taking two
    // separate writer guards would either race or re-enter the same engine.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn while_root_pair_current<T>(
        &self,
        viewer: (&P, RootState),
        source: (&P, RootState),
        effect: impl FnOnce() -> T,
    ) -> Result<Option<T>, DurableError> {
        let inner = self.lock_usable()?;
        let observed_viewer =
            super::root_transition::published(&inner.roots_by_principal, viewer.0);
        let observed_source =
            super::root_transition::published(&inner.roots_by_principal, source.0);
        let result =
            viewer
                .1
                .while_pair_current(observed_viewer, source.1, observed_source, effect);
        drop(inner);
        Ok(result)
    }

    pub(crate) fn root_if_ready(&self, principal: &P) -> Option<crate::engine::ReadyKvRoot> {
        // Reject an unusable entry before capturing an old root view. Recovery
        // may replace that view and return to USABLE while lookup is in flight.
        let usable =
            || self.lifecycle.load(std::sync::atomic::Ordering::Acquire) == LIFECYCLE_USABLE;
        crate::engine::ReadyKvRoot::sample_ready(
            principal,
            usable,
            |owner| self.published_roots.get(owner),
            usable,
        )
    }

    /// Return a consistent copy of every current principal root.
    ///
    /// This is a privileged maintenance surface for ordered store migrations,
    /// compaction, and operator diagnostics. Projection APIs must continue to
    /// address one authorized principal at a time.
    ///
    /// # Errors
    ///
    /// Returns a recovery error when authoritative reopen cannot complete.
    pub fn roots(&self) -> Result<Vec<(P, RootState)>, DurableError> {
        let inner = self.lock_usable()?;
        Ok(inner
            .roots_by_principal
            .iter()
            .map(|(principal, root)| (principal.clone(), *root))
            .collect())
    }

    /// Capture one current root and its complete owning closure.
    ///
    /// # Errors
    ///
    /// Returns an authoritative recovery or graph-validation error.
    pub fn snapshot(&self, principal: &P) -> Result<Option<RootSnapshot>, DurableError> {
        super::root_transition::snapshot_guarded(
            principal,
            self.lock_usable(),
            |mut inner, owner| {
                let Some(root) =
                    super::root_transition::published(&inner.roots_by_principal, owner)
                else {
                    return Ok(None);
                };
                let DurableInner {
                    files,
                    index,
                    pending_wal,
                    ..
                } = &mut *inner;
                let files = live_files_mut(files)?;
                let records = materialize_closure(
                    &mut ClosureObjects {
                        arena: &mut files.arena,
                        index,
                        incoming: &BTreeMap::new(),
                        pending: Some(pending_wal),
                        identity: &self.identity,
                        limits: self.limits,
                    },
                    root.commit,
                )?;
                Ok(Some(RootSnapshot { root, records }))
            },
        )
    }

    /// Calculate stable logical usage for one principal.
    ///
    /// # Errors
    ///
    /// Returns a recovery, missing-principal, graph, or arithmetic
    /// error.
    pub fn principal_usage(&self, principal: &P) -> Result<PrincipalUsage, DurableError> {
        let mut inner = self.lock_usable()?;
        let root = inner
            .roots_by_principal
            .get(principal)
            .copied()
            .ok_or(ModelError::PrincipalMissing)?;
        let DurableInner {
            files,
            index,
            pending_wal,
            ..
        } = &mut *inner;
        let files = live_files_mut(files)?;
        let records = materialize_closure(
            &mut ClosureObjects {
                arena: &mut files.arena,
                index,
                incoming: &BTreeMap::new(),
                pending: Some(pending_wal),
                identity: &self.identity,
                limits: self.limits,
            },
            root.commit,
        )?;
        usage_from_closure(&records, root.commit).map_err(Into::into)
    }

    pub(super) fn prepare(
        &self,
        inner: &mut DurableInner<P>,
        transaction: RootTransaction<P>,
        pending_roots: &BTreeMap<P, RootState>,
        observer: Option<&dyn ProjectionObserver>,
    ) -> Result<Prepared<P>, DurableError> {
        let RootTransaction {
            declaration,
            mut kv_checkpoint_publication,
        } = transaction;
        let (update, kv_checkpoint_publication) = declaration.admit_records(
            &self.preparation_authority,
            |record| self.identify(record),
            &mut kv_checkpoint_publication,
        )?;
        let (selected, records) =
            super::root_transition::select_update(pending_roots, &inner.roots_by_principal, update)
                .map_err(|error| match error {
                    super::root_transition::SelectionError::Conflict { expected, actual } => {
                        ModelError::RootConflict { expected, actual }
                    },
                    super::root_transition::SelectionError::Overflow => {
                        ModelError::ArithmeticOverflow
                    },
                })?;
        let commit_id = selected.replacement().commit;

        let unique = crate::engine::transaction_records::unique(records)
            .map_err(ModelError::ObjectCollision)?;
        let closure_started = std::time::Instant::now();
        let reachable = self.validate_pending_closure(inner, &unique, commit_id);
        if let Some(observer) = observer {
            observer.record(
                ProjectionPhase::ClosureValidation,
                closure_started.elapsed(),
            );
        }
        let reachable = reachable?;

        let mut objects = Vec::new();
        let mut commit_frame = None;
        for (id, record) in unique {
            use super::closure_load::{Fresh, PlacementError};
            let destination = super::closure_load::placement(
                id,
                commit_id,
                &reachable,
                inner.pending_wal.object_index(),
                &inner.index,
            );
            let Some(fresh) = super::closure_load::prepare_row(
                destination,
                id,
                &record,
                |object| object.record(),
                |id, location| {
                    let files = live_files_mut(&mut inner.files)?;
                    read_indexed_object(&files.arena, id, location, &self.identity, self.limits)
                },
            )
            .map_err(|error| match error {
                PlacementError::Collision(id) => {
                    DurableError::from(ModelError::ObjectCollision(id))
                },
                PlacementError::Read(error) => error,
            })?
            else {
                continue;
            };
            let payload: Arc<[u8]> =
                encode_object_frame(self.identity.scheme(), id, &record)?.into();
            ensure_payload_limit(ARENA_FILE, 0, payload.len(), self.limits)?;
            if matches!(fresh, Fresh::Commit) {
                commit_frame = Some((id, payload));
            } else {
                objects.push((id, payload));
            }
        }
        let root = selected
            .encode_journal(self.identity.scheme().into(), |owner| {
                self.principal_codec.encode(owner)
            })
            .ok_or(DurableError::EncodingOverflow)?;
        ensure_payload_limit(ROOT_FILE, 0, root.journal().len(), self.limits)?;

        Ok(Prepared {
            root,
            objects_inserted: u64::try_from(objects.len())
                .map_err(|_| ModelError::ArithmeticOverflow)?
                .checked_add(u64::from(commit_frame.is_some()))
                .ok_or(ModelError::ArithmeticOverflow)?,
            objects,
            commit: commit_frame,
            validated: reachable,
            kv_checkpoint_publication,
        })
    }

    pub(super) fn validate_pending_closure(
        &self,
        inner: &mut DurableInner<P>,
        incoming: &BTreeMap<ObjectId, ObjectRecord>,
        commit: ObjectId,
    ) -> Result<BTreeSet<ObjectId>, DurableError> {
        let pending_wal = &inner.pending_wal;
        let DurableInner {
            files,
            index,
            validated,
            ..
        } = inner;
        let files = live_files_mut(files)?;
        validate_incremental_closure(
            &mut ClosureObjects {
                arena: &mut files.arena,
                index,
                incoming,
                pending: Some(pending_wal),
                identity: &self.identity,
                limits: self.limits,
            },
            validated,
            commit,
        )
    }

    pub(super) fn fail_if(&self, point: FaultPoint) -> Result<(), DurableError> {
        if self.faults.should_fail(point) {
            return Err(DurableError::FaultInjected(point));
        }
        Ok(())
    }
}
