//! Caller-coordinated durability batching for principal-root commits.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::storage_model::{ModelError, ObjectId};
use parking_lot::{Condvar, Mutex};

use super::frontier::Published;
use super::representations::{PendingRepresentationUpdate, RepresentationStore};

use super::{
    ARENA_MAGIC, CommitOutcome, DurableEngine, DurableError, DurableFiles, DurableInner,
    FaultPoint, File, Persisted, PersistentObjectIdentity, Prepared, PrincipalCodec, ROOT_MAGIC,
    RootTransaction, append_frames, canonical_record_bytes, io_error, live_files_mut,
    read_indexed_object_with_payload,
};
use crate::engine::{ProjectionObserver, ProjectionPhase};

#[cfg(test)]
mod cache_admission_tests;
#[cfg(test)]
mod checkpoint_publication_tests;
mod commit_cache;
#[cfg(test)]
mod leader_lease_tests;
mod receipt;
mod representations_maintenance;
mod wal;

use commit_cache::PublishedCommitPayload;

const DEFAULT_INITIAL_DELAY: Duration = Duration::from_micros(250);
const DEFAULT_BUSY_EXTENSION: Duration = Duration::from_micros(250);

/// Latency policy for strict durable group commit.
///
/// A newly elected leader always waits the initial delay. When more than one
/// caller is queued after that interval, it waits the busy extension once.
/// Neither value is persisted or changes crash semantics. Setting both to zero
/// disables intentional waiting while retaining batching behind an in-flight
/// flush.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupCommitPolicy {
    initial_delay: Duration,
    busy_extension: Duration,
}

impl GroupCommitPolicy {
    /// Construct a fixed-delay policy.
    #[must_use]
    pub const fn new(delay: Duration) -> Self {
        Self {
            initial_delay: delay,
            busy_extension: Duration::ZERO,
        }
    }

    /// Construct an adaptive policy.
    ///
    /// Every newly elected leader waits `initial_delay`. It waits one
    /// additional `busy_extension` only when multiple callers are queued after
    /// that first interval.
    #[must_use]
    pub const fn adaptive(initial_delay: Duration, busy_extension: Duration) -> Self {
        Self {
            initial_delay,
            busy_extension,
        }
    }

    /// Disable intentional coalescing latency.
    #[must_use]
    pub const fn immediate() -> Self {
        Self::new(Duration::ZERO)
    }

    /// Return the initial coalescing delay paid by every leader.
    #[must_use]
    pub const fn initial_delay(self) -> Duration {
        self.initial_delay
    }

    /// Return the additional delay paid only when the queue is busy.
    #[must_use]
    pub const fn busy_extension(self) -> Duration {
        self.busy_extension
    }
}

impl Default for GroupCommitPolicy {
    fn default() -> Self {
        Self::adaptive(DEFAULT_INITIAL_DELAY, DEFAULT_BUSY_EXTENSION)
    }
}

pub(super) struct CommitGroup<P> {
    leader_active: bool,
    queue: Vec<QueuedCommit<P>>,
    #[cfg(test)]
    drain_gate: Option<DrainGate>,
}

/// cfg(test) drain pause: Barrier keeps existing callers; Channel is cancellation-safe.
#[cfg(test)]
enum DrainGate {
    Barrier(
        std::sync::Arc<std::sync::Barrier>,
        std::sync::Arc<std::sync::Barrier>,
    ),
    Channel {
        entered: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    },
}

impl<P> Default for CommitGroup<P> {
    fn default() -> Self {
        Self {
            leader_active: false,
            queue: Vec::new(),
            #[cfg(test)]
            drain_gate: None,
        }
    }
}

impl<P> CommitGroup<P> {
    pub(super) fn is_idle(&self) -> bool {
        !self.leader_active && self.queue.is_empty()
    }
}

/// RAII ownership of the one active group-leader role.
///
/// Normal execution hands leadership to the next queued caller explicitly.
/// If the leader unwinds, `Drop` performs the same handoff so a panic cannot
/// leave `leader_active` true forever and wedge later commits.
struct LeaderLease<'a, P> {
    group: &'a Mutex<CommitGroup<P>>,
    receipt: &'a Arc<CommitReceipt>,
    active: bool,
}

impl<'a, P> LeaderLease<'a, P> {
    const fn new(group: &'a Mutex<CommitGroup<P>>, receipt: &'a Arc<CommitReceipt>) -> Self {
        Self {
            group,
            receipt,
            active: true,
        }
    }

    fn release(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let (departing, successor) = {
            let mut group = self.group.lock();
            let owns_front = group
                .queue
                .first()
                .is_some_and(|next| Arc::ptr_eq(&next.receipt, self.receipt));
            let group = &mut *group;
            QueuedCommit::handoff(&mut group.queue, &mut group.leader_active, owns_front)
        };
        if let Some(next) = successor {
            next.promote();
        }
        // A transaction may own a principal with a custom destructor.
        drop(departing);
    }
}

impl<P> Drop for LeaderLease<'_, P> {
    fn drop(&mut self) {
        self.release();
    }
}

type QueuedCommit<P> =
    receipt::Submission<RootTransaction<P>, CommitReceipt, Option<Arc<dyn ProjectionObserver>>>;

type AcceptedCommit<P> =
    receipt::Accepted<Prepared<P>, Arc<CommitReceipt>, Option<Arc<dyn ProjectionObserver>>>;

#[derive(Clone, Copy)]
struct PendingRepresentations<'a> {
    locations: &'a [(ObjectId, super::ArenaLocation)],
    direct: &'a BTreeMap<ObjectId, super::representations::DirectArenaObject>,
    validated: &'a BTreeSet<ObjectId>,
}

impl<'a> PendingRepresentations<'a> {
    const fn new(
        locations: &'a [(ObjectId, super::ArenaLocation)],
        direct: &'a BTreeMap<ObjectId, super::representations::DirectArenaObject>,
        validated: &'a BTreeSet<ObjectId>,
    ) -> Self {
        Self {
            locations,
            direct,
            validated,
        }
    }
}

use receipt::Action as ReceiptAction;

type CommitPublication =
    receipt::Publication<super::ArenaLocation, super::wal::WalCommitDescriptor>;
type BatchPublication =
    receipt::Publications<super::ArenaLocation, super::wal::WalCommitDescriptor>;
type DurableAcknowledgement = crate::engine::commit_outcome::Acknowledged<CommitPublication>;
type CommitResult = Result<DurableAcknowledgement, DurableError>;

#[derive(Default)]
struct CommitReceipt {
    value: Mutex<receipt::Slot<CommitResult>>,
    ready: Condvar,
}

struct WakeReceipts;

impl receipt::Delivery<Arc<CommitReceipt>, CommitResult> for WakeReceipts {
    fn send(&mut self, receipt: Arc<CommitReceipt>, result: CommitResult) {
        receipt.complete(result);
    }
}

impl CommitReceipt {
    fn complete(&self, result: CommitResult) {
        let mut value = self.value.lock();
        if value.complete(result) {
            self.ready.notify_one();
        }
    }

    fn promote(&self) {
        let mut value = self.value.lock();
        if value.promote() {
            self.ready.notify_one();
        }
    }

    fn wait(&self) -> ReceiptAction<CommitResult> {
        let mut value = self.value.lock();
        loop {
            if let Some(action) = value.poll() {
                return action;
            }
            self.ready.wait(&mut value);
        }
    }
}

impl<P, I, C> DurableEngine<P, I, C>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    /// Persist a complete immutable transaction and publish its root.
    ///
    /// Concurrent callers may share one object-arena flush and one
    /// root-journal flush. Transactions are prepared in queue order;
    /// model/root-conflict failures append no bytes and do not cancel
    /// unrelated transactions in the same group. Once group I/O starts, any
    /// error poisons this instance; the next operation reopens its data files
    /// in place so recovery determines the durable journal prefix.
    ///
    /// # Errors
    ///
    /// Returns an identity, collision, graph, root-conflict, encoding, I/O, or
    /// injected-fault error. An I/O or injected fault leaves the engine
    /// recovery-required; the next operation attempts bounded recovery before
    /// it proceeds.
    pub fn commit(&self, transaction: RootTransaction<P>) -> Result<CommitOutcome, DurableError> {
        self.commit_inner(transaction, None)
            .map(|ack| ack.into_parts().0)
    }

    /// Return the original journal offset paired with the commit outcome.
    /// WAL-backed commits do not yet have a canonical journal offset.
    pub(crate) fn commit_with_journal_offset(
        &self,
        transaction: RootTransaction<P>,
    ) -> Result<(CommitOutcome, Option<u64>), DurableError> {
        let (outcome, publication) = self.commit_inner(transaction, None)?.into_parts();
        let offset = match publication {
            Some(receipt::Publication::Journal(location)) => Some(location.offset),
            Some(receipt::Publication::Wal(_)) | None => None,
        };
        Ok((outcome, offset))
    }

    pub(crate) fn commit_observed(
        &self,
        transaction: RootTransaction<P>,
        observer: &dyn ProjectionObserver,
    ) -> Result<CommitOutcome, DurableError> {
        let buffer = Arc::new(crate::engine::projection::ProjectionPhaseBuffer::default());
        let result = self.commit_inner(
            transaction,
            Some(Arc::clone(&buffer) as Arc<dyn ProjectionObserver>),
        );
        buffer.flush_into(observer);
        result.map(|ack| ack.into_parts().0)
    }

    fn commit_inner(
        &self,
        transaction: RootTransaction<P>,
        observer: Option<Arc<dyn ProjectionObserver>>,
    ) -> CommitResult {
        let receipt = Arc::new(CommitReceipt::default());
        let mut lead = {
            let mut guard = self.commit_group.lock();
            let group = &mut *guard;
            QueuedCommit::enqueue(
                &mut group.queue,
                &mut group.leader_active,
                transaction,
                &receipt,
                observer,
            )
        };
        loop {
            if lead {
                self.run_one_commit_group(&receipt);
            }
            match receipt.wait() {
                ReceiptAction::Lead => {
                    lead = true;
                },
                ReceiptAction::Complete(result) => return result,
            }
        }
    }

    #[cfg(test)]
    pub(super) fn queued_commit_count(&self) -> usize {
        self.commit_group.lock().queue.len()
    }

    #[cfg(test)]
    pub(crate) fn gate_next_group_drain(
        &self,
        reached: Arc<std::sync::Barrier>,
        release: Arc<std::sync::Barrier>,
    ) {
        self.commit_group.lock().drain_gate = Some(DrainGate::Barrier(reached, release));
    }

    /// Channel drain gate: parent holds the release sender; Drop always releases.
    ///
    /// Returns `(entered_rx, release_tx)`. The drain worker `try_send`s entry
    /// (bounded capacity 1) then `recv`s release; closing/dropping `release_tx`
    /// unblocks the worker even if entry was never observed.
    #[cfg(test)]
    pub(crate) fn gate_next_group_drain_channel(
        &self,
    ) -> (
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::SyncSender<()>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        self.commit_group.lock().drain_gate = Some(DrainGate::Channel {
            entered: entered_tx,
            release: release_rx,
        });
        (entered_rx, release_tx)
    }

    fn run_one_commit_group(&self, receipt: &Arc<CommitReceipt>) {
        let mut lease = LeaderLease::new(&self.commit_group, receipt);
        if !self.group_policy.initial_delay().is_zero() {
            std::thread::sleep(self.group_policy.initial_delay());
        }
        let busy = self.commit_group.lock().queue.len() > 1;
        if busy && !self.group_policy.busy_extension().is_zero() {
            std::thread::sleep(self.group_policy.busy_extension());
        }

        #[cfg(test)]
        let drain_gate = { self.commit_group.lock().drain_gate.take() };
        #[cfg(test)]
        if let Some(gate) = drain_gate {
            match gate {
                DrainGate::Barrier(reached, release) => {
                    reached.wait();
                    release.wait();
                },
                DrainGate::Channel { entered, release } => {
                    let _ = entered.try_send(());
                    let _ = release.recv();
                },
            }
        }

        let batch: Vec<_> = {
            let mut group = self.commit_group.lock();
            QueuedCommit::drain(&mut group.queue)
        };
        self.process_commit_group(batch);

        lease.release();
    }

    fn process_commit_group(&self, batch: Vec<QueuedCommit<P>>) {
        let receipts: Vec<_> = batch
            .iter()
            .map(|request| Arc::clone(&request.receipt))
            .collect();
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.process_commit_batch(batch);
        }));
        if let Err(_error) = result {
            let mut inner = self.inner.lock();
            self.mark_requires_recovery(&mut inner);
            drop(inner);
            for receipt in receipts {
                receipt.complete(Err(DurableError::RequiresRecovery));
            }
        }
    }

    fn process_commit_batch(&self, batch: Vec<QueuedCommit<P>>) {
        let mut completions = Vec::new();
        let mut retired_projections = Vec::new();
        let mut published_commits = BTreeMap::new();
        let mut inner = match self.lock_usable() {
            Ok(inner) => inner,
            Err(error) => {
                complete_unavailable_with_error(batch, error);
                return;
            },
        };

        let mut accepted = Vec::new();
        let mut pending_roots = BTreeMap::new();
        let mut pending_frames = BTreeMap::<ObjectId, Arc<[u8]>>::new();
        Self::seed_pending_wal_frames(
            self.transaction_wal.is_enabled(),
            &inner,
            &mut pending_frames,
        );
        for request in batch {
            match request.prepare(|transaction, observer| {
                let mut prepared =
                    self.prepare(&mut inner, transaction, &pending_roots, observer.as_deref())?;
                reserve_group_frames(&mut prepared, &mut pending_frames)?;
                prepared.root.stage(&mut pending_roots);
                Ok(prepared)
            }) {
                Ok(entry) => accepted.push(entry),
                Err((receipt, error)) => completions.push((receipt, Err(error))),
            }
        }

        if !accepted.is_empty() {
            let previous_arena_len = match live_files_mut(&mut inner.files) {
                Ok(files) => files.arena_len,
                Err(error) => {
                    drop(inner);
                    complete_failed_group(&mut completions, accepted, error);
                    receipt::deliver(&mut WakeReceipts, completions);
                    return;
                },
            };
            self.publish_accepted_under_physical_fence(
                &mut inner,
                previous_arena_len,
                accepted,
                &mut completions,
                &mut retired_projections,
                &mut published_commits,
            );
        }
        let ran_successful_commit = completions.iter().any(|(_, result)| result.is_ok());
        drop(inner);
        // Releasing superseded value buffers can be expensive; the writer
        // must already be available to other principals.
        drop(retired_projections);
        receipt::deliver(&mut WakeReceipts, completions);
        self.warm_published_commits(published_commits);
        // Complete the batch before maintenance. New batches still serialize on
        // the same engine writer while a representation generation is replaced.
        if ran_successful_commit {
            self.maintain_representations_after_commit();
        }
    }

    /// Persist accepted commits under one physical representation guard and
    /// publication poison span through the commit frontier.
    fn publish_accepted_under_physical_fence(
        &self,
        inner: &mut DurableInner<P>,
        previous_arena_len: u64,
        accepted: Vec<AcceptedCommit<P>>,
        completions: &mut Vec<(Arc<CommitReceipt>, CommitResult)>,
        retired_projections: &mut Vec<crate::kv::RetiredKvProjection>,
        published_commits: &mut BTreeMap<P, PublishedCommitPayload>,
    ) {
        // Clone the shared Arc first so the physical guard does not borrow
        // `inner.representations`. WAL groups leave the guard empty because fold
        // acquires its own custody; legacy holds one guard through StateCas,
        // roots, and the commit frontier.
        let shared = if self.transaction_wal.is_enabled() {
            None
        } else {
            inner.representations.clone()
        };
        let mut representations = match super::checkpoint_worker::lock_live_representations(
            shared.as_ref(),
            self.lifecycle.as_ref(),
        ) {
            Ok(guard) => guard,
            Err(error) => {
                self.mark_requires_recovery(inner);
                complete_failed_group(completions, accepted, error);
                return;
            },
        };
        // parking_lot guards do not poison on panic. Arm after the physical
        // guard so a mid-frontier panic marks recovery before the worker can
        // capture a half-mutated tip.
        let mut publication_poison =
            super::checkpoint_worker::PublicationPoison::armed(self.lifecycle.as_ref());
        let persisted = super::frontier::PersistedGroup::persist(accepted, |batch| {
            self.persist_group(inner, representations.as_deref_mut(), batch)
        });
        let published = match persisted {
            Err(failure) => Err(failure),
            Ok(group) => group.publish(|persisted| {
                for (id, location) in persisted.locations {
                    super::arena_index::publish(
                        &mut inner.index,
                        &mut inner.pending_index_locations,
                        id,
                        location,
                    );
                }
                debug_assert!(
                    live_files_mut(&mut inner.files)
                        .map_or(true, |files| files.arena_len >= previous_arena_len)
                );
                self.publish_commit_frontier(inner, persisted.arena_len, persisted.frontier)
            }),
        };
        let published = match published {
            Ok((group, commits)) => {
                match receipt::pair_publications(group, Some(commits.into_entries())) {
                    Ok(group) => Ok(group),
                    Err(entries) => Err((
                        entries,
                        DurableError::InvalidRepresentationState(
                            "publication receipt count differs from the accepted commit count",
                        ),
                    )),
                }
            },
            Err(failure) => Err(failure),
        };
        match published {
            Ok(published_group) => {
                publication_poison.disarm();
                receipt::release(
                    published_group,
                    completions,
                    (inner, retired_projections, published_commits),
                    |(inner, retired_projections, published_commits),
                     (mut prepared, publication)| {
                        let (acknowledged, retired) =
                            self.publish_durable_root(inner, &mut prepared, publication);
                        retired_projections.extend(retired);
                        if let Some((id, payload)) = prepared.commit.take()
                            && let Some(location) = inner.index.get(&id).copied()
                            && inner.pending_wal.get_object(&id).is_none()
                        {
                            published_commits.insert(
                                prepared.root.owner().clone(),
                                PublishedCommitPayload {
                                    root: acknowledged.outcome().root(),
                                    arena_generation: inner.arena_generation,
                                    location,
                                    payload,
                                },
                            );
                        }
                        (
                            (inner, retired_projections, published_commits),
                            acknowledged,
                        )
                    },
                );
            },
            Err((accepted, error)) => {
                self.mark_requires_recovery(inner);
                publication_poison.disarm();
                complete_failed_group(completions, accepted, error);
            },
        }
        drop(publication_poison);
        drop(representations);
    }

    /// Called only after the batch's authoritative durability frontier succeeds.
    fn publish_durable_root(
        &self,
        inner: &mut DurableInner<P>,
        prepared: &mut Prepared<P>,
        publication: Option<CommitPublication>,
    ) -> (
        DurableAcknowledgement,
        Option<crate::kv::RetiredKvProjection>,
    ) {
        inner.validated.extend(prepared.validated.iter().copied());
        prepared.root.acknowledge(
            &mut inner.roots_by_principal,
            prepared.objects_inserted,
            publication,
            |_, _, replacement| {
                super::root_transition::publish_checkpoint(
                    prepared.kv_checkpoint_publication.take(),
                    replacement,
                    crate::kv::KvCheckpointPublication::try_publish,
                )
            },
            |owner, replacement, _| self.published_roots.publish(owner, replacement),
        )
    }

    fn publish_commit_frontier(
        &self,
        inner: &mut DurableInner<P>,
        arena_len: u64,
        frontier: super::CommitFrontier,
    ) -> Result<BatchPublication, DurableError> {
        match frontier {
            super::CommitFrontier::Wal(commits) => {
                Self::advance_wal_arena_frontier(inner, arena_len)?;
                Ok(BatchPublication::Wal(commits))
            },
            super::CommitFrontier::Journal(receipt) => {
                super::frontier::finish_root_batch(receipt, || {
                    self.advance_index_frontier(inner, arena_len)
                })
                .map(|(positions, _)| BatchPublication::Journal(positions))
            },
        }
    }

    fn persist_group(
        &self,
        inner: &mut DurableInner<P>,
        representations: Option<&mut RepresentationStore>,
        accepted: &[AcceptedCommit<P>],
    ) -> Result<Persisted, DurableError> {
        if self.transaction_wal.is_enabled() {
            self.maybe_checkpoint_transaction_wal(inner)?;
            self.persist_group_wal(inner, accepted)
        } else {
            self.persist_group_legacy(inner, representations, accepted)
        }
    }

    fn persist_group_legacy(
        &self,
        inner: &mut DurableInner<P>,
        mut representations: Option<&mut RepresentationStore>,
        accepted: &[AcceptedCommit<P>],
    ) -> Result<Persisted, DurableError> {
        let DurableInner {
            files,
            pending_index_locations: pending_locations,
            pending_direct_objects: pending_direct,
            index,
            validated,
            ..
        } = inner;
        let files = live_files_mut(files)?;
        let append_started = Instant::now();
        let mut ids = Vec::new();
        let mut payloads = Vec::new();
        for accepted in accepted {
            for (id, payload) in &accepted.prepared.objects {
                ids.push(*id);
                payloads.push(payload.as_ref());
            }
        }
        let object_locations = append_frames(&mut files.arena, ARENA_MAGIC, &payloads)?;
        self.fail_if(FaultPoint::AfterObjectAppend)?;

        let mut commit_ids = Vec::new();
        let mut commit_payloads = Vec::new();
        for accepted in accepted {
            if let Some((id, payload)) = &accepted.prepared.commit {
                commit_ids.push(*id);
                commit_payloads.push(payload.as_ref());
            }
        }
        let commit_locations = append_frames(&mut files.arena, ARENA_MAGIC, &commit_payloads)?;
        record_group(accepted, ProjectionPhase::ArenaAppend, append_started);
        self.fail_if(FaultPoint::AfterCommitAppend)?;
        let map_started = Instant::now();
        let representation_update = if let Some(store) = representations.as_mut() {
            let appended = ids
                .iter()
                .copied()
                .zip(payloads.iter().copied())
                .zip(object_locations.iter().copied())
                .chain(
                    commit_ids
                        .iter()
                        .copied()
                        .zip(commit_payloads.iter().copied())
                        .zip(commit_locations.iter().copied()),
                )
                .map(|((id, payload), location)| (id, payload, location));
            debug_assert!(
                pending_locations
                    .iter()
                    .all(|(id, location)| index.get(id) == Some(location))
            );
            self.append_group_representations(
                &files.arena,
                store,
                PendingRepresentations::new(pending_locations, pending_direct, validated),
                accepted.iter().flat_map(|commit| {
                    commit
                        .prepared
                        .validated
                        .iter()
                        .filter_map(|id| index.get(id).map(|location| (*id, *location)))
                }),
                appended,
            )?
        } else {
            None
        };
        record_group(accepted, ProjectionPhase::PhysicalMapUpdate, map_started);
        let flush_started = Instant::now();
        files
            .arena
            .sync_data()
            .map_err(|source| io_error("flush grouped transaction object frames", source))?;
        record_group(accepted, ProjectionPhase::Flush, flush_started);
        self.fail_if(FaultPoint::AfterObjectFlush)?;
        self.fail_if(FaultPoint::AfterCommitFlush)?;
        if let (Some(store), Some(update)) = (representations.as_mut(), representation_update) {
            let map_started = Instant::now();
            store.publish_direct_update(update)?;
            record_group(accepted, ProjectionPhase::PhysicalMapUpdate, map_started);
        }
        self.fail_if(FaultPoint::BeforeRootCas)?;

        let receipt = self.publish_group_roots(files, accepted)?;
        let arena_len = files
            .arena
            .metadata()
            .map_err(|source| io_error("read grouped arena metadata", source))?
            .len();

        Ok(Persisted {
            frontier: super::CommitFrontier::Journal(receipt),
            locations: ids
                .into_iter()
                .zip(object_locations)
                .chain(commit_ids.into_iter().zip(commit_locations))
                .collect(),
            arena_len,
        })
    }

    fn publish_group_roots(
        &self,
        files: &mut DurableFiles,
        accepted: &[AcceptedCommit<P>],
    ) -> Result<super::frontier::RootBatch<crate::volume::VolumeFile>, DurableError> {
        let journals =
            super::frontier::journals(accepted, |entry| entry.prepared.root.journal().as_slice());
        let publication_started = Instant::now();
        let buffers = super::format::allocate_frame_batch(&journals)?;
        let mut journal = RootJournalBatch {
            file: &mut files.roots,
            accepted,
            publication_started,
        };
        let receipt = super::frontier::persist_root_batch(
            &mut journal,
            &journals,
            ROOT_MAGIC,
            super::format::frame_checksum,
            buffers,
            |error| match error {
                super::arena_frame::BatchError::Seek(error)
                | super::arena_frame::BatchError::Write(error) => error,
                super::arena_frame::BatchError::Overflow => DurableError::EncodingOverflow,
            },
            |payload| payload,
        )?;
        self.fail_if(FaultPoint::AfterRootCas)?;
        Ok(receipt)
    }

    fn append_group_representations<'a>(
        &self,
        arena: &File,
        representations: &mut RepresentationStore,
        pending: PendingRepresentations<'_>,
        required: impl Iterator<Item = (ObjectId, super::ArenaLocation)>,
        appended: impl Iterator<Item = (ObjectId, &'a [u8], super::ArenaLocation)>,
    ) -> Result<Option<PendingRepresentationUpdate>, DurableError> {
        let mut direct = Vec::new();
        direct
            .try_reserve(pending.locations.len())
            .map_err(|_| DurableError::EncodingOverflow)?;
        let required = required.collect::<BTreeMap<_, _>>();
        let mut seen = std::collections::BTreeSet::new();
        for (id, location) in pending
            .locations
            .iter()
            .copied()
            .chain(required.iter().map(|(id, location)| (*id, *location)))
        {
            if !seen.insert(id) || representations.contains_direct(id) {
                continue;
            }
            // Admission-created direct descriptions are reusable only after
            // the logical owning closure earned the same process-local token.
            // Otherwise reread and identify the arena frame before promotion.
            if (pending.validated.contains(&id) || required.contains_key(&id))
                && let Some(cached) = pending.direct.get(&id)
                && cached.location == location
            {
                direct.push(cached.clone());
                continue;
            }
            let (_, payload) =
                read_indexed_object_with_payload(arena, id, location, &self.identity, self.limits)?;
            direct.push(representations.describe_direct(
                id,
                canonical_record_bytes(&payload, self.identity.scheme())?,
                location,
            )?);
        }
        for (id, payload, location) in appended {
            if !seen.insert(id) {
                continue;
            }
            direct.push(representations.describe_direct(
                id,
                canonical_record_bytes(payload, self.identity.scheme())?,
                location,
            )?);
        }
        representations.append_direct_update(&direct)
    }
}

struct RootJournalBatch<'a, P: Ord> {
    file: &'a mut File,
    accepted: &'a [AcceptedCommit<P>],
    publication_started: Instant,
}

impl<P: Ord> super::frontier::JournalSink for RootJournalBatch<'_, P> {
    type Error = DurableError;
    type Container = crate::volume::VolumeFile;

    fn write_batch(&mut self, bytes: &[u8]) -> Result<(), DurableError> {
        use std::io::Write;
        self.file
            .write_all(bytes)
            .map_err(|source| io_error("append durable frame batch", source))?;
        record_group(
            self.accepted,
            ProjectionPhase::RootPublication,
            self.publication_started,
        );
        Ok(())
    }

    fn flush_batch(
        &mut self,
    ) -> Result<super::frontier::JournalFlush<Self::Container>, DurableError> {
        let started = Instant::now();
        let scope = self
            .file
            .flush_region()
            .map_err(|source| io_error("flush grouped root-journal frames", source))?;
        record_group(self.accepted, ProjectionPhase::Flush, started);
        Ok(scope)
    }
}

impl<P: Ord> super::arena_frame::BatchFile for RootJournalBatch<'_, P> {
    type Error = DurableError;

    fn seek_end(&mut self) -> Result<u64, DurableError> {
        use std::io::{Seek, SeekFrom};
        self.file
            .seek(SeekFrom::End(0))
            .map_err(|source| io_error("seek durable batch append", source))
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), DurableError> {
        super::frontier::JournalSink::write_batch(self, bytes)
    }
}

fn record_group<P: Ord>(accepted: &[AcceptedCommit<P>], phase: ProjectionPhase, started: Instant) {
    let elapsed = started.elapsed();
    for accepted in accepted {
        if let Some(observer) = accepted.observer.as_deref() {
            observer.record(phase, elapsed);
        }
    }
}

fn reserve_group_frames<P: Ord>(
    prepared: &mut Prepared<P>,
    pending: &mut BTreeMap<ObjectId, Arc<[u8]>>,
) -> Result<(), DurableError> {
    for (id, payload) in prepared.objects.iter().chain(prepared.commit.iter()) {
        if pending
            .get(id)
            .is_some_and(|existing| existing.as_ref() != payload.as_ref())
        {
            return Err(ModelError::ObjectCollision(*id).into());
        }
    }

    prepared.objects.retain(|(id, payload)| {
        if pending.contains_key(id) {
            false
        } else {
            pending.insert(*id, Arc::clone(payload));
            true
        }
    });
    if let Some((id, payload)) = prepared.commit.as_ref() {
        if pending.contains_key(id) {
            prepared.commit = None;
        } else {
            pending.insert(*id, Arc::clone(payload));
        }
    }
    prepared.objects_inserted = u64::try_from(prepared.objects.len())
        .map_err(|_| ModelError::ArithmeticOverflow)?
        .checked_add(u64::from(prepared.commit.is_some()))
        .ok_or(ModelError::ArithmeticOverflow)?;
    Ok(())
}

fn complete_unavailable_with_error<P>(batch: Vec<QueuedCommit<P>>, error: DurableError) {
    if matches!(error, DurableError::Closed) {
        for request in batch {
            request.receipt.complete(Err(DurableError::Closed));
        }
        return;
    }

    let mut first = Some(error);
    for request in batch {
        request
            .receipt
            .complete(Err(first.take().unwrap_or(DurableError::RequiresRecovery)));
    }
}

fn complete_failed_group<P: Ord>(
    completions: &mut Vec<(Arc<CommitReceipt>, CommitResult)>,
    accepted: Vec<AcceptedCommit<P>>,
    error: DurableError,
) {
    receipt::reject(accepted, completions, error, || {
        DurableError::RequiresRecovery
    });
}

#[cfg(test)]
mod retirement_tests;
