//! Canonical key/value transitions over immutable B+-tree checkpoints.
//!
//! Point mutations append compact transition records. Background checkpointing
//! folds accumulated transitions into page-bounded B+-trees without changing
//! the logical projection.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use crate::engine::KvProjectionEngine;
use crate::storage_model::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
    ReferenceLabel, RootState,
};
use parking_lot::Mutex;

use self::context::{Replacement, TreeContext};
use self::delta::Projection;
use self::header::{TreeHeader, decode_header};
use self::hot_cache::KvHotCache;
#[cfg(all(feature = "legacy-surrealkv", not(target_family = "wasm")))]
use super::KvEntry;
#[cfg(all(feature = "legacy-surrealkv", not(target_family = "wasm")))]
use super::composite_key;
use super::principal::{KvPrincipalResolver, KvQuotaResolver};
use super::tree_error::map_engine;
use crate::error::{StorageError, StorageResult};
use crate::principal_graph::PRINCIPAL_GRAPH_VERSION;

use super::encoding;

mod adapter;
mod related_read;
mod related_selection;
mod root_capture;
#[cfg(verus_keep_ghost)]
use crate::storage_model::ReferenceKind;
mod checkpoint_branch;
mod checkpoint_branch_writer;
mod checkpoint_cache;
mod checkpoint_child;
mod checkpoint_coalesce;
mod checkpoint_descent;
mod checkpoint_entries;
mod checkpoint_fold;
mod checkpoint_header;
mod checkpoint_key_field;
mod checkpoint_leaf;
mod checkpoint_leaf_rebuild;
mod checkpoint_leaf_record;
mod checkpoint_leaf_summary;
mod checkpoint_pack;
mod checkpoint_page;
mod checkpoint_partition;
mod checkpoint_point;
mod checkpoint_progress;
mod checkpoint_range;
mod checkpoint_record;
mod checkpoint_reference;
mod checkpoint_stage;
mod checkpoint_summary;
mod checkpoint_totals;
mod checkpoint_value;
mod checkpoint_walk;
mod checkpoint_window;
mod commit_receipt;
mod commit_result;
mod composite_validation;
mod context;
mod delta;
use crate::storage_model::reference_lookup;
mod checkpoint_replay;
mod delta_batch;
mod delta_chain;
mod delta_header;
mod delta_mutation;
mod delta_recovery;
mod delta_replay;
mod delta_totals;
mod delta_writer;
mod handoff;
mod header;
mod hot_cache;
#[cfg(test)]
mod hot_cache_integration_tests;
mod hot_lookup;
mod hot_snapshot;
mod key_projection;
mod legacy_avl;
mod maintenance;
mod memo;
mod memo_admission;
mod memo_projection;
mod mutation_ack;
mod mutation_replay;
mod node;
mod overlay;
#[cfg(all(test, feature = "legacy-surrealkv"))]
mod performance_tests;
mod projection_record;
mod projection_recovery;
mod write_admission;
#[cfg(verus_keep_ghost)]
use overlay::batch as overlay_batch;
mod publication;
mod record_source;
mod replay_values;
#[cfg(all(test, not(target_family = "wasm")))]
mod retirement_tests;
mod spill_record;
mod validation;

pub(crate) use self::handoff::seed_owner_memo_if_live;
pub(crate) use self::header::validated_projection_quota;
pub use self::hot_cache::{KvReadCacheBudget, KvReadCacheCapacity, KvReadCacheConfig};
pub(crate) use self::legacy_avl::migrate_principal as migrate_legacy_avl;
pub(crate) use self::memo_admission::MemoEpoch;
pub(crate) use self::publication::{KvCheckpointPublication, RetiredKvProjection};
pub(crate) use self::validation::CertifiedValueMembership;
pub(super) use self::validation::TreeValidation;

pub(super) const FORMAT_VERSION: crate::storage_model::ObjectFormatVersion =
    PRINCIPAL_GRAPH_VERSION;
pub(super) const KV_LABEL: &[u8] = crate::storage_model::header_graph::KV;
const PARENT_LABEL: &[u8] = crate::storage_model::header_writer::PARENT;
pub(super) const ROOT_LABEL: &[u8] = projection_record::ROOT_LABEL;
pub(super) const STATE_LABEL: &[u8] = crate::storage_model::header_graph::STATE;
// Soft maintenance batch target. This is neither a quota nor a format limit.
const CHECKPOINT_MIN_DELTA_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct KvValidationCache<P: Ord> {
    epoch: std::sync::atomic::AtomicU64,
    trees: Mutex<BTreeMap<P, TreeValidation>>,
    projections: Mutex<BTreeMap<P, Projection>>,
    #[cfg(test)]
    tree_validation_invocations: std::sync::atomic::AtomicU64,
}

impl<P: Ord> Default for KvValidationCache<P> {
    fn default() -> Self {
        Self {
            epoch: std::sync::atomic::AtomicU64::new(0),
            trees: Mutex::new(BTreeMap::new()),
            projections: Mutex::new(memo_projection::empty_table()),
            #[cfg(test)]
            tree_validation_invocations: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl<P: Clone + Ord> KvValidationCache<P> {
    fn publish_if_current<E: KvProjectionEngine<P>>(
        &self,
        engine: &E,
        owner: &P,
        expected: RootState,
        projection: Projection,
        checkpoint: Option<TreeValidation>,
        epoch: MemoEpoch,
    ) {
        if !memo_projection::accepts_checkpoint(
            &projection,
            checkpoint.map(|value| (value.root(), value.certificate())),
            |left, right| left == right,
        ) {
            return;
        }
        // Order every cache publisher and check currency inside that guard.
        // Never hold it across graph validation or an authoritative commit.
        let mut projections = self.projections.lock();
        epoch.publish_if_current(
            self.memo_epoch(),
            owner,
            Some(expected),
            projection,
            |principal| engine.current_kv_root(principal),
            |principal, projection| {
                // Lock order is projections then trees. The root sampler has
                // released the engine lock before either map is changed.
                if let Some(checkpoint) = checkpoint {
                    self.trees.lock().insert(principal.clone(), checkpoint);
                }
                memo_projection::install(&mut projections, principal.clone(), projection);
            },
        );
    }
}

/// Production point-operation KV adapter over a persistent balanced tree.
pub struct TreeKvStore<P: Ord, I, R, E> {
    engine: Arc<E>,
    resolver: R,
    quota: Option<Arc<dyn KvQuotaResolver<P>>>,
    validation: Arc<KvValidationCache<P>>,
    validated_content: Arc<Mutex<BTreeMap<P, crate::content::CatalogValidation>>>,
    checkpointing: maintenance::Checkpointing<P>,
    hot_cache: Option<Arc<KvHotCache<P>>>,
    marker: PhantomData<fn() -> (P, I)>,
}

/// Retirement can only shrink a captured owner; ordinary mutations still
/// resolve the current quota policy even when they replace existing data.
#[derive(Clone, Copy)]
enum MutationQuota {
    CurrentPolicy,
    NonIncreasing,
}

struct BlockingTreeStore<P: Ord, E> {
    engine: Arc<E>,
    quota: Option<Arc<dyn KvQuotaResolver<P>>>,
    validation: Arc<KvValidationCache<P>>,
    validated_content: Arc<Mutex<BTreeMap<P, crate::content::CatalogValidation>>>,
    checkpointing: maintenance::Checkpointing<P>,
    hot_cache: Option<Arc<KvHotCache<P>>>,
}

impl<P: Ord, E> Clone for BlockingTreeStore<P, E> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            quota: self.quota.clone(),
            validation: Arc::clone(&self.validation),
            validated_content: Arc::clone(&self.validated_content),
            checkpointing: Arc::clone(&self.checkpointing),
            hot_cache: self.hot_cache.clone(),
        }
    }
}

impl<P: Ord, I, R, E> TreeKvStore<P, I, R, E> {
    /// Construct a tree adapter without logical quota policy.
    #[must_use]
    pub fn from_engine(engine: Arc<E>, resolver: R) -> Self {
        Self {
            engine,
            resolver,
            quota: None,
            validation: Arc::new(KvValidationCache::default()),
            validated_content: Arc::new(Mutex::new(BTreeMap::new())),
            checkpointing: Arc::new(Mutex::new(BTreeMap::new())),
            hot_cache: None,
            marker: PhantomData,
        }
    }

    /// Construct a tree adapter with live logical quota policy.
    #[must_use]
    pub fn from_engine_with_quota(
        engine: Arc<E>,
        resolver: R,
        quota: Arc<dyn KvQuotaResolver<P>>,
    ) -> Self {
        Self {
            engine,
            resolver,
            quota: Some(quota),
            validation: Arc::new(KvValidationCache::default()),
            validated_content: Arc::new(Mutex::new(BTreeMap::new())),
            checkpointing: Arc::new(Mutex::new(BTreeMap::new())),
            hot_cache: None,
            marker: PhantomData,
        }
    }

    pub(crate) fn from_engine_with_quota_and_content_validation(
        engine: Arc<E>,
        resolver: R,
        quota: Arc<dyn KvQuotaResolver<P>>,
        validation: Arc<KvValidationCache<P>>,
        validated_content: Arc<Mutex<BTreeMap<P, crate::content::CatalogValidation>>>,
    ) -> Self {
        Self {
            engine,
            resolver,
            quota: Some(quota),
            validation,
            validated_content,
            checkpointing: Arc::new(Mutex::new(BTreeMap::new())),
            hot_cache: None,
            marker: PhantomData,
        }
    }

    /// A view over the same engine, quotas, caches and checkpoint state.
    pub(crate) fn with_resolver<S>(&self, resolver: S) -> TreeKvStore<P, I, S, E> {
        TreeKvStore {
            engine: Arc::clone(&self.engine),
            resolver,
            quota: self.quota.clone(),
            validation: Arc::clone(&self.validation),
            validated_content: Arc::clone(&self.validated_content),
            checkpointing: Arc::clone(&self.checkpointing),
            hot_cache: self.hot_cache.clone(),
            marker: PhantomData,
        }
    }

    /// Shared owner validation memos used by KV and content projections.
    pub(crate) fn validation_cache(&self) -> &Arc<KvValidationCache<P>> {
        &self.validation
    }

    fn blocking_store(&self) -> BlockingTreeStore<P, E> {
        BlockingTreeStore {
            engine: Arc::clone(&self.engine),
            quota: self.quota.clone(),
            validation: Arc::clone(&self.validation),
            validated_content: Arc::clone(&self.validated_content),
            checkpointing: Arc::clone(&self.checkpointing),
            hot_cache: self.hot_cache.clone(),
        }
    }

    /// Enable disposable point-read acceleration under `config`.
    ///
    /// [`KvReadCacheConfig::default`] retains nothing. Supply
    /// [`KvReadCacheConfig::bounded`], [`KvReadCacheConfig::reserved_64_mib`],
    /// or [`KvReadCacheConfig::governed`] after reserving the charged bytes.
    #[must_use]
    pub fn with_read_cache(mut self, config: KvReadCacheConfig<P>) -> Self {
        self.hot_cache = Some(Arc::new(KvHotCache::new(config)));
        self
    }

    /// Drop every disposable point-read entry and reconcile its memory charge.
    pub fn reclaim_read_cache(&self)
    where
        P: Clone,
    {
        if let Some(cache) = &self.hot_cache {
            cache.clear();
        }
    }
}

impl<P: Ord, I, R, E> fmt::Debug for TreeKvStore<P, I, R, E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TreeKvStore")
            .finish_non_exhaustive()
    }
}

impl<P, E> BlockingTreeStore<P, E>
where
    P: Clone + Ord + Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
{
    fn header(&self, owner: P) -> StorageResult<TreeHeader<P>> {
        self.header_at_epoch(owner, self.validation.memo_epoch())
    }

    fn header_at_epoch(&self, owner: P, epoch: MemoEpoch) -> StorageResult<TreeHeader<P>> {
        // Pin only this operation's existing immutable projection before root
        // capture. A concurrent checkpoint may replace the shared cache while
        // this reader loads its captured commit/state. Head matching below
        // preserves that snapshot without retaining an extra owner history.
        root_capture::read(
            owner,
            |owner| memo_projection::capture(&self.validation.projections.lock(), owner),
            |owner| {
                self.engine
                    .current_kv_root(owner)
                    .map_err(|error| map_engine(&error))
            },
            TreeHeader::empty,
            |owner, root, captured_projection| {
                decode_header(
                    self.engine.as_ref(),
                    owner,
                    root,
                    self.validation.as_ref(),
                    self.validated_content.as_ref(),
                    captured_projection,
                    epoch,
                )
            },
        )
    }

    fn read<T>(
        &self,
        owner: P,
        read: impl FnOnce(&mut TreeContext<'_, P, E>, &TreeHeader<P>) -> StorageResult<T>,
    ) -> StorageResult<T> {
        root_capture::with_header(
            owner,
            |owner| self.header(owner),
            |header| self.read_at_header(header, read),
        )
    }

    fn read_at_header<T>(
        &self,
        header: &TreeHeader<P>,
        read: impl FnOnce(&mut TreeContext<'_, P, E>, &TreeHeader<P>) -> StorageResult<T>,
    ) -> StorageResult<T> {
        root_capture::with_context(
            header,
            |header| TreeContext::new(self.engine.as_ref(), &header.owner),
            |mut context, header| read(&mut context, header),
        )
    }

    fn mutate<T>(
        &self,
        owner: &P,
        mutation: impl FnMut(
            &mut TreeContext<'_, P, E>,
            &TreeHeader<P>,
        ) -> StorageResult<(T, Vec<Replacement>, bool)>,
    ) -> StorageResult<T> {
        self.mutate_with_quota(owner, MutationQuota::CurrentPolicy, mutation)
    }

    fn mutate_batch<T>(
        &self,
        owner: &P,
        mut mutation: impl FnMut(
            &mut TreeContext<'_, P, E>,
            &TreeHeader<P>,
        ) -> StorageResult<(T, Vec<Replacement>)>,
    ) -> StorageResult<T> {
        self.mutate_attempt(owner, MutationQuota::CurrentPolicy, |context, header| {
            let (result, mutations) = mutation(context, header)?;
            Ok((result, mutations, None))
        })
    }

    fn mutate_with_quota<T>(
        &self,
        owner: &P,
        quota: MutationQuota,
        mut mutation: impl FnMut(
            &mut TreeContext<'_, P, E>,
            &TreeHeader<P>,
        ) -> StorageResult<(T, Vec<Replacement>, bool)>,
    ) -> StorageResult<T> {
        self.mutate_attempt(owner, quota, |context, header| {
            let (result, mutations, changed) = mutation(context, header)?;
            Ok((result, mutations, Some(changed)))
        })
    }

    fn mutate_attempt<T>(
        &self,
        owner: &P,
        quota: MutationQuota,
        mut mutation: impl FnMut(
            &mut TreeContext<'_, P, E>,
            &TreeHeader<P>,
        ) -> StorageResult<(T, Vec<Replacement>, Option<bool>)>,
    ) -> StorageResult<T> {
        loop {
            let epoch = self.validation.memo_epoch();
            let header = self.header_at_epoch(owner.clone(), epoch)?;
            let mut context = TreeContext::new(self.engine.as_ref(), owner);
            let (result, mutations, changed) = mutation(&mut context, &header)?;
            let publish = |mutations| {
                let projection = context.apply_mutations(&header, mutations)?;
                let logical_bytes = projection.totals.logical_bytes;
                let projection_used = projection.totals.quota_bytes;
                let used = projection_used
                    .checked_add(header.other_quota_bytes)
                    .ok_or_else(|| {
                        StorageError::Internal("principal quota total overflow".to_owned())
                    })?;
                let previous_used = header
                    .quota_bytes
                    .checked_add(header.other_quota_bytes)
                    .ok_or_else(|| {
                        StorageError::Internal("principal quota total overflow".to_owned())
                    })?;
                self.validate_mutation_quota(owner, quota, used, previous_used)?;
                let tree = projection.tree;
                let validated_projection = projection.clone();
                let transaction = context.finish_projection(header, &projection)?;
                commit_result::require_owner(owner, transaction.principal())?;
                match commit_result::commit(self.engine.as_ref(), transaction) {
                    Ok(commit_result::CommitResult::Published {
                        owner: committed_owner,
                        root,
                    }) => {
                        // A delta projection keeps the checkpoint tree unchanged;
                        // its totals include the overlay and therefore must never
                        // be cached as validation for that checkpoint tree.
                        let checkpoint = if projection.depth == 0
                            && let Some(certificate) = projection
                                .boundary
                                .filter(|certificate| certificate.matches_tree(tree))
                        {
                            Some(TreeValidation::from_certificate(
                                certificate,
                                projection.totals.entries,
                                logical_bytes,
                                projection_used,
                            ))
                        } else {
                            None
                        };
                        self.validation.publish_if_current(
                            self.engine.as_ref(),
                            &committed_owner,
                            root,
                            validated_projection,
                            checkpoint,
                            epoch,
                        );
                        if should_checkpoint(&projection) {
                            self.schedule_checkpoint(owner.clone());
                        }
                        Ok(true)
                    },
                    Ok(commit_result::CommitResult::Retry) => Ok(false),
                    Err(error) => Err(map_engine(&error)),
                }
            };
            let attempt = match changed {
                Some(changed) => mutation_ack::finish(result, mutations, changed, publish),
                None => mutation_ack::finish_batch(result, mutations, publish),
            }?;
            if let Some(result) = attempt {
                return Ok(result);
            }
        }
    }

    fn validate_mutation_quota(
        &self,
        owner: &P,
        quota: MutationQuota,
        used: u64,
        previous_used: u64,
    ) -> StorageResult<()> {
        match quota {
            MutationQuota::NonIncreasing if used > previous_used => {
                return Err(StorageError::Internal(
                    "principal KV retirement would increase storage usage".to_owned(),
                ));
            },
            MutationQuota::NonIncreasing => {},
            MutationQuota::CurrentPolicy => {
                if let Some(quota) = &self.quota
                    && let Some(limit) = quota.max_logical_bytes(owner)?
                    && used > limit
                    && used > previous_used
                {
                    return Err(StorageError::quota_exceeded(used, limit));
                }
            },
        }
        Ok(())
    }

    fn clear_range(&self, owner: &P, start: &[u8], end: &[u8]) -> StorageResult<u64> {
        self.mutate(owner, |context, header| {
            let mutations = context.projected_deletions_in_range(header, start, end)?;
            let count = u64::try_from(mutations.len())
                .map_err(|_| StorageError::Internal("KV key count overflow".to_owned()))?;
            Ok((count, mutations, count != 0))
        })
    }

    fn checkpoint_once(&self, owner: P, force: bool) -> StorageResult<bool> {
        self.checkpoint_once_after(owner, force, self.validation.memo_epoch(), || Ok(()))
    }

    fn checkpoint_once_after(
        &self,
        owner: P,
        force: bool,
        epoch: MemoEpoch,
        interleave: impl FnOnce() -> StorageResult<()>,
    ) -> StorageResult<bool> {
        let base = self.header_at_epoch(owner.clone(), epoch)?;
        let base_projection = projection_from_header(&base);
        if base_projection.depth == 0 {
            return Ok(false);
        }
        if !force && !should_checkpoint(&base_projection) {
            return Ok(false);
        }
        let mut context = TreeContext::new(self.engine.as_ref(), &base.owner);
        let (tree, validation) = context.build_validated_checkpoint(&base)?;
        let checkpoint_totals = base_projection.totals;
        interleave()?;
        let current = self.header_at_epoch(owner.clone(), epoch)?;
        let current_projection = projection_from_header(&current);
        if !force && !should_checkpoint(&current_projection) {
            return Ok(false);
        }
        let Some((transaction, rebased)) = context.rebase_checkpoint(
            base.head,
            current,
            tree,
            checkpoint_totals,
            validation.certificate(),
        )?
        else {
            return Ok(false);
        };
        commit_result::require_owner(owner, transaction.principal())?;
        let transaction = transaction.with_kv_checkpoint_publication(|owner, commit| {
            KvCheckpointPublication::new(
                Arc::clone(&self.validation),
                owner.clone(),
                commit,
                rebased.clone(),
                validation,
                epoch,
            )
        });
        let target = transaction.checkpoint_target();
        match commit_result::commit(self.engine.as_ref(), transaction) {
            Ok(commit_result::CommitResult::Published {
                owner: committed_owner,
                root,
            }) => {
                let published = target.publish(root, |owner, root| {
                    commit_result::require_owner(&committed_owner, &owner)?;
                    self.validation.publish_if_current(
                        self.engine.as_ref(),
                        &committed_owner,
                        root,
                        rebased,
                        Some(validation),
                        epoch,
                    );
                    Ok(())
                });
                published.ok_or_else(|| {
                    StorageError::Internal(
                        "KV checkpoint target differs from committed root".to_owned(),
                    )
                })??;
                Ok(true)
            },
            Ok(commit_result::CommitResult::Retry) => Ok(false),
            Err(error) => Err(map_engine(&error)),
        }
    }
}

fn projection_from_header<P>(header: &TreeHeader<P>) -> Projection {
    Projection {
        head: header.head,
        tree: header.tree,
        overlay: header.overlay.clone(),
        depth: header.delta_depth,
        delta_bytes: header.delta_bytes,
        totals: crate::kv::tree::node::NodeTotals {
            entries: header.entries,
            logical_bytes: header.logical_bytes,
            quota_bytes: header.quota_bytes,
        },
        boundary: header
            .boundary
            .filter(|certificate| certificate.matches_tree(header.tree)),
    }
}

fn should_checkpoint(projection: &Projection) -> bool {
    let live_bytes = projection
        .totals
        .logical_bytes
        .max(projection.totals.quota_bytes);
    projection.delta_bytes >= CHECKPOINT_MIN_DELTA_BYTES.max(live_bytes)
}

impl<P, I, R, E> TreeKvStore<P, I, R, E>
where
    P: Clone + Ord + Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
    R: KvPrincipalResolver<P>,
{
    /// Atomically remove every visible KV entry owned by `owner`.
    ///
    /// This privileged lifecycle operation works from the authoritative tree
    /// and overlay rather than caller-supplied namespace names, so orphaned
    /// namespaces remain reclaimable after their capsule is uninstalled.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the owner's authoritative KV state cannot be
    /// read or the clearing mutation cannot be committed.
    pub fn clear_owner(&self, owner: &P) -> StorageResult<u64> {
        // The immutable owner has already been captured by identity retirement.
        // Its live alias/profile may be gone or reused. This privileged path
        // validates and commits only a non-increasing projection, never grants
        // growth authority, and preserves every non-KV component.
        let removed = self.blocking_store().mutate_with_quota(
            owner,
            MutationQuota::NonIncreasing,
            |context, header| {
                let mut entries = BTreeMap::<Vec<u8>, Option<Vec<u8>>>::new();
                context.visit_entries(header.tree, |composite, value| {
                    entries.insert(composite.to_vec(), Some(value.to_vec()));
                    Ok(())
                })?;
                for (key, value) in header.overlay.all() {
                    entries.insert(key, value);
                }
                let mutations = entries
                    .into_iter()
                    .filter_map(|(key, value)| {
                        value.map(|value| Replacement::observed(key, Some(value), None))
                    })
                    .collect::<Vec<_>>();
                let count = u64::try_from(mutations.len()).unwrap_or(u64::MAX);
                Ok((count, mutations, count != 0))
            },
        )?;
        if let Some(cache) = &self.hot_cache {
            cache.remove_owner(owner);
        }
        self.blocking_store().forget_owner_projection_state(owner);
        Ok(removed)
    }

    #[cfg(all(feature = "legacy-surrealkv", not(target_family = "wasm")))]
    pub(crate) fn import_entries_for_migration(
        &self,
        owner: &P,
        entries: &[KvEntry],
    ) -> StorageResult<()> {
        self.blocking_store().mutate(owner, |_context, _header| {
            let mutations = entries
                .iter()
                .map(|entry| {
                    Replacement::new(
                        composite_key(&entry.namespace, &entry.key),
                        Some(entry.value.clone()),
                    )
                })
                .collect();
            Ok(((), mutations, !entries.is_empty()))
        })
    }

    #[cfg(all(feature = "legacy-surrealkv", not(target_family = "wasm")))]
    pub(crate) fn visit_entries_for_migration(
        &self,
        owner: &P,
        mut visit: impl FnMut(&str, &str, &[u8]) -> StorageResult<()>,
    ) -> StorageResult<()> {
        let blocking = self.blocking_store();
        let header = blocking.header(owner.clone())?;
        let mut context = TreeContext::new(blocking.engine.as_ref(), owner);
        let mut entries = BTreeMap::<Vec<u8>, Option<Vec<u8>>>::new();
        context.visit_entries(header.tree, |composite, value| {
            entries.insert(composite.to_vec(), Some(value.to_vec()));
            Ok(())
        })?;
        for (key, value) in header.overlay.all() {
            entries.insert(key, value);
        }
        for (composite, value) in entries {
            let Some(value) = value else {
                continue;
            };
            let separator = composite
                .iter()
                .position(|byte| *byte == 0)
                .ok_or_else(|| {
                    StorageError::Serialization(
                        "persistent KV key has no namespace separator".to_owned(),
                    )
                })?;
            let namespace = std::str::from_utf8(&composite[..separator])
                .map_err(|error| StorageError::Serialization(error.to_string()))?;
            let key = std::str::from_utf8(&composite[separator.saturating_add(1)..])
                .map_err(|error| StorageError::Serialization(error.to_string()))?;
            visit(namespace, key, &value)?;
        }
        Ok(())
    }
}

impl<P, I, R, E> TreeKvStore<P, I, R, E>
where
    P: Clone + Ord + Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
    R: KvPrincipalResolver<P>,
{
    #[cfg(test)]
    pub(super) fn height_for_test(&self, owner: P) -> StorageResult<u32> {
        let blocking = self.blocking_store();
        let header = blocking.header(owner)?;
        TreeContext::new(blocking.engine.as_ref(), &header.owner).height(header.tree)
    }

    #[cfg(test)]
    pub(crate) fn delta_depth_for_test(&self, owner: P) -> StorageResult<u64> {
        self.blocking_store()
            .header(owner)
            .map(|header| header.delta_depth)
    }

    #[cfg(test)]
    pub(crate) fn cached_checkpoint_for_test(
        &self,
        owner: &P,
    ) -> (
        Option<crate::storage_model::ObjectId>,
        Option<crate::storage_model::ObjectId>,
    ) {
        let head = self
            .validation
            .projections
            .lock()
            .get(owner)
            .and_then(|entry| entry.head);
        let tree = self
            .validation
            .trees
            .lock()
            .get(owner)
            .and_then(|entry| entry.root());
        (head, tree)
    }

    #[cfg(test)]
    pub(crate) fn checkpoint_for_test(&self, owner: P) -> StorageResult<bool> {
        self.blocking_store().checkpoint_once(owner, true)
    }

    /// Collapse existing deltas before an explicitly requested physical GC.
    /// Call on a blocking worker. A competing root publication may win; in that
    /// case GC retains that root's closure rather than retrying without bound.
    pub(crate) fn checkpoint_before_compaction(&self, owner: P) -> StorageResult<bool> {
        self.blocking_store().checkpoint_once(owner, true)
    }

    #[cfg(test)]
    pub(super) fn checkpoint_after_mutation_for_test(
        &self,
        owner: P,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> StorageResult<bool> {
        let blocking = self.blocking_store();
        let interleaved = blocking.clone();
        let mutation_owner = owner.clone();
        blocking.checkpoint_once_after(owner, true, blocking.validation.memo_epoch(), move || {
            interleaved.mutate(&mutation_owner, |context, header| {
                let previous = context.projected_get(header, &key)?;
                if previous.as_deref() == Some(value.as_slice()) {
                    return Ok(((), Vec::new(), false));
                }
                Ok((
                    (),
                    vec![Replacement::observed(
                        key.clone(),
                        previous,
                        Some(value.clone()),
                    )],
                    true,
                ))
            })
        })
    }

    #[cfg(test)]
    pub(super) fn seed_sorted_for_test(
        &self,
        owner: P,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> StorageResult<()> {
        let blocking = self.blocking_store();
        let header = blocking.header(owner)?;
        if header.tree.is_some() {
            return Err(StorageError::Internal(
                "KV benchmark seed requires an empty principal".to_owned(),
            ));
        }
        let principal = header.owner.clone();
        let mut context = TreeContext::new(blocking.engine.as_ref(), &principal);
        let tree = context.build_sorted(entries)?;
        let transaction = context.finish(header, tree)?;
        blocking
            .engine
            .commit_kv_root(transaction)
            .map(|_| ())
            .map_err(|error| map_engine(&error))
    }
}
