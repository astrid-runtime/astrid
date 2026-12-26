//! Async adapter for the blocking persistent-tree implementation.
//!
//! Native durable I/O and engine mutex acquisition run on Tokio's blocking
//! pool. The WASM build has no blocking executor and delegates inline to its
//! host-backed engine.

use crate::engine::{KvProjectionEngine, ReadyKvRoot};
use async_trait::async_trait;

use super::hot_cache::HotRead;
use super::hot_lookup::{PointReadPlan, plan_point};
use super::{BlockingTreeStore, Replacement, TreeKvStore, map_engine};
use crate::error::{StorageError, StorageResult};
use crate::kv::principal::KvPrincipalResolver;
use crate::kv::{
    KvBatchCondition, KvBatchMutation, KvBatchOutcome, KvConditionResult, KvEntry, KvMutationBatch,
    KvRelatedKey, KvRelatedRead, KvStore, KvWriteAdmission, composite_key, namespace_range_end,
    namespace_range_start, prefix_range_end, validate_key, validate_namespace, validate_prefix,
};

#[async_trait]
impl<P, I, R, E> KvStore for TreeKvStore<P, I, R, E>
where
    P: Clone + Ord + Send + Sync + 'static,
    I: Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
    R: KvPrincipalResolver<P> + Send + Sync + 'static,
{
    fn supports_atomic_batch(&self) -> bool {
        true
    }

    async fn close(&self) -> StorageResult<()> {
        self.reclaim_read_cache();
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking
                .engine
                .close_kv()
                .map_err(|error| map_engine(&error))
        })
        .await
    }

    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let owner = self.resolver.resolve(namespace)?;
        let composite = composite_key(namespace, key);
        let (owner, composite) = match plan_point(
            owner,
            composite,
            |owner| {
                self.engine
                    .current_kv_root_if_ready(owner)
                    .map(ReadyKvRoot::get)
            },
            |owner, root, key| match self.hot_cache.as_ref()?.get(owner, root, key) {
                HotRead::Hit(value) => Some(value),
                HotRead::Miss => None,
            },
        ) {
            PointReadPlan::Cached(value) => return Ok(value),
            PointReadPlan::Blocking(owner, composite) => (owner, composite),
        };
        let blocking = self.blocking_store();
        let cache = self.hot_cache.clone();
        run_blocking(move || {
            let read = super::hot_lookup::PointRead::load(owner, composite, |owner, key| {
                super::hot_lookup::read_captured_point(
                    owner,
                    key,
                    |owner| blocking.header(owner),
                    |header| header.root,
                    |header, key| {
                        blocking.read_at_header(header, |context, header| {
                            context.projected_get(header, key)
                        })
                    },
                )
            })?;
            Ok(read.retain(|owner, key, root, value| {
                if let Some(cache) = cache {
                    cache.insert(owner, root, key, value.as_deref());
                }
            }))
        })
        .await
    }

    async fn get_related(
        &self,
        namespace: &str,
        key: &str,
        select: KvRelatedKey,
    ) -> StorageResult<KvRelatedRead> {
        self.read_related(namespace, key, select).await
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        self.set_on_worker(namespace, key, value, || Some(()))
            .await
            .map(|_| ())
    }

    async fn set_with_admission(
        &self,
        namespace: &str,
        key: &str,
        value: Vec<u8>,
        admit: KvWriteAdmission,
    ) -> StorageResult<bool> {
        self.set_on_worker(namespace, key, value, admit).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let owner = self.resolver.resolve(namespace)?;
        let composite = composite_key(namespace, key);
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking.mutate(&owner, |context, header| {
                let previous = context.projected_get(header, &composite)?;
                let removed = previous.is_some();
                Ok((
                    removed,
                    removed
                        .then(|| Replacement::observed(composite.clone(), previous, None))
                        .into_iter()
                        .collect(),
                    removed,
                ))
            })
        })
        .await
    }

    async fn compare_and_delete(
        &self,
        namespace: &str,
        key: &str,
        expected: Vec<u8>,
    ) -> StorageResult<bool> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let owner = self.resolver.resolve(namespace)?;
        let composite = composite_key(namespace, key);
        let blocking = self.blocking_store();
        run_blocking(move || {
            // Root conflicts re-evaluate this predicate on the new projection.
            // A replacement committed after the observation must survive.
            blocking.mutate(&owner, |context, header| {
                let previous = context.projected_get(header, &composite)?;
                if previous.as_deref() != Some(expected.as_slice()) {
                    return Ok((false, Vec::new(), false));
                }
                Ok((
                    true,
                    vec![Replacement::observed(composite.clone(), previous, None)],
                    true,
                ))
            })
        })
        .await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        Ok(self.get(namespace, key).await?.is_some())
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        validate_namespace(namespace)?;
        let owner = self.resolver.resolve(namespace)?;
        let start = namespace_range_start(namespace);
        let end = namespace_range_end(namespace);
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking.read(owner, |context, header| {
                context.projected_keys_in_range(header, &start, &end, start.len())
            })
        })
        .await
    }

    async fn list_keys_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<String>> {
        validate_namespace(namespace)?;
        validate_prefix(prefix)?;
        let owner = self.resolver.resolve(namespace)?;
        let (start, end, strip) =
            super::encoding::projection_range(namespace.as_bytes(), prefix.as_bytes());
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking.read(owner, |context, header| {
                context.projected_keys_in_range(header, &start, &end, strip)
            })
        })
        .await
    }

    async fn list_entries_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<KvEntry>> {
        validate_namespace(namespace)?;
        validate_prefix(prefix)?;
        let owner = self.resolver.resolve(namespace)?;
        let (start, end, strip) =
            super::encoding::projection_range(namespace.as_bytes(), prefix.as_bytes());
        let namespace = namespace.to_owned();
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking.read(owner, |context, header| {
                context
                    .projected_entries_in_range(header, &start, &end, strip)?
                    .into_iter()
                    .map(|(key, value)| {
                        Ok(KvEntry {
                            namespace: namespace.clone(),
                            key,
                            value,
                        })
                    })
                    .collect()
            })
        })
        .await
    }

    async fn visit_entries_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
        mut visit: crate::kv::KvEntryVisitor,
    ) -> StorageResult<()> {
        validate_namespace(namespace)?;
        validate_prefix(prefix)?;
        let owner = self.resolver.resolve(namespace)?;
        let (start, end, strip) =
            super::encoding::projection_range(namespace.as_bytes(), prefix.as_bytes());
        let namespace = namespace.to_owned();
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking.read(owner, |context, header| {
                context.visit_projected_entries_in_range(
                    header,
                    &start,
                    &end,
                    strip,
                    |key, value| visit(&namespace, key, value),
                )
            })
        })
        .await
    }

    async fn visit_namespace(
        &self,
        namespace: &str,
        visit: crate::kv::KvEntryVisitor,
    ) -> StorageResult<()> {
        self.visit_entries_with_prefix(namespace, "", visit).await
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let owner = self.resolver.resolve(namespace)?;
        let composite = composite_key(namespace, key);
        let expected = expected.map(<[u8]>::to_vec);
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking.mutate(&owner, |context, header| {
                Replacement::compare_at(
                    header,
                    &composite,
                    expected.as_deref(),
                    &new,
                    |header, key| context.projected_get(header, key),
                )
            })
        })
        .await
    }

    async fn apply_batch(&self, batch: &KvMutationBatch) -> StorageResult<KvBatchOutcome> {
        let owner = resolve_batch_owner(self, batch)?;
        let blocking = self.blocking_store();
        let batch = batch.clone();
        run_blocking(move || apply_batch_blocking(&blocking, &owner, &batch)).await
    }

    async fn apply_batch_with_admission(
        &self,
        batch: &KvMutationBatch,
        admit: KvWriteAdmission,
    ) -> StorageResult<Option<KvBatchOutcome>> {
        let owner = resolve_batch_owner(self, batch)?;
        let blocking = self.blocking_store();
        let batch = batch.clone();
        run_blocking(move || {
            super::write_admission::run(admit(), (owner, batch), |(owner, batch)| {
                apply_batch_blocking(&blocking, &owner, &batch)
            })
            .transpose()
        })
        .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        validate_namespace(namespace)?;
        let owner = self.resolver.resolve(namespace)?;
        let start = namespace_range_start(namespace);
        let end = namespace_range_end(namespace);
        let blocking = self.blocking_store();
        run_blocking(move || blocking.clear_range(&owner, &start, &end)).await
    }

    async fn clear_prefix(&self, namespace: &str, prefix: &str) -> StorageResult<u64> {
        validate_namespace(namespace)?;
        validate_prefix(prefix)?;
        let owner = self.resolver.resolve(namespace)?;
        let start = composite_key(namespace, prefix);
        let end = prefix_range_end(namespace, prefix);
        let blocking = self.blocking_store();
        run_blocking(move || blocking.clear_range(&owner, &start, &end)).await
    }
}

impl<P, I, R, E> TreeKvStore<P, I, R, E>
where
    P: Clone + Ord + Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
{
    /// Read an explicitly selected owner and retain the root observed by the
    /// same point read. Startup and native mount reservations use this to
    /// select the root and value from one header.
    pub(crate) async fn read_owner_point(
        &self,
        owner: P,
        namespace: &str,
        key: &str,
    ) -> StorageResult<(Option<super::RootState>, Option<Vec<u8>>)> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let composite = composite_key(namespace, key);
        let blocking = self.blocking_store();
        run_blocking(move || {
            super::hot_lookup::read_captured_point(
                owner,
                composite.as_slice(),
                |owner| blocking.header(owner),
                |header| header.root,
                |header, key| {
                    blocking.read_at_header(header, |context, header| {
                        context.projected_get(header, key)
                    })
                },
            )
        })
        .await
    }

    async fn set_on_worker<Permit: Send + 'static>(
        &self,
        namespace: &str,
        key: &str,
        value: Vec<u8>,
        admit: impl FnOnce() -> Option<Permit> + Send + 'static,
    ) -> StorageResult<bool>
    where
        R: KvPrincipalResolver<P>,
    {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let owner = self.resolver.resolve(namespace)?;
        let composite = composite_key(namespace, key);
        let blocking = self.blocking_store();
        run_blocking(move || {
            // The native blocking task can outlive its awaiting future.
            // Acquire before entering the engine and retain through publication and retries.
            super::write_admission::run(
                admit(),
                (owner, composite, value),
                |(owner, composite, value)| {
                    blocking.mutate(&owner, |context, header| {
                        Replacement::set_at(header, &composite, &value, |header, key| {
                            context.projected_get(header, key)
                        })
                    })
                },
            )
            .transpose()
            .map(|result| result.is_some())
        })
        .await
    }

    pub(crate) async fn clear_namespace_for_owner(
        &self,
        owner: &P,
        namespace: &str,
    ) -> StorageResult<u64> {
        validate_namespace(namespace)?;
        let start = namespace_range_start(namespace);
        let end = namespace_range_end(namespace);
        let owner = owner.clone();
        let blocking = self.blocking_store();
        run_blocking(move || blocking.clear_range(&owner, &start, &end)).await
    }
}

fn resolve_batch_owner<P, I, R, E>(
    store: &TreeKvStore<P, I, R, E>,
    batch: &KvMutationBatch,
) -> StorageResult<P>
where
    P: Clone + Ord + Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
    R: KvPrincipalResolver<P>,
{
    let keys = batch
        .conditions()
        .iter()
        .map(KvBatchCondition::key)
        .chain(batch.mutations().iter().map(KvBatchMutation::key));
    let mut owner = None;
    for key in keys {
        // `KvEntryKey` validates at construction. Revalidate at the backend
        // boundary as well so every key is checked before any owner is used.
        validate_namespace(key.namespace())?;
        validate_key(key.key())?;
        let candidate = store.resolver.resolve(key.namespace())?;
        if let Some(current) = owner.as_ref()
            && &candidate != current
        {
            return Err(StorageError::InvalidKey(
                "KV mutation batch spans multiple principal owners".to_owned(),
            ));
        }
        owner = Some(candidate);
    }
    owner.ok_or_else(|| StorageError::Serialization("KV mutation batch has no keys".to_owned()))
}

fn apply_batch_blocking<P, E>(
    blocking: &BlockingTreeStore<P, E>,
    owner: &P,
    batch: &KvMutationBatch,
) -> StorageResult<KvBatchOutcome>
where
    P: Clone + Ord + Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
{
    blocking.mutate_batch(owner, |context, header| {
        let mut observed = Vec::with_capacity(batch.conditions().len());
        for condition in batch.conditions() {
            let KvBatchCondition::ValueEquals { key, expected } = condition;
            let matched = super::context::batch_condition_at(
                header,
                &key.composite(),
                expected.as_deref(),
                |header, address| context.projected_get(header, address),
            )?;
            observed.push((
                matched,
                KvConditionResult {
                    key: key.clone(),
                    matched,
                },
            ));
        }
        let (all_match, conditions) = super::context::collect_batch_conditions(observed);
        let outcome = KvBatchOutcome {
            applied: all_match,
            conditions,
        };
        if !all_match {
            return Ok((outcome, Vec::new()));
        }

        // The mutation projection rejects no-op replacements. Filter those
        // against this same header so a successful batch can legitimately
        // overwrite a value with itself or delete an already-missing key
        // without generating an unnecessary root.
        let mut mutations = Vec::with_capacity(batch.mutations().len());
        for mutation in batch.mutations() {
            let key = mutation.key().composite();
            let replacement = mutation.replacement().map(<[u8]>::to_vec);
            if let Some(change) =
                Replacement::stage_if_changed(header, key, replacement, |header, address| {
                    context.projected_get(header, address)
                })?
            {
                mutations.push(change);
            }
        }
        Ok((outcome, mutations))
    })
}

#[cfg(not(target_family = "wasm"))]
pub(super) async fn run_blocking<T, F>(operation: F) -> StorageResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> StorageResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|error| {
            StorageError::Internal(format!("durable storage worker failed: {error}"))
        })?
}

#[cfg(target_family = "wasm")]
pub(super) async fn run_blocking<T, F>(operation: F) -> StorageResult<T>
where
    F: FnOnce() -> StorageResult<T>,
{
    operation()
}
