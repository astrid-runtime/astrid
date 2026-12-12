//! Host-only namespace adapter for the authoritative system audit projection.

use super::binding::{
    AUDIT_SYSTEM_NAMESPACE, after_commit, project_system_page, system_batch_item, system_key,
    system_page_bounds, system_write, translate_batch_items,
};
use astrid_storage::{
    KvBatchCondition, KvBatchMutation, KvBatchOutcome, KvEntryKey, KvMutationBatch, KvStore,
    ScopedKvStore, StorageResult,
};
use async_trait::async_trait;
use std::sync::Arc;

use crate::error::{AuditError, AuditResult};

/// Project audit namespaces into one kernel-owned system-control scope.
///
/// The runtime principal store is also used by capsule KV, so merely sharing
/// its backend is not sufficient: every audit key must be stamped into the
/// non-guest `system:control:audit` namespace. The adapter keeps the existing
/// logical namespaces as key prefixes, which makes the migration format stable
/// while ensuring principal home mounts cannot observe or mutate audit data.
pub(super) struct AuditSystemNamespace {
    scoped: ScopedKvStore,
}

impl AuditSystemNamespace {
    pub(super) fn new(store: Arc<dyn KvStore>) -> AuditResult<Self> {
        let scoped = ScopedKvStore::new(store, AUDIT_SYSTEM_NAMESPACE)
            .map_err(|error| AuditError::StorageError(error.to_string()))?;
        Ok(Self { scoped })
    }

    fn strip_namespace(namespace: &str, key: &str) -> Option<String> {
        key.strip_prefix(&system_key(namespace, ""))
            .map(ToOwned::to_owned)
    }
}

#[async_trait]
impl KvStore for AuditSystemNamespace {
    fn supports_atomic_batch(&self) -> bool {
        self.scoped.backend().supports_atomic_batch()
    }

    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        self.scoped.get(&system_key(namespace, key)).await
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        let (key, value) = system_write(namespace, key, value);
        self.scoped.set(&key, value).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.scoped.delete(&system_key(namespace, key)).await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.scoped.exists(&system_key(namespace, key)).await
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        let prefix = system_key(namespace, "");
        Ok(self
            .scoped
            .list_keys_with_prefix(&prefix)
            .await?
            .into_iter()
            .filter_map(|key| key.strip_prefix(&prefix).map(ToOwned::to_owned))
            .collect())
    }

    async fn list_keys_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<String>> {
        let full_prefix = system_key(namespace, prefix);
        Ok(self
            .scoped
            .list_keys_with_prefix(&full_prefix)
            .await?
            .into_iter()
            .filter_map(|key| Self::strip_namespace(namespace, &key))
            .filter(|key| key.starts_with(prefix))
            .collect())
    }

    async fn list_keys_with_prefix_page(
        &self,
        namespace: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> StorageResult<Vec<String>> {
        let (full_prefix, full_after) = system_page_bounds(namespace, prefix, after);
        let keys = self
            .scoped
            .backend()
            .list_keys_with_prefix_page(
                self.scoped.namespace(),
                &full_prefix,
                full_after.as_deref(),
                limit,
            )
            .await?;
        Ok(project_system_page(
            keys,
            &system_key(namespace, ""),
            &full_prefix,
        ))
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        let (key, (expected, new)) = system_write(namespace, key, (expected, new));
        self.scoped.compare_and_swap(&key, expected, new).await
    }

    async fn apply_batch(&self, batch: &KvMutationBatch) -> StorageResult<KvBatchOutcome> {
        // A logical audit batch contains the historical namespaces used by
        // the legacy adapter.  Collapse each pair into a key in the one
        // operator-only system-control scope before forwarding it to the
        // backend's atomic transaction primitive.
        let conditions = translate_batch_items(batch.conditions(), |condition| match condition {
            KvBatchCondition::ValueEquals { key, expected } => system_batch_item(
                key.namespace(),
                key.key(),
                expected,
                |scope, encoded, value| KvBatchCondition::ValueEquals {
                    key: physical_key(scope, encoded),
                    expected: value.clone(),
                },
            ),
        });
        let mutations = translate_batch_items(batch.mutations(), |mutation| match mutation {
            KvBatchMutation::Set { key, value } => system_batch_item(
                key.namespace(),
                key.key(),
                value,
                |scope, encoded, value| KvBatchMutation::Set {
                    key: physical_key(scope, encoded),
                    value: value.clone(),
                },
            ),
            KvBatchMutation::Delete { key } => {
                system_batch_item(key.namespace(), key.key(), (), |scope, encoded, ()| {
                    KvBatchMutation::Delete {
                        key: physical_key(scope, encoded),
                    }
                })
            },
        });
        after_commit(
            KvMutationBatch::new(conditions, mutations),
            |physical| async move { self.scoped.backend().apply_batch(&physical).await },
        )?
        .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        self.scoped.clear_prefix(&system_key(namespace, "")).await
    }

    async fn clear_prefix(&self, namespace: &str, prefix: &str) -> StorageResult<u64> {
        self.scoped
            .clear_prefix(&system_key(namespace, prefix))
            .await
    }

    async fn close(&self) -> StorageResult<()> {
        // The system projection shares RuntimePrincipalStore ownership. The
        // kernel closes that owner once through its primary KV handle; closing
        // this view must not race a second engine shutdown.
        Ok(())
    }
}

fn physical_key(scope: &str, key: String) -> KvEntryKey {
    KvEntryKey::new(scope, key).expect("validated audit namespace key")
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_storage::MemoryKvStore;

    #[tokio::test]
    async fn page_preserves_scoped_unicode_keys_and_exclusive_cursor() {
        let store = AuditSystemNamespace::new(Arc::new(MemoryKvStore::new())).unwrap();
        for (namespace, key) in [
            ("événements", "é/z"),
            ("événements", "é/a"),
            ("événements", "x"),
            ("événements-extra", "é/b"),
        ] {
            store.set(namespace, key, vec![1]).await.unwrap();
        }

        let first = store
            .list_keys_with_prefix_page("événements", "é/", None, 1)
            .await
            .unwrap();
        assert_eq!(first, ["é/a"]);
        let second = store
            .list_keys_with_prefix_page("événements", "é/", Some(&first[0]), 1)
            .await
            .unwrap();
        assert_eq!(second, ["é/z"]);
        assert!(
            store
                .list_keys_with_prefix_page("événements", "é/", Some(&second[0]), 1)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
