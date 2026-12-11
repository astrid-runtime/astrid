//! Raw key-value store trait and implementations.
//!
//! The [`KvStore`] trait provides byte-level `get`/`set`/`delete` operations
//! with namespaced keys. Implementations:
//!
//! - **In-memory** (always available): For tests and ephemeral data
//! - **Persistent tree** (always available): Content-addressed per-owner state
//! - **`SurrealKV`** (behind `legacy-surrealkv`): Migration reader and
//!   differential-test oracle only
//!
//! # Namespacing
//!
//! All operations are scoped to a namespace. WASM guests receive a namespace
//! like `{principal}:capsule:{id}` and cannot access keys outside its
//! host-stamped scope. The runtime uses `system:*` namespaces for kernel state.
//!
//! # Ergonomic Access
//!
//! Use [`ScopedKvStore`] to pre-bind a namespace. This is the primary API
//! for WASM guests — they receive a scoped store and never handle namespaces
//! directly. It also provides typed [`get_json`](ScopedKvStore::get_json) /
//! [`set_json`](ScopedKvStore::set_json) convenience methods.

use async_trait::async_trait;

use crate::error::{StorageError, StorageResult};

mod batch;
#[cfg(test)]
mod batch_tests;
#[cfg(test)]
mod conditional_conflict_tests;
#[cfg(test)]
mod conditional_delete_tests;
#[cfg(test)]
mod identity_delete_bench;
mod memory;
#[cfg(test)]
mod prefix_read_tests;
#[cfg(test)]
mod prefix_scan_bench;
#[cfg(test)]
mod prefix_visit_compat_tests;
#[cfg(test)]
mod prefix_visit_tests;
mod principal;
mod scoped;
#[cfg(feature = "legacy-surrealkv")]
mod surreal;
mod tree;
mod tree_error;
#[cfg(test)]
mod tree_tests;

pub use batch::{
    KvBatchCondition, KvBatchMutation, KvBatchOutcome, KvConditionResult, KvEntryKey,
    KvMutationBatch, MAX_KV_BATCH_OPERATIONS, MAX_KV_BATCH_PAYLOAD_BYTES,
};
pub use memory::MemoryKvStore;
pub use principal::{KvPrincipalResolver, KvQuotaResolver, PrincipalKvStore};
pub use scoped::ScopedKvStore;
#[cfg(feature = "legacy-surrealkv")]
pub use surreal::SurrealKvStore;
pub(crate) use tree::{
    CertifiedValueMembership, KvCheckpointPublication, KvValidationCache, MemoEpoch,
    RetiredKvProjection, migrate_legacy_avl, seed_owner_memo_if_live, validated_projection_quota,
};
pub use tree::{KvReadCacheBudget, KvReadCacheCapacity, KvReadCacheConfig, TreeKvStore};

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Validate that a namespace is safe for use as a key prefix.
///
/// Namespaces must be non-empty and must not contain the null byte
/// (used internally as the namespace/key separator).
pub(super) fn validate_namespace(namespace: &str) -> StorageResult<()> {
    if namespace.is_empty() {
        return Err(StorageError::InvalidKey(
            "namespace must not be empty".into(),
        ));
    }
    if namespace.contains('\0') {
        return Err(StorageError::InvalidKey(
            "namespace must not contain null bytes".into(),
        ));
    }
    Ok(())
}

/// Validate that a prefix is safe for range operations.
///
/// Prefixes may be empty (clears all keys) but must not contain the null byte.
pub(super) fn validate_prefix(prefix: &str) -> StorageResult<()> {
    if prefix.contains('\0') {
        return Err(StorageError::InvalidKey(
            "prefix must not contain null bytes".into(),
        ));
    }
    Ok(())
}

/// Validate that a key is safe for storage.
///
/// Keys must be non-empty and must not contain the null byte.
pub(super) fn validate_key(key: &str) -> StorageResult<()> {
    if key.is_empty() {
        return Err(StorageError::InvalidKey("key must not be empty".into()));
    }
    if key.contains('\0') {
        return Err(StorageError::InvalidKey(
            "key must not contain null bytes".into(),
        ));
    }
    Ok(())
}

mod encoding;

/// Build the composite key `"{namespace}\0{key}"` as bytes.
pub(super) fn composite_key(namespace: &str, key: &str) -> Vec<u8> {
    encoding::composite(namespace.as_bytes(), key.as_bytes())
}

/// Build the start of the namespace range (inclusive): `"{namespace}\0"`.
pub(super) fn namespace_range_start(namespace: &str) -> Vec<u8> {
    encoding::composite(namespace.as_bytes(), &[])
}

/// Build the end of the namespace range (exclusive): `"{namespace}\x01"`.
///
/// Since `\0` is the separator, any key in the namespace has the form
/// `"{namespace}\0{key}"`. The byte `\x01` immediately follows `\0`,
/// so the range `["{namespace}\0", "{namespace}\x01")` captures exactly
/// all keys in the namespace.
pub(super) fn namespace_range_end(namespace: &str) -> Vec<u8> {
    encoding::prefix_end(namespace.as_bytes(), &[])
}

/// Build the exclusive upper bound for a prefix range scan within a namespace.
///
/// For prefix "foo" in namespace "ns", this returns the key just after all
/// keys starting with "ns\0foo". Works by incrementing the last byte of
/// the prefix. An empty prefix increments the namespace separator instead.
pub(super) fn prefix_range_end(namespace: &str, prefix: &str) -> Vec<u8> {
    encoding::prefix_end(namespace.as_bytes(), prefix.as_bytes())
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A key-value entry with its namespace and key.
#[derive(Debug, Clone)]
pub struct KvEntry {
    /// The namespace this entry belongs to.
    pub namespace: String,
    /// The key within the namespace.
    pub key: String,
    /// The raw value bytes.
    pub value: Vec<u8>,
}

/// A synchronous visitor borrowing one namespaced key/value at a time.
///
/// Borrows end when the callback returns. Visitors may see a partial range if
/// they or the backend return an error; completion requires every visit to
/// finish. Callbacks must not await or retain the supplied borrows.
pub type KvEntryVisitor = Box<dyn FnMut(&str, &str, &[u8]) -> StorageResult<()> + Send>;

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Admission to a single KV write, evaluated by the effect worker.
/// The returned lifetime must stay owned by that worker through completion.
pub type KvWriteAdmission = Box<dyn FnOnce() -> Option<Box<dyn Send>> + Send>;

/// Select a second key from the first row of a same-namespace snapshot.
pub type KvRelatedKey = Box<dyn FnOnce(&[u8]) -> StorageResult<String> + Send>;

/// Outcome of a related read from a native snapshot.
pub enum KvRelatedRead {
    /// This backend uses the compatibility point-read API.
    Unsupported,
    /// The first or second row was absent at the sampled root.
    Missing,
    /// The exact selected key and its value at the sampled root.
    Found(KvEntry),
}

/// Raw key-value store trait.
///
/// Provides namespaced byte-level storage. All operations are scoped
/// to a namespace for isolation.
#[async_trait]
pub trait KvStore: Send + Sync {
    /// Get a value by namespace and key.
    ///
    /// Returns `None` if the key does not exist.
    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>>;

    /// Read a row, select a related key, and read its value at the same root.
    ///
    /// Backends without snapshot support return `Unsupported` without invoking
    /// the selector. The selector runs once when the first row exists.
    async fn get_related(
        &self,
        _namespace: &str,
        _key: &str,
        _select: KvRelatedKey,
    ) -> StorageResult<KvRelatedRead> {
        Ok(KvRelatedRead::Unsupported)
    }

    /// Set a value for a namespace and key.
    ///
    /// Overwrites any existing value.
    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()>;

    /// Set a value only if the effect worker can acquire and retain admission.
    ///
    /// Returns false if admission is denied or the backend does not support it.
    async fn set_with_admission(
        &self,
        _namespace: &str,
        _key: &str,
        _value: Vec<u8>,
        _admit: KvWriteAdmission,
    ) -> StorageResult<bool> {
        Ok(false)
    }

    /// Delete a key from a namespace.
    ///
    /// Returns `true` if the key existed and was deleted.
    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool>;

    /// Check if a key exists in a namespace.
    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool>;

    /// List all keys in a namespace.
    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>>;

    /// List keys matching a prefix within a namespace.
    ///
    /// Default implementation filters `list_keys` output. Backends
    /// should override with a native range scan when available.
    async fn list_keys_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<String>> {
        let all = self.list_keys(namespace).await?;
        Ok(all.into_iter().filter(|k| k.starts_with(prefix)).collect())
    }

    /// Read matching keys and values within a namespace.
    ///
    /// Range backends override this to read one captured projection rather
    /// than dispatching a separate storage operation for every returned key.
    /// The compatibility implementation has the same consistency as separate
    /// key listing and reads; it does not promise a transactional snapshot.
    async fn list_entries_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<KvEntry>> {
        let mut entries = Vec::new();
        for key in self.list_keys_with_prefix(namespace, prefix).await? {
            if let Some(value) = self.get(namespace, &key).await? {
                entries.push(KvEntry {
                    namespace: namespace.to_owned(),
                    key,
                    value,
                });
            }
        }
        Ok(entries)
    }

    /// Visit matching entries without requiring a collected result.
    ///
    /// Order is unspecified. Native range backends visit one captured
    /// projection without retaining all raw entries. The compatibility path
    /// uses the existing entry-list operation to preserve specialized
    /// implementations' snapshot behavior; it may still materialize that list.
    /// Errors stop traversal and propagate; callback effects are not rolled back.
    async fn visit_entries_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
        mut visit: KvEntryVisitor,
    ) -> StorageResult<()> {
        for entry in self.list_entries_with_prefix(namespace, prefix).await? {
            visit(&entry.namespace, &entry.key, &entry.value)?;
        }
        Ok(())
    }

    /// Visit all entries in one namespace. Native range stores override this
    /// to deliver keys and values from one captured projection.
    ///
    /// The compatibility implementation performs separate reads and fails if
    /// an enumerated row disappears. Its caller must arrange write exclusion
    /// if it requires a single snapshot.
    async fn visit_namespace(
        &self,
        namespace: &str,
        mut visit: KvEntryVisitor,
    ) -> StorageResult<()> {
        for key in self.list_keys(namespace).await? {
            let value = self.get(namespace, &key).await?.ok_or_else(|| {
                StorageError::NotFound(format!("KV row {key:?} disappeared during traversal"))
            })?;
            visit(namespace, &key, &value)?;
        }
        Ok(())
    }

    /// List at most `limit` keys after an exclusive lexical cursor.
    ///
    /// Durable range backends override this to avoid materializing an entire
    /// namespace. The default preserves compatibility for small/in-memory
    /// implementations.
    async fn list_keys_with_prefix_page(
        &self,
        namespace: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> StorageResult<Vec<String>> {
        let mut keys = self.list_keys_with_prefix(namespace, prefix).await?;
        keys.sort_unstable();
        Ok(keys
            .into_iter()
            .filter(|key| after.is_none_or(|cursor| key.as_str() > cursor))
            .take(limit)
            .collect())
    }

    /// Atomically replace `key` with `new` iff its current value
    /// matches `expected`.
    ///
    /// Semantics:
    /// - Returns `Ok(true)` if the swap happened (current matched
    ///   `expected` and `new` is now stored).
    /// - Returns `Ok(false)` if the swap was skipped because current
    ///   did not match `expected` (or — for transactional backends —
    ///   a concurrent commit invalidated the comparison).
    /// - Returns `Err(...)` only for I/O / validation failures, not
    ///   for the normal "compare failed" case.
    ///
    /// `expected = None` means "the key must currently be missing"
    /// (the typical insert-if-absent CAS).
    ///
    /// Backends must guarantee atomicity across concurrent capsules.
    /// The kernel does not retry on its own — capsules implementing
    /// optimistic-concurrency loops re-issue the call themselves.
    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool>;

    /// Delete an existing key only if its value still equals `expected`.
    ///
    /// Comparison and removal must be atomic against every mutation through
    /// this backend, including unconditional writes. Missing or changed values
    /// return `Ok(false)`. Ownership of the observed bytes avoids copying them
    /// into a blocking backend task.
    ///
    /// The compatibility implementation uses the existing bounded atomic-batch
    /// contract. Backends without that capability fail closed; an independent
    /// read followed by unconditional deletion is not a valid implementation.
    /// Native implementations support their full admitted value range directly.
    async fn compare_and_delete(
        &self,
        namespace: &str,
        key: &str,
        expected: Vec<u8>,
    ) -> StorageResult<bool> {
        let key = KvEntryKey::new(namespace, key)?;
        let batch = KvMutationBatch::new(
            [KvBatchCondition::ValueEquals {
                key: key.clone(),
                expected: Some(expected),
            }],
            [KvBatchMutation::Delete { key }],
        )?;
        Ok(self.apply_batch(&batch).await?.applied)
    }

    /// Atomically evaluate all conditions and apply all mutations in one
    /// backend transaction.
    ///
    /// Backends that cannot provide an atomic transaction return an
    /// unsupported-operation error. A condition mismatch is a successful
    /// operation with `applied == false`; it does not partially apply any
    /// mutation.
    async fn apply_batch(&self, _batch: &KvMutationBatch) -> StorageResult<KvBatchOutcome> {
        Err(StorageError::Internal(
            "atomic conditional batches are unsupported by this KV backend".to_owned(),
        ))
    }

    /// Run an atomic batch only when its effect worker owns an admission permit.
    ///
    /// `None` denotes denied admission or an unsupported backend. A condition
    /// mismatch is a separate outcome from a batch that was never admitted.
    async fn apply_batch_with_admission(
        &self,
        _batch: &KvMutationBatch,
        _admit: KvWriteAdmission,
    ) -> StorageResult<Option<KvBatchOutcome>> {
        Ok(None)
    }

    /// Whether this backend implements [`Self::apply_batch`] atomically.
    ///
    /// Legacy adapters retain the default `false`; callers can choose a
    /// correctness-preserving CAS fallback without parsing error strings.
    fn supports_atomic_batch(&self) -> bool {
        false
    }

    /// Delete all keys in a namespace.
    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64>;

    /// Delete all keys matching a prefix within a namespace.
    ///
    /// Returns the number of keys that matched the prefix.
    ///
    /// Default implementation lists then deletes one-by-one (non-atomic).
    /// On error, some keys may already have been deleted. Backends should
    /// override with an atomic implementation.
    async fn clear_prefix(&self, namespace: &str, prefix: &str) -> StorageResult<u64> {
        validate_prefix(prefix)?;
        let keys = self.list_keys_with_prefix(namespace, prefix).await?;
        let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
        for key in &keys {
            self.delete(namespace, key).await?;
        }
        Ok(count)
    }

    /// Flush and close the store. Default is a no-op for backends
    /// with nothing to flush.
    async fn close(&self) -> StorageResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests for validators (impl-level tests live with their submodules)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_namespace_rejects_empty() {
        assert!(validate_namespace("").is_err());
    }

    #[test]
    fn test_validate_namespace_rejects_null_byte() {
        assert!(validate_namespace("ns\0bad").is_err());
    }

    #[test]
    fn test_validate_key_rejects_empty() {
        assert!(validate_key("").is_err());
    }

    #[test]
    fn test_validate_key_rejects_null_byte() {
        assert!(validate_key("k\0bad").is_err());
    }
}
