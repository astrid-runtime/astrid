//! Audit log - main interface for audit logging.
//!
//! Provides a high-level API for recording and verifying audit entries.

use crate::entry::{AuditAction, AuditEntry, AuditOutcome, AuthorizationProof};
use crate::error::{AuditError, AuditResult};
use crate::storage::{AuditStorage, KvAuditStorage};
use astrid_capabilities::AuditEntryId;
use astrid_core::SessionId;
use astrid_crypto::{ContentHash, KeyPair};
use astrid_storage::KvStore;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Supplies media-native free capacity for destructive legacy audit imports.
///
/// The provider is deliberately narrower than the generic KV API: migration
/// must account for the verified source bytes while the native source remains
/// present, but ordinary audit operation does not need a capacity oracle. A
/// provider that cannot observe the selected medium returns `Ok(None)`; a
/// non-empty legacy source then fails closed before the destination is
/// mutated.
pub trait AuditCapacityProvider: Send + Sync {
    /// Return currently available bytes on the destination medium.
    ///
    /// # Errors
    ///
    /// Returns a provider or media-capacity error.
    fn available_bytes(&self) -> AuditResult<Option<u64>>;
}
use tracing::debug;
#[path = "log_types.rs"]
mod types;
pub use types::{AuditGlobalStats, ChainIssue, ChainVerificationResult};
#[path = "prune.rs"]
mod prune;
pub use prune::{AuditPruneReceipt, AuditRetentionPolicy};
#[path = "log/anchor.rs"]
mod anchor;
pub use anchor::{AuditAnchorMarkResult, AuditAnchorWatermark, AuditChainAnchorStatus};
#[path = "log/append_batch.rs"]
mod append_batch;
#[path = "log/archive.rs"]
mod archive;
mod principal_uid;

/// Durable UID attribution for an audit append.
pub type PrincipalAttribution = principal_uid::UidAttribution<astrid_core::PrincipalUid>;

/// A principal-stamped entry carried by the asynchronous audit writer.
#[derive(Clone)]
pub struct PrincipalAuditEntry {
    /// Kernel session whose audit chain contains the entry.
    pub session: SessionId,
    /// Alias carried by the entry and used to locate the physical chain.
    pub principal: astrid_core::PrincipalId,
    /// The UID to preserve, or an instruction to resolve the alias once.
    pub attribution: PrincipalAttribution,
    /// The exact audited action.
    pub action: AuditAction,
    /// Authorization attached to the action.
    pub authorization: AuthorizationProof,
    /// The observed outcome.
    pub outcome: AuditOutcome,
}
pub use archive::{AuditArchiveWriter, AuditArchiver};
#[path = "log/heads_export.rs"]
mod heads_export;
pub use heads_export::{AuditChainHead, AuditChainPruneState};
#[path = "log/import_legacy.rs"]
mod import_legacy;
#[path = "migration.rs"]
mod migration;
#[path = "log/prune_oldest.rs"]
mod prune_oldest_impl;
#[path = "log/retention_guard.rs"]
mod retention_guard;
#[cfg(not(target_family = "wasm"))]
#[path = "log/retire_legacy.rs"]
mod retire_legacy;
#[path = "log/v2.rs"]
mod v2;
#[path = "log/verify_chain.rs"]
mod verify_chain_impl;
#[path = "log/verify_legacy_chain.rs"]
mod verify_legacy_chain_impl;
use migration::{
    LegacyAuditReceipt, digest_legacy_source, estimated_migration_bytes,
    validate_legacy_source_path,
};
use v2::{EntryRequest, V2Position, V2Signer};
pub use v2::{EntryV2Config, PrincipalUidResolver};
#[cfg(test)]
#[path = "builder.rs"]
mod builder;
#[path = "log_debug.rs"]
mod log_debug;
#[cfg(test)]
pub(crate) use builder::AuditBuilder;

/// Durable head CAS attempts per append/batch. Unbounded retry re-signed
/// entries forever when metadata.head and `audit:chain_heads` disagreed,
/// pinning CPU and ballooning RSS.
pub(super) const MAX_HEAD_CAS_ATTEMPTS: u32 = 8;

/// Result of importing a legacy principal-home audit database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyAuditImportReport {
    /// Number of source entries admitted into the system projection.
    pub source_entries: u64,
    /// Number of entries newly written during this call.
    pub imported_entries: u64,
    /// Whether this call installed the durable migration receipt.
    pub marker_installed: bool,
    /// Content digest bound by the receipt.
    pub source_digest: String,
}
/// Bounded O(1) accounting for the active segment of one audit chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditChainStats {
    /// Monotonic segment number. A sealed segment increments this on append.
    pub segment: u64,
    /// Whether the active segment has been explicitly sealed.
    pub sealed: bool,
    /// Number of entries represented by the chain metadata.
    pub count: u64,
    /// Canonical serialized bytes represented by the chain metadata.
    pub bytes: u64,
    /// Entries in the current segment.
    pub segment_count: u64,
    /// Bytes in the current segment.
    pub segment_bytes: u64,
    /// Durable chain head, if the chain has entries.
    pub head: Option<AuditEntryId>,
    /// Content hash of [`head`](Self::head), or zero for an empty chain.
    pub head_hash: ContentHash,
}
/// Key for the per-chain head cache: (session, optional principal).
/// System entries use `(session_id, None)`; principal entries use
/// `(session_id, Some(principal))`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ChainKey {
    session_id: SessionId,
    principal: Option<astrid_core::PrincipalId>,
}

#[derive(Clone, Debug)]
struct HeadState {
    id: AuditEntryId,
    hash: ContentHash,
    v2: Option<V2Position>,
}

impl HeadState {
    fn of(entry: &AuditEntry) -> Self {
        Self {
            id: entry.id.clone(),
            hash: entry.content_hash(),
            v2: V2Position::of(entry),
        }
    }
}

/// The durable head a new entry is signed against: its id (the storage CAS
/// expectation), its hash and its v2 chain position.
type ResolvedHead = (Option<AuditEntryId>, ContentHash, Option<V2Position>);

type ChainHead = Arc<Mutex<Option<HeadState>>>;
/// Automatic cap enforcement retains the active segment; the selected oldest
/// descriptor supplies the exact sealed-prefix boundary.
const DEFAULT_AUTO_RETENTION_ENTRIES: usize = 1;

/// Audit log for recording and verifying security events.
pub struct AuditLog {
    /// Storage backend.
    storage: Box<dyn AuditStorage>,
    /// Runtime signing key.
    ///
    /// Held behind an [`Arc`] so the single runtime key can also be shared
    /// onto the [`Kernel`](../../astrid_kernel/struct.Kernel.html) (issue
    /// #929) without loading the key from disk twice — the audit log and the
    /// kernel's admin token-mint path sign with the exact same key bytes.
    runtime_key: Arc<KeyPair>,
    /// Per-(session, principal) append locks and cached chain heads.
    ///
    /// Each principal maintains its own independent chain within a session.
    /// System entries (no principal) use `(session_id, None)`.
    ///
    /// The outer mutex protects map lookup/insertion only; per-chain mutexes
    /// serialize durable appends without blocking unrelated principals.
    chain_heads: std::sync::Mutex<std::collections::HashMap<ChainKey, ChainHead>>,
    /// Serializes grouped append attempts so one bounded commit can sign a
    /// complete batch against one authoritative snapshot.
    append_coordinator: Arc<Mutex<()>>,
    /// Optional media-capacity oracle used only by legacy migration.
    migration_capacity: Option<Arc<dyn AuditCapacityProvider>>,
    /// Original KV handle so cutover can freshly reopen the destination.
    destination_kv: Option<Arc<dyn KvStore>>,
    /// Operator retention controls: required anchoring and the archiver.
    retention: retention_guard::RetentionControls,
    /// Format-v2 signer; `None` while the log writes format v1.
    entry_v2: std::sync::RwLock<Option<Arc<V2Signer>>>,
    /// Serializes key-registry changes (enable, rotate).
    registry_lock: Mutex<()>,
}
impl AuditLog {
    fn from_parts(
        storage: Box<dyn AuditStorage>,
        runtime_key: Arc<KeyPair>,
        migration_capacity: Option<Arc<dyn AuditCapacityProvider>>,
        destination_kv: Option<Arc<dyn KvStore>>,
    ) -> Self {
        Self {
            storage,
            runtime_key,
            chain_heads: std::sync::Mutex::new(std::collections::HashMap::new()),
            append_coordinator: Arc::new(Mutex::new(())),
            migration_capacity,
            destination_kv,
            entry_v2: std::sync::RwLock::new(None),
            registry_lock: Mutex::new(()),
            retention: retention_guard::RetentionControls::default(),
        }
    }

    /// Open a legacy native audit source for migration only.
    ///
    /// The key is stored behind an [`Arc`]: callers may pass an owned
    /// [`KeyPair`] (converted via `Arc::from`) or an existing `Arc<KeyPair>`.
    /// Passing the kernel's already-`Arc`-wrapped runtime key lets the audit
    /// log and the kernel's admin token-mint path (issue #929) sign with the
    /// exact same key without a second load from disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails to open at the given path.
    #[cfg(test)]
    pub(crate) fn open_legacy_source(
        path: impl AsRef<Path>,
        runtime_key: impl Into<Arc<KeyPair>>,
    ) -> AuditResult<Self> {
        let storage = KvAuditStorage::open_legacy_source_writable(path)?;
        Ok(Self::from_parts(
            Box::new(storage),
            runtime_key.into(),
            None,
            None,
        ))
    }

    /// Open an audit log over the kernel-owned system storage projection.
    ///
    /// Unlike the test-only legacy-source opener, this constructor accepts no
    /// native path.
    /// The backend stamps every logical audit namespace into
    /// `system:control:audit`,
    /// which is inaccessible to principal home mounts.
    ///
    /// # Errors
    ///
    /// Returns an error when the system projection cannot be constructed.
    pub fn open_with_kv_store(
        store: Arc<dyn KvStore>,
        runtime_key: impl Into<Arc<KeyPair>>,
    ) -> AuditResult<Self> {
        Self::open_with_kv_store_and_capacity(store, runtime_key, None)
    }

    /// Open an audit log over kernel-owned system storage with a migration
    /// capacity oracle.
    ///
    /// The oracle is consulted only when a non-empty native legacy audit
    /// source is imported. Supplying no oracle preserves normal operation for
    /// fresh stores, but such a store refuses a non-empty migration because
    /// it cannot prove that the destination fits before writing reconstructed
    /// history.
    ///
    /// # Errors
    ///
    /// Returns an error when the system projection cannot be constructed.
    pub fn open_with_kv_store_and_capacity(
        store: Arc<dyn KvStore>,
        runtime_key: impl Into<Arc<KeyPair>>,
        migration_capacity: Option<Arc<dyn AuditCapacityProvider>>,
    ) -> AuditResult<Self> {
        let destination_kv = Arc::clone(&store);
        let storage = KvAuditStorage::from_kv_store(store)?;
        Ok(Self::from_parts(
            Box::new(storage),
            runtime_key.into(),
            migration_capacity,
            Some(destination_kv),
        ))
    }

    pub(crate) fn storage(&self) -> &dyn AuditStorage {
        self.storage.as_ref()
    }

    /// Create an in-memory audit log (for testing).
    ///
    /// Accepts an owned [`KeyPair`] or an `Arc<KeyPair>`; the native path
    /// opener remains test-only and is not part of the production API.
    #[must_use]
    pub fn in_memory(runtime_key: impl Into<Arc<KeyPair>>) -> Self {
        Self::from_parts(
            Box::new(KvAuditStorage::in_memory()),
            runtime_key.into(),
            None,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_capacity_oracle(
        mut self,
        migration_capacity: Arc<dyn AuditCapacityProvider>,
    ) -> Self {
        self.migration_capacity = Some(migration_capacity);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_storage(
        storage: Box<dyn AuditStorage>,
        runtime_key: impl Into<Arc<KeyPair>>,
    ) -> Self {
        Self::from_parts(storage, runtime_key.into(), None, None)
    }

    /// Blind-move a legacy `SurrealKV` audit directory into native [`AuditLog`].
    ///
    /// Cutover hashes canonical stored entry bytes, bulk-writes them into the
    /// destination, reconstructs the destination, and fail-closes unless the
    /// payload digests match. Historical signatures and chains are not
    /// recertified. Optional recertify is a derived observer job after layout 2.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot be read, destination capacity is
    /// unproven, the native reconstruction digest differs, or the destination
    /// cannot be flushed and reread.
    pub async fn import_legacy_audit(
        &self,
        legacy_path: impl AsRef<Path>,
        destination_identity: &str,
    ) -> AuditResult<LegacyAuditImportReport> {
        self.import_legacy_audit_impl(legacy_path, destination_identity)
            .await
    }

    /// Re-hash canonical source payload bytes without changing the source.
    ///
    /// This proves the digest only during this call. A retiring caller must use
    /// `with_verified_legacy_source` to retain writer exclusion through
    /// retirement rather than introduce a check-then-act gap.
    ///
    /// # Errors
    ///
    /// Returns an error when the source is redirected, unreadable, or changed.
    pub async fn verify_legacy_source_digest(
        &self,
        legacy_path: impl AsRef<Path>,
        destination_identity: &str,
        expected_digest: &str,
    ) -> AuditResult<()> {
        #[cfg(not(target_family = "wasm"))]
        {
            self.with_verified_legacy_source(
                legacy_path,
                destination_identity,
                expected_digest,
                async |_| Ok(()),
            )
            .await
        }
        #[cfg(target_family = "wasm")]
        {
            let _ = (legacy_path, destination_identity, expected_digest);
            Err(AuditError::StorageError(
                "legacy audit disk verification requires a native filesystem".to_owned(),
            ))
        }
    }

    /// Verify a legacy MOVE digest and run retirement under the same source fence.
    ///
    /// A locked database retains its original shared LOCK until the operation
    /// and its independently owned retirement work return. An empty source has
    /// no lock: the operation must use atomic empty-directory removal, never
    /// recursive deletion. Historical
    /// signatures and chains are not recertified by this byte-preservation proof.
    ///
    /// # Errors
    ///
    /// Returns an error on source redirection, digest mismatch, operation failure,
    /// or inability to close the private reader and clean its workspace.
    #[cfg(not(target_family = "wasm"))]
    pub async fn with_verified_legacy_source<T>(
        &self,
        legacy_path: impl AsRef<Path>,
        destination_identity: &str,
        expected_digest: &str,
        operation: impl AsyncFnOnce(astrid_storage::LegacySource) -> AuditResult<T>,
    ) -> AuditResult<T> {
        let legacy_path = legacy_path.as_ref();
        if !validate_legacy_source_path(legacy_path)? {
            return Err(AuditError::StorageError(
                "legacy audit source disappeared before retirement".to_owned(),
            ));
        }
        astrid_storage::with_legacy_kv_snapshot(legacy_path, async |store, owner| {
            let source = KvAuditStorage::from_frozen_store(store);
            let receipt = digest_legacy_source(&source, destination_identity).await?;
            if receipt.source_digest != expected_digest {
                return Err(AuditError::StorageError(
                    "legacy audit source changed before retirement".to_owned(),
                ));
            }
            operation(owner).await
        })
        .await
        .map_err(|error| AuditError::StorageError(error.to_string()))?
    }

    fn ensure_migration_capacity(&self, source: &LegacyAuditReceipt) -> AuditResult<()> {
        if source.source_entries == 0 {
            return Ok(());
        }
        let required = estimated_migration_bytes(source.source_bytes, source.source_entries)
            .ok_or_else(|| {
                AuditError::StorageError(
                    "legacy audit migration size estimate overflowed; refusing import".to_owned(),
                )
            })?;
        let Some(provider) = self.migration_capacity.as_ref() else {
            return Err(AuditError::StorageError(
                "legacy audit migration capacity is unobservable; refusing non-empty import"
                    .to_owned(),
            ));
        };
        let available = provider.available_bytes()?.ok_or_else(|| {
            AuditError::StorageError(
                "legacy audit migration capacity is unobservable; refusing non-empty import"
                    .to_owned(),
            )
        })?;
        if available < required {
            return Err(AuditError::StorageError(format!(
                "insufficient destination capacity for legacy audit migration: need {required} bytes, have {available} bytes"
            )));
        }
        Ok(())
    }

    /// Append a new audit entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry cannot be stored or the chain head cannot be updated.
    pub async fn append(
        &self,
        session_id: SessionId,
        action: AuditAction,
        authorization: AuthorizationProof,
        outcome: AuditOutcome,
    ) -> AuditResult<AuditEntryId> {
        self.append_inner(EntryRequest {
            session_id,
            principal: None,
            principal_uid: None,
            actor: None,
            action,
            authorization,
            outcome,
        })
        .await
    }

    /// Append a new audit entry tagged with the acting principal.
    ///
    /// Use this when the action was performed on behalf of a specific
    /// user (e.g., cross-principal KV write, tool execution). The
    /// principal is included in the cryptographic signing data.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry cannot be stored or the chain head cannot be updated.
    pub async fn append_with_principal(
        &self,
        session_id: SessionId,
        principal: astrid_core::PrincipalId,
        action: AuditAction,
        authorization: AuthorizationProof,
        outcome: AuditOutcome,
    ) -> AuditResult<AuditEntryId> {
        self.append_principal(session_id, principal, None, action, authorization, outcome)
            .await
    }

    /// Append using the principal UID captured at the operation's admission.
    ///
    /// Format v2 signs the supplied UID even if the alias now resolves to a
    /// different UID. Format v1 retains its existing alias-only encoding.
    ///
    /// # Errors
    /// Returns an error if the entry or chain head cannot be stored.
    pub async fn append_with_captured_principal(
        &self,
        session_id: SessionId,
        principal: astrid_core::PrincipalId,
        uid: astrid_core::PrincipalUid,
        action: AuditAction,
        authorization: AuthorizationProof,
        outcome: AuditOutcome,
    ) -> AuditResult<AuditEntryId> {
        self.append_principal(
            session_id,
            principal,
            Some(uid),
            action,
            authorization,
            outcome,
        )
        .await
    }

    async fn append_principal(
        &self,
        session_id: SessionId,
        principal: astrid_core::PrincipalId,
        captured: Option<astrid_core::PrincipalUid>,
        action: AuditAction,
        authorization: AuthorizationProof,
        outcome: AuditOutcome,
    ) -> AuditResult<AuditEntryId> {
        let principal_uid =
            principal_uid::select(captured, || self.capture_principal_uid(Some(&principal)));
        self.append_inner(EntryRequest {
            session_id,
            principal_uid,
            principal: Some(principal),
            actor: None,
            action,
            authorization,
            outcome,
        })
        .await
    }

    /// Append a new audit entry recording the capsule that performed it.
    ///
    /// Format v2 signs the actor (capsule id and module hash); format v1 has
    /// no actor field and records the entry without it. `principal` is `None`
    /// for the system chain.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry cannot be stored or the chain head cannot be updated.
    pub async fn append_with_actor(
        &self,
        session_id: SessionId,
        principal: Option<astrid_core::PrincipalId>,
        actor: crate::entry_v2::AuditActor,
        action: AuditAction,
        authorization: AuthorizationProof,
        outcome: AuditOutcome,
    ) -> AuditResult<AuditEntryId> {
        self.append_inner(EntryRequest {
            session_id,
            principal_uid: self.capture_principal_uid(principal.as_ref()),
            principal,
            actor: Some(actor),
            action,
            authorization,
            outcome,
        })
        .await
    }

    /// Append a bounded group of principal-stamped entries in queue order.
    ///
    /// This is the narrow ingestion hook used by the kernel host-audit sink.
    /// The default implementation preserves correctness on every backend by
    /// appending each signed successor through the normal per-chain CAS; a
    /// backend with a native multi-key commit may override the storage seam in
    /// a later release without changing callers or chain semantics.
    pub async fn append_batch_with_principal(
        &self,
        entries: Vec<(
            SessionId,
            astrid_core::PrincipalId,
            AuditAction,
            AuthorizationProof,
            AuditOutcome,
        )>,
    ) -> Vec<AuditResult<AuditEntryId>> {
        self.append_batch_with_principal_impl(entries.into_iter().map(
            |(session, principal, action, authorization, outcome)| PrincipalAuditEntry {
                session,
                principal,
                attribution: PrincipalAttribution::Resolve,
                action,
                authorization,
                outcome,
            },
        ))
        .await
    }

    /// Append a batch while preserving any attribution pinned by its producer.
    pub async fn append_batch_with_attribution(
        &self,
        entries: Vec<PrincipalAuditEntry>,
    ) -> Vec<AuditResult<AuditEntryId>> {
        self.append_batch_with_principal_impl(entries.into_iter())
            .await
    }

    /// Seal the current durable segment for one session/principal chain.
    ///
    /// The next append starts a new segment and links to this segment's head;
    /// no signed history is deleted. Calling this method repeatedly is
    /// idempotent.
    ///
    /// # Errors
    ///
    /// Returns an error if the chain metadata cannot be sealed durably.
    pub async fn seal_chain(
        &self,
        session_id: &SessionId,
        principal: Option<&astrid_core::PrincipalId>,
    ) -> AuditResult<()> {
        self.storage.seal_chain(session_id, principal).await
    }

    /// Read O(1) segment/head accounting for one chain.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata projection cannot be read.
    pub async fn chain_stats(
        &self,
        session_id: &SessionId,
        principal: Option<&astrid_core::PrincipalId>,
    ) -> AuditResult<Option<AuditChainStats>> {
        Ok(self
            .storage
            .chain_metadata(session_id, principal)
            .await?
            .map(|metadata| AuditChainStats {
                segment: metadata.segment,
                sealed: metadata.sealed,
                count: metadata.count,
                bytes: metadata.bytes,
                segment_count: metadata.segment_count,
                segment_bytes: metadata.segment_bytes,
                head: metadata.head,
                head_hash: metadata.head_hash,
            }))
    }

    /// Read O(1) system-wide audit totals, cap, and degraded state.
    ///
    /// # Errors
    ///
    /// Returns an error if the system accounting projection cannot be read.
    pub async fn global_stats(&self) -> AuditResult<AuditGlobalStats> {
        let metadata = self.storage.global_metadata().await?;
        Ok(AuditGlobalStats {
            total_count: metadata.total_count,
            total_bytes: metadata.total_bytes,
            sealed_segments: metadata.sealed_segments,
            segments: metadata.segments,
            eligible_segments: metadata.eligible_segments,
            cap_entries: metadata.cap_entries,
            cap_bytes: metadata.cap_bytes,
            degraded: metadata.degraded,
            last_error: metadata.last_error,
            retention_hold: metadata.retention_hold,
        })
    }

    /// Set operator-selected global retention caps for the system audit
    /// projection.
    ///
    /// # Errors
    ///
    /// Returns an error when either cap is zero or the projection CAS loses a
    /// concurrent update.
    pub async fn set_global_retention_caps(
        &self,
        max_entries: u64,
        max_bytes: u64,
    ) -> AuditResult<()> {
        self.storage.set_global_caps(max_entries, max_bytes).await
    }

    /// Prune one oldest sealed chain.
    ///
    /// # Errors
    /// Returns an error if the archive plan cannot be committed.
    pub async fn prune_oldest(
        &self,
        policy: AuditRetentionPolicy,
    ) -> AuditResult<Option<AuditPruneReceipt>> {
        self.prune_oldest_impl(policy).await
    }

    /// Prune a verified prefix while retaining a bounded suffix and writing a
    /// signed archive anchor before deleting any entry records.
    ///
    /// # Errors
    ///
    /// Returns an error when the retention policy or signed archive plan is
    /// invalid or cannot be committed.
    pub async fn prune_chain(
        &self,
        session_id: &SessionId,
        principal: Option<&astrid_core::PrincipalId>,
        policy: AuditRetentionPolicy,
    ) -> AuditResult<AuditPruneReceipt> {
        prune::prune_chain(self, session_id, principal, policy).await
    }

    /// Shared implementation for `append` and `append_with_principal`.
    ///
    /// # Locking contract
    ///
    /// The entire append critical section — resolving this chain's current head,
    /// creating and signing the entry against that head, persisting it, and then
    /// advancing the cached head — runs while holding that chain's mutex.
    /// This serializes appends to the same `(session, principal)` chain so
    /// that `previous_hash` and the head move together atomically.
    ///
    /// Without this, two concurrent appends to the same chain both read the same
    /// parent hash before either stores, then sign two entries that claim the
    /// same predecessor — FORKING the signed chain. `verify_chain` then reports
    /// `valid = false` (`BrokenLink` / duplicate genesis) under nothing more than
    /// normal concurrent host-call load.
    ///
    /// Signing happens inside the per-chain lock. That serialization is
    /// intentional: a hash chain is inherently ordered. Independent chains use
    /// independent locks and may persist concurrently.
    async fn append_inner(&self, request: EntryRequest) -> AuditResult<AuditEntryId> {
        let chain_key = ChainKey {
            session_id: request.session_id.clone(),
            principal: request.principal.clone(),
        };

        // Hold the lock across read-prev-hash -> create+sign -> store ->
        // head update so the whole append is atomic per chain (see the locking
        // contract above).
        let chain_head = {
            let mut heads = self
                .chain_heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                heads
                    .entry(chain_key.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(None))),
            )
        };
        let mut head = chain_head.lock().await;

        // Resolve the parent hash from the head cache we already hold (falling
        // back to storage), NOT via a fresh lock — re-locking would reopen the
        // fork window between the read and the head advance below.
        let mut cas_attempts = 0_u32;
        loop {
            cas_attempts = cas_attempts.saturating_add(1);
            if cas_attempts > MAX_HEAD_CAS_ATTEMPTS {
                return Err(AuditError::StorageError(format!(
                    "audit head CAS exhausted after {MAX_HEAD_CAS_ATTEMPTS} attempts"
                )));
            }
            let (expected_head, previous_hash, previous_v2) =
                self.previous_hash_locked(&chain_key, head.as_ref()).await?;

            // Create and sign the entry in the log's current format.
            let entry = self.sign_entry(request.clone(), previous_hash, previous_v2)?;
            let entry_id = entry.id.clone();
            let head_state = HeadState::of(&entry);

            debug!(
                entry_id = %entry_id,
                action = %entry.action.description(),
                "Appending audit entry"
            );

            // The storage future may be cancelled after its durable commit point but
            // before it reports success. Invalidate the cache before awaiting so an
            // error or cancellation leaves `None` behind and the next append recovers
            // the authoritative committed head from storage. Only a reported success
            // installs the new fast-path hash.
            *head = None;
            let append_results = match self
                .storage
                .append_batch_if_heads(&[(&entry, expected_head.as_ref())])
                .await
            {
                Ok(results) => results,
                Err(AuditError::RetentionCapReached) => {
                    *head = None;
                    if self.relieve_retention_cap().await? {
                        continue;
                    }
                    return Err(AuditError::StorageError(
                        "audit retention cap reached with no eligible sealed segment".to_owned(),
                    ));
                },
                Err(error) if self.can_resign(&error, [&entry]) => continue,
                Err(error) => return Err(error),
            };
            if append_results.first().copied().unwrap_or(false) {
                *head = Some(head_state);
                return Ok(entry_id);
            }
            // Another durable writer advanced this chain between the cache miss
            // and the backend CAS. Re-read its head and sign a fresh successor.
        }
    }

    /// Resolve a chain's parent hash from the caller-held head cache, falling
    /// back to storage, then to genesis (`ContentHash::zero()`).
    ///
    /// `head` MUST belong to the per-chain mutex the caller holds. This method
    /// deliberately does not lock: resolving the parent and advancing the head
    /// must stay inside the same critical section.
    async fn previous_hash_locked(
        &self,
        chain_key: &ChainKey,
        head: Option<&HeadState>,
    ) -> AuditResult<ResolvedHead> {
        // Check the in-memory head cache first.
        if let Some(state) = head {
            return Ok((Some(state.id.clone()), state.hash, state.v2));
        }

        // Fall back to storage (first append after a restart / cache miss).
        if let Some(head_id) = self
            .storage
            .get_chain_head(&chain_key.session_id, chain_key.principal.as_ref())
            .await?
            && let Some(entry) = self.storage.get(&head_id).await?
        {
            return Ok((Some(head_id), entry.content_hash(), V2Position::of(&entry)));
        }

        // Genesis - no previous entry for this chain.
        Ok((None, ContentHash::zero(), None))
    }

    /// Get an entry by ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails to retrieve the entry.
    pub async fn get(&self, id: &AuditEntryId) -> AuditResult<Option<AuditEntry>> {
        self.storage.get(id).await
    }

    /// Get all entries for a session.
    ///
    /// Entries are returned in durable insertion order, including across a
    /// legacy-index migration.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails to retrieve entries.
    pub async fn get_session_entries(
        &self,
        session_id: &SessionId,
    ) -> AuditResult<Vec<AuditEntry>> {
        self.storage.get_session_entries(session_id).await
    }

    /// Verify the integrity of all audit chains in a session.
    ///
    /// Each principal (and the system chain) is verified independently.
    /// A session with entries from principals "alice" and "bob" plus system
    /// entries will verify three independent chains.
    ///
    /// # Errors
    ///
    /// Returns an error if entries cannot be retrieved from storage.
    pub async fn verify_chain(
        &self,
        session_id: &SessionId,
    ) -> AuditResult<ChainVerificationResult> {
        self.verify_chain_impl(session_id).await
    }

    /// Verify the integrity of a single principal's chain within a session.
    ///
    /// Pass `None` to verify the system chain (entries without a principal).
    ///
    /// # Errors
    ///
    /// Returns an error if entries cannot be retrieved from storage.
    pub async fn verify_principal_chain(
        &self,
        session_id: &SessionId,
        principal: Option<&astrid_core::PrincipalId>,
    ) -> AuditResult<ChainVerificationResult> {
        self.verify_principal_chain_impl(session_id, principal)
            .await
    }

    /// Get entries for a specific principal within a session.
    ///
    /// Pass `None` to get system entries (no principal).
    ///
    /// # Errors
    ///
    /// Returns an error if entries cannot be retrieved from storage.
    pub async fn get_principal_entries(
        &self,
        session_id: &SessionId,
        principal: Option<&astrid_core::PrincipalId>,
    ) -> AuditResult<Vec<AuditEntry>> {
        let all = self.storage.get_session_entries(session_id).await?;
        Ok(all
            .into_iter()
            .filter(|e| e.principal.as_ref() == principal)
            .collect())
    }

    /// Verify the entire audit log (all sessions).
    ///
    /// # Errors
    ///
    /// Returns an error if sessions cannot be listed or verified.
    pub async fn verify_all(&self) -> AuditResult<Vec<(SessionId, ChainVerificationResult)>> {
        let sessions = self.storage.list_sessions().await?;
        let mut results = Vec::new();

        for session_id in sessions {
            let result = self.verify_chain(&session_id).await?;
            results.push((session_id, result));
        }

        Ok(results)
    }

    /// Count total entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails.
    pub async fn count(&self) -> AuditResult<usize> {
        self.storage.count().await
    }

    /// Count entries for a session.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails.
    pub async fn count_session(&self, session_id: &SessionId) -> AuditResult<usize> {
        self.storage.count_session(session_id).await
    }

    /// List all sessions.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails.
    pub async fn list_sessions(&self) -> AuditResult<Vec<SessionId>> {
        self.storage.list_sessions().await
    }

    /// Flush pending writes.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails to flush.
    pub async fn flush(&self) -> AuditResult<()> {
        self.storage.flush().await
    }

    /// Flush and close the audit log, releasing the underlying storage lock.
    ///
    /// The kernel calls this on graceful shutdown so the persistent surrealkv
    /// `LOCK` is released on exit rather than only on process death — otherwise
    /// a wedged/terminating daemon holds the audit lock until `SIGKILL`, and a
    /// restart races the still-held lock. Callable through the kernel's shared
    /// `Arc<AuditLog>`: the storage backend closes through its own
    /// `Arc<dyn KvStore>`, so no exclusive ownership (`&mut self`) is required.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails to close.
    pub async fn close(&self) -> AuditResult<()> {
        self.storage.close().await
    }

    /// Get the runtime public key.
    #[must_use]
    pub fn runtime_public_key(&self) -> astrid_crypto::PublicKey {
        self.runtime_key.export_public_key()
    }
}
#[cfg(test)]
#[path = "batch_tests.rs"]
mod batch_tests;
#[cfg(test)]
#[path = "log/legacy_test_directory.rs"]
mod legacy_test_directory;
#[cfg(all(test, not(target_family = "wasm")))]
#[path = "migration_source_tests.rs"]
mod migration_source_tests;

#[cfg(test)]
#[path = "migration_capacity_tests.rs"]
mod migration_capacity_tests;
#[cfg(test)]
#[path = "prune_tests.rs"]
mod prune_tests;
#[cfg(test)]
#[path = "log_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "log/v2_tests.rs"]
mod v2_tests;
