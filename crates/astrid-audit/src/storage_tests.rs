use super::*;
use crate::entry::{AuditAction, AuditOutcome, AuthorizationProof};
use astrid_crypto::{ContentHash, KeyPair};
use astrid_storage::{StorageError, StorageResult};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct FailOneMutationStore {
    inner: MemoryKvStore,
    fail_at: usize,
    mutations: AtomicUsize,
    block_commit: bool,
    commit_entered: tokio::sync::Notify,
}

#[derive(Clone, Copy, Debug)]
enum AppendFailureStage {
    /// Intent durable, session counter still at its old value.
    Sequence,
    /// The entry, session index, chain head, and commit marker are durable;
    /// the metadata stage is rejected before it can apply.
    EntryHead,
    /// Chain metadata is durable, then the append reports a fault before the
    /// segment/global stages.
    Metadata,
    /// The sealed-segment descriptor is durable, then the append reports a
    /// fault before global accounting.
    Segment,
    /// Global accounting is durable, but the caller observes a post-commit
    /// error (the crash/cancellation boundary).
    Global,
    /// The pending HTTP index cannot be cleared for a rebuild.
    PendingIndexClear,
    /// A pending receipt is written, then rebuilding observes a failure.
    PendingIndexRow,
}

struct FailAfterAppendStageStore {
    inner: Arc<dyn KvStore>,
    stage: AppendFailureStage,
    fired: AtomicBool,
}

impl FailAfterAppendStageStore {
    fn should_fire(&self) -> bool {
        self.fired
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn injected(stage: AppendFailureStage) -> StorageError {
        StorageError::Internal(format!("injected single-append failure after {stage:?}"))
    }
}

#[async_trait]
impl KvStore for FailAfterAppendStageStore {
    fn supports_atomic_batch(&self) -> bool {
        false
    }

    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        self.inner.get(namespace, key).await
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        self.inner.set(namespace, key, value).await?;
        let fail_after = match self.stage {
            AppendFailureStage::Segment => namespace == NS_SEGMENT_INDEX,
            AppendFailureStage::PendingIndexRow => namespace == http_pending::NS_HTTP_PENDING,
            _ => false,
        };
        if fail_after && self.should_fire() {
            return Err(Self::injected(self.stage));
        }
        Ok(())
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.delete(namespace, key).await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.exists(namespace, key).await
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        self.inner.list_keys(namespace).await
    }

    async fn list_keys_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<String>> {
        self.inner.list_keys_with_prefix(namespace, prefix).await
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        // Reject before the metadata write for the entry/head fault: all
        // earlier entry/head mutations have already completed.
        if matches!(self.stage, AppendFailureStage::Sequence)
            && namespace == NS_SESSION_SEQUENCE
            && self.should_fire()
        {
            return Err(Self::injected(self.stage));
        }
        if matches!(self.stage, AppendFailureStage::EntryHead)
            && namespace == NS_CHAIN_METADATA
            && self.should_fire()
        {
            return Err(Self::injected(self.stage));
        }

        let swapped = self
            .inner
            .compare_and_swap(namespace, key, expected, new)
            .await?;
        if !swapped {
            return Ok(false);
        }

        let fail_after = match self.stage {
            AppendFailureStage::Metadata => namespace == NS_CHAIN_METADATA,
            AppendFailureStage::Global => namespace == NS_GLOBAL_METADATA && key == "current",
            AppendFailureStage::Sequence
            | AppendFailureStage::EntryHead
            | AppendFailureStage::Segment
            | AppendFailureStage::PendingIndexClear
            | AppendFailureStage::PendingIndexRow => false,
        };
        if fail_after && self.should_fire() {
            return Err(Self::injected(self.stage));
        }
        Ok(true)
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        if matches!(self.stage, AppendFailureStage::PendingIndexClear)
            && namespace == http_pending::NS_HTTP_PENDING
            && self.should_fire()
        {
            return Err(Self::injected(self.stage));
        }
        self.inner.clear_namespace(namespace).await
    }
}

impl FailOneMutationStore {
    fn new(fail_at: usize) -> Self {
        Self {
            inner: MemoryKvStore::new(),
            fail_at,
            mutations: AtomicUsize::new(0),
            block_commit: false,
            commit_entered: tokio::sync::Notify::new(),
        }
    }

    fn blocking_commit() -> Self {
        Self {
            inner: MemoryKvStore::new(),
            fail_at: usize::MAX,
            mutations: AtomicUsize::new(0),
            block_commit: true,
            commit_entered: tokio::sync::Notify::new(),
        }
    }

    fn fail_now(&self) -> StorageResult<()> {
        let mutation = self
            .mutations
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        if mutation == self.fail_at {
            Err(StorageError::Internal(format!(
                "injected mutation failure {mutation}"
            )))
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl KvStore for FailOneMutationStore {
    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        self.inner.get(namespace, key).await
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        if self.block_commit && namespace == NS_SESSION_ENTRIES {
            self.commit_entered.notify_one();
            std::future::pending::<()>().await;
        }
        self.fail_now()?;
        self.inner.set(namespace, key, value).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.delete(namespace, key).await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.exists(namespace, key).await
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        self.inner.list_keys(namespace).await
    }

    async fn list_keys_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<String>> {
        self.inner.list_keys_with_prefix(namespace, prefix).await
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        self.fail_now()?;
        self.inner
            .compare_and_swap(namespace, key, expected, new)
            .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        self.inner.clear_namespace(namespace).await
    }
}

fn test_keypair() -> KeyPair {
    KeyPair::generate()
}

#[tokio::test]
async fn test_store_and_retrieve() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let session_id = SessionId::new();

    let entry = AuditEntry::create(
        session_id.clone(),
        AuditAction::SessionStarted {
            user_id: keypair.key_id(),
            platform: "cli".to_string(),
        },
        AuthorizationProof::System {
            reason: "test".to_string(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &keypair,
    );

    let entry_id = entry.id.clone();

    storage.store(&entry).await.unwrap();

    let retrieved = storage.get(&entry_id).await.unwrap().unwrap();
    assert_eq!(retrieved.id, entry_id);
}

#[tokio::test]
async fn test_session_index() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let session_id = SessionId::new();

    // Create multiple entries
    let mut prev_hash = ContentHash::zero();
    for i in 0..3 {
        let entry = AuditEntry::create(
            session_id.clone(),
            AuditAction::McpToolCall {
                server: "test".to_string(),
                tool: format!("tool_{i}"),
                args_hash: ContentHash::zero(),
            },
            AuthorizationProof::NotRequired {
                reason: "test".to_string(),
            },
            AuditOutcome::success(),
            prev_hash,
            &keypair,
        );
        prev_hash = entry.content_hash();
        storage.store(&entry).await.unwrap();
    }

    let entries = storage.get_session_entries(&session_id).await.unwrap();
    assert_eq!(entries.len(), 3);
}

#[tokio::test]
async fn failed_precommit_writes_remain_invisible_and_reopen_cleanly() {
    // The append protocol has three mutations: direct lookup entry, CAS
    // sequence reservation, then the self-contained commit record.
    for fail_at in 1..=3 {
        let raw = Arc::new(FailOneMutationStore::new(fail_at));
        let store: Arc<dyn KvStore> = raw;
        let storage = KvAuditStorage {
            store: Arc::clone(&store),
        };
        let keypair = KeyPair::generate();
        let session_id = SessionId::new();
        let failed = AuditEntry::create(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "failure injection".into(),
            },
            AuditOutcome::success(),
            ContentHash::zero(),
            &keypair,
        );
        assert!(storage.store(&failed).await.is_err());
        assert_eq!(storage.count_session(&session_id).await.unwrap(), 0);
        assert!(storage.list_sessions().await.unwrap().is_empty());
        assert!(
            storage
                .get_chain_head(&session_id, None)
                .await
                .unwrap()
                .is_none()
        );

        // A fresh storage/log view over the same durable bytes must ignore
        // any orphan lookup entry or sequence gap and start one valid chain.
        let reopened =
            crate::AuditLog::with_test_storage(Box::new(KvAuditStorage { store }), keypair);
        reopened
            .append(
                session_id.clone(),
                AuditAction::ConfigReloaded,
                AuthorizationProof::System {
                    reason: "reopen".into(),
                },
                AuditOutcome::success(),
            )
            .await
            .unwrap();
        assert_eq!(reopened.count().await.unwrap(), 1);
        assert_eq!(reopened.count_session(&session_id).await.unwrap(), 1);
        assert_eq!(
            reopened.list_sessions().await.unwrap(),
            vec![session_id.clone()]
        );
        assert!(reopened.verify_chain(&session_id).await.unwrap().valid);
    }
}

#[path = "storage_tests/session_sequence.rs"]
mod session_sequence;

impl dyn AuditStorage {
    // Chain-verification tests inject damaged bytes beneath the append API.
    pub(crate) async fn overwrite_entry_for_test(&self, entry: &AuditEntry) {
        self.as_kv_audit_storage()
            .unwrap()
            .store
            .set(
                NS_ENTRIES,
                &entry.id.0.to_string(),
                serde_json::to_vec(entry).unwrap(),
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn cancelled_before_commit_remains_invisible_and_reopens_cleanly() {
    let raw = Arc::new(FailOneMutationStore::blocking_commit());
    let store: Arc<dyn KvStore> = raw.clone();
    let storage = Arc::new(KvAuditStorage {
        store: Arc::clone(&store),
    });
    let keypair = KeyPair::generate();
    let session_id = SessionId::new();
    let entry = AuditEntry::create(
        session_id.clone(),
        AuditAction::ConfigReloaded,
        AuthorizationProof::System {
            reason: "cancel injection".into(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &keypair,
    );
    let task = {
        let storage = Arc::clone(&storage);
        tokio::spawn(async move { storage.store(&entry).await })
    };
    raw.commit_entered.notified().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(storage.count_session(&session_id).await.unwrap(), 0);
    assert!(storage.list_sessions().await.unwrap().is_empty());

    // Reopen through a non-blocking view of the same bytes. The wrapper's
    // inner store cannot be extracted, so copy only durable raw records to
    // model a process restart after cancellation.
    let reopened_store = Arc::new(MemoryKvStore::new());
    for namespace in [NS_ENTRIES, NS_SESSION_SEQUENCE, NS_SESSION_ENTRIES] {
        for key in raw.inner.list_keys(namespace).await.unwrap() {
            let value = raw.inner.get(namespace, &key).await.unwrap().unwrap();
            reopened_store.set(namespace, &key, value).await.unwrap();
        }
    }
    let reopened = crate::AuditLog::with_test_storage(
        Box::new(KvAuditStorage {
            store: reopened_store,
        }),
        keypair,
    );
    reopened
        .append(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "after cancellation".into(),
            },
            AuditOutcome::success(),
        )
        .await
        .unwrap();
    assert_eq!(reopened.count_session(&session_id).await.unwrap(), 1);
    assert!(reopened.verify_chain(&session_id).await.unwrap().valid);
}

#[expect(
    clippy::too_many_lines,
    reason = "the restart matrix keeps each durable stage assertion together"
)]
async fn assert_single_append_stage_reopens_canonical(
    stage: AppendFailureStage,
    setup_entries: usize,
) {
    let backing = Arc::new(MemoryKvStore::new());
    let keypair = Arc::new(KeyPair::generate());
    let session_id = SessionId::new();
    let setup = crate::AuditLog::with_test_storage(
        Box::new(KvAuditStorage {
            store: Arc::clone(&backing) as Arc<dyn KvStore>,
        }),
        Arc::clone(&keypair),
    );
    for index in 0..setup_entries {
        setup
            .append(
                session_id.clone(),
                AuditAction::ConfigReloaded,
                AuthorizationProof::System {
                    reason: format!("setup-{index}"),
                },
                AuditOutcome::success(),
            )
            .await
            .expect("setup append must succeed");
    }

    let fault_store: Arc<dyn KvStore> = Arc::new(FailAfterAppendStageStore {
        inner: Arc::clone(&backing) as Arc<dyn KvStore>,
        stage,
        fired: AtomicBool::new(false),
    });
    let failing = crate::AuditLog::with_test_storage(
        Box::new(KvAuditStorage {
            store: Arc::clone(&fault_store),
        }),
        Arc::clone(&keypair),
    );
    let failed = failing
        .append(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: format!("fault-{stage:?}"),
            },
            AuditOutcome::success(),
        )
        .await;
    assert!(failed.is_err(), "fault stage {stage:?} must be observed");
    assert!(
        fault_store
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_some(),
        "stage {stage:?} must leave a durable append intent for recovery"
    );

    // Observe the recovered head before another append can replace it.
    let recovered = KvAuditStorage {
        store: Arc::clone(&fault_store),
    };
    session_sequence::recover_with_stale_append(&recovered, &session_id, &keypair).await;
    let log = crate::AuditLog::with_test_storage(Box::new(recovered), keypair);
    let rows = log.get_session_entries(&session_id).await.unwrap();
    assert_eq!(rows.len(), setup_entries.saturating_add(1));
    let last = rows.last().unwrap();
    let head = log.chain_stats(&session_id, None).await.unwrap().unwrap();
    assert_eq!(head.head.as_ref(), Some(&last.id), "stage {stage:?}");
    assert_eq!(head.head_hash, last.content_hash(), "stage {stage:?}");
    let reopened = log;
    let restarted = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        reopened.append(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "after-restart".into(),
            },
            AuditOutcome::success(),
        ),
    )
    .await
    .unwrap_or_else(|_| {
        panic!("restart append after {stage:?} did not complete; recovery must not spin")
    });
    restarted.unwrap_or_else(|error| panic!("restart append after {stage:?} failed: {error}"));

    let expected = setup_entries.saturating_add(2);
    let entries = reopened
        .get_session_entries(&session_id)
        .await
        .unwrap_or_else(|error| panic!("read entries after {stage:?}: {error}"));
    assert_eq!(
        entries.len(),
        expected,
        "stage {stage:?} must retain both durable appends"
    );
    let expected_bytes = entries
        .iter()
        .map(|entry| {
            serde_json::to_vec(entry)
                .expect("canonical entry encoding")
                .len()
        })
        .fold(0_u64, |total, len| {
            total.saturating_add(u64::try_from(len).unwrap_or(u64::MAX))
        });
    assert_eq!(
        reopened.count_session(&session_id).await.unwrap(),
        expected,
        "stage {stage:?} must retain exactly one failed append and one restart append"
    );
    let chain = reopened
        .chain_stats(&session_id, None)
        .await
        .unwrap()
        .expect("chain metadata after restart");
    assert_eq!(
        chain.count, expected as u64,
        "stage {stage:?} chain count must match durable entries"
    );
    let global = reopened.global_stats().await.unwrap();
    assert_eq!(
        global.total_count, expected as u64,
        "stage {stage:?} global accounting must match durable entries"
    );
    assert_eq!(
        global.total_bytes, expected_bytes,
        "stage {stage:?} global byte accounting must match canonical entries"
    );
    let expected_segments = if matches!(stage, AppendFailureStage::Segment) {
        2
    } else {
        1
    };
    let expected_sealed_segments = u64::from(matches!(stage, AppendFailureStage::Segment));
    assert_eq!(global.segments, expected_segments);
    assert_eq!(global.sealed_segments, expected_sealed_segments);
    assert_eq!(global.eligible_segments, expected_sealed_segments);
    assert!(
        fault_store
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_none(),
        "stage {stage:?} recovery must retire its append intent"
    );
    let verification = reopened.verify_chain(&session_id).await.unwrap();
    assert!(
        verification.valid,
        "stage {stage:?} restart recovery forked the chain: {:?}",
        verification.issues
    );
    assert_eq!(verification.entries_verified, expected);
}

#[tokio::test]
async fn append_failure_after_entry_and_head_reopens_canonical() {
    assert_single_append_stage_reopens_canonical(AppendFailureStage::EntryHead, 1).await;
}

#[tokio::test]
async fn append_failure_after_metadata_reopens_canonical() {
    assert_single_append_stage_reopens_canonical(AppendFailureStage::Metadata, 1).await;
}

#[tokio::test]
async fn append_failure_after_sealed_segment_reopens_canonical() {
    // The production segment threshold is 1,024 entries.  Seed exactly one
    // less so the faulted append durably seals and indexes that segment.
    assert_single_append_stage_reopens_canonical(
        AppendFailureStage::Segment,
        usize::try_from(DEFAULT_SEGMENT_MAX_ENTRIES).expect("platform supports segment threshold")
            - 1,
    )
    .await;
}

#[tokio::test]
async fn append_failure_after_global_accounting_reopens_canonical() {
    assert_single_append_stage_reopens_canonical(AppendFailureStage::Global, 1).await;
}

#[tokio::test]
async fn interrupted_fallback_append_replays_once_after_disk_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit-db");
    let keypair = Arc::new(KeyPair::generate());
    let session = SessionId::new();
    let disk = Arc::new(astrid_storage::SurrealKvStore::open(&path).unwrap());
    let fault_store = Arc::new(FailAfterAppendStageStore {
        inner: disk.clone(),
        stage: AppendFailureStage::EntryHead,
        fired: AtomicBool::new(false),
    });
    let log = crate::AuditLog::with_test_storage(
        Box::new(KvAuditStorage {
            store: fault_store.clone(),
        }),
        Arc::clone(&keypair),
    );
    let result = log
        .append(
            session.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "interrupted fallback append".into(),
            },
            AuditOutcome::success(),
        )
        .await;
    assert!(result.is_err());
    assert!(fault_store.fired.load(Ordering::SeqCst));
    drop(log);
    drop(fault_store);
    disk.close().await.unwrap();
    drop(disk);

    let disk = Arc::new(astrid_storage::SurrealKvStore::open(&path).unwrap());
    assert!(
        disk.get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_some()
    );
    let storage = KvAuditStorage {
        store: disk.clone(),
    };
    session_sequence::recover_with_stale_append(&storage, &session, &keypair).await;
    assert!(
        disk.get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_none()
    );

    let recovered = snapshot_namespaces(disk.as_ref()).await;
    session_sequence::recover_with_stale_append(&storage, &session, &keypair).await;
    assert_eq!(snapshot_namespaces(disk.as_ref()).await, recovered);

    let log = crate::AuditLog::with_test_storage(Box::new(storage), keypair);
    let entries = log.get_session_entries(&session).await.unwrap();
    let [entry] = entries.as_slice() else {
        panic!(
            "expected exactly one recovered entry, got {}",
            entries.len()
        );
    };
    let head = log.chain_stats(&session, None).await.unwrap().unwrap();
    assert_eq!(head.head.as_ref(), Some(&entry.id));
    assert_eq!(head.head_hash, entry.content_hash());
    assert!(log.verify_chain(&session).await.unwrap().valid);
    drop(log);
    disk.close().await.unwrap();
}

#[tokio::test]
async fn conflicting_append_projection_blocks_pending_index_startup() {
    let backing = Arc::new(MemoryKvStore::new());
    let fault_store = Arc::new(FailAfterAppendStageStore {
        inner: backing.clone(),
        stage: AppendFailureStage::EntryHead,
        fired: AtomicBool::new(false),
    });
    let session = SessionId::new();
    let log = crate::AuditLog::with_test_storage(
        Box::new(KvAuditStorage {
            store: fault_store.clone(),
        }),
        Arc::new(KeyPair::generate()),
    );
    assert!(
        log.append(
            session.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "interrupt before chain metadata".into()
            },
            AuditOutcome::success(),
        )
        .await
        .is_err()
    );
    assert!(fault_store.fired.load(Ordering::SeqCst));

    let key = chain_head_key(&session, None);
    let current = SessionId::new().0.to_string().into_bytes();
    backing
        .set(NS_CHAIN_HEADS, &key, current.clone())
        .await
        .unwrap();
    let pending = backing.get(NS_APPEND_INTENTS, "current").await.unwrap();
    assert!(pending.is_some());

    let recovered = KvAuditStorage {
        store: backing.clone(),
    };
    let error = recovered.prepare_http_pending_index().await.unwrap_err();
    assert!(error.to_string().contains("conflicts with canonical state"));
    assert_eq!(
        backing.get(NS_CHAIN_HEADS, &key).await.unwrap(),
        Some(current)
    );
    assert_eq!(
        backing.get(NS_APPEND_INTENTS, "current").await.unwrap(),
        pending
    );
    assert!(
        backing
            .list_keys(http_pending::NS_HTTP_PENDING_META)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn failed_pending_index_rebuild_can_retry_before_publishing_version() {
    let backing = Arc::new(MemoryKvStore::new());
    let fault = Arc::new(FailAfterAppendStageStore {
        inner: backing.clone(),
        stage: AppendFailureStage::PendingIndexClear,
        fired: AtomicBool::new(false),
    });
    let storage = KvAuditStorage {
        store: fault.clone(),
    };

    let error = storage.prepare_http_pending_index().await.unwrap_err();
    assert!(error.to_string().contains("PendingIndexClear"));
    assert!(fault.fired.load(Ordering::SeqCst));
    assert!(
        backing
            .get(http_pending::NS_HTTP_PENDING_META, "version")
            .await
            .unwrap()
            .is_none()
    );

    storage.prepare_http_pending_index().await.unwrap();
    assert_eq!(
        backing
            .get(http_pending::NS_HTTP_PENDING_META, "version")
            .await
            .unwrap(),
        Some(vec![b'1']),
    );
}

#[tokio::test]
async fn pending_index_rebuild_replays_partial_row_update_before_publishing_version() {
    let backing = Arc::new(MemoryKvStore::new());
    let baseline = KvAuditStorage {
        store: backing.clone(),
    };
    let key = Arc::new(test_keypair());
    let log = crate::AuditLog::with_test_storage(Box::new(baseline), key);
    let receipt = log
        .append_with_principal(
            SessionId::new(),
            astrid_core::PrincipalId::default(),
            AuditAction::HttpRequest {
                sequence: 1,
                run_id: "rebuild".into(),
                method: "GET".into(),
                host: "example.com".into(),
                port: 443,
                path_hash: ContentHash::zero(),
                headers_hash: ContentHash::zero(),
                body_hash: ContentHash::zero(),
                body_len: 0,
                redirect_hop: 0,
                injected_secrets: Vec::new(),
                actor: None,
            },
            AuthorizationProof::System {
                reason: "test".into(),
            },
            AuditOutcome::success(),
        )
        .await
        .unwrap();

    let storage = KvAuditStorage {
        store: Arc::new(FailAfterAppendStageStore {
            inner: backing.clone(),
            stage: AppendFailureStage::PendingIndexRow,
            fired: AtomicBool::new(false),
        }),
    };
    let error = storage.prepare_http_pending_index().await.unwrap_err();
    assert!(error.to_string().contains("PendingIndexRow"));
    assert_eq!(
        backing
            .get(http_pending::NS_HTTP_PENDING_META, "version")
            .await
            .unwrap(),
        None
    );
    let partial = storage.http_pending_page(None, 8).await.unwrap();
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0].id, receipt);

    storage.prepare_http_pending_index().await.unwrap();
    assert_eq!(
        backing
            .get(http_pending::NS_HTTP_PENDING_META, "version")
            .await
            .unwrap(),
        Some(vec![b'1'])
    );
    let rebuilt = storage.http_pending_page(None, 8).await.unwrap();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].id, receipt);
}

fn mixed_index_request(sequence: u64) -> AuditAction {
    AuditAction::HttpRequest {
        sequence,
        run_id: "mixed".into(),
        method: "GET".into(),
        host: "example.com".into(),
        port: 443,
        path_hash: ContentHash::zero(),
        headers_hash: ContentHash::zero(),
        body_hash: ContentHash::zero(),
        body_len: 0,
        redirect_hop: 0,
        injected_secrets: Vec::new(),
        actor: None,
    }
}

#[tokio::test]
async fn pending_index_rebuild_preserves_legacy_requests_in_mixed_sessions() {
    let storage = KvAuditStorage::in_memory();
    let key = test_keypair();
    let session = SessionId::new();
    let principal = astrid_core::PrincipalId::default();
    let authorization = || AuthorizationProof::System {
        reason: "test".into(),
    };
    let legacy = AuditEntry::create_with_principal(
        session.clone(),
        principal.clone(),
        mixed_index_request(1),
        authorization(),
        AuditOutcome::success(),
        ContentHash::zero(),
        &key,
    );
    let completed = AuditEntry::create_with_principal(
        session.clone(),
        principal.clone(),
        mixed_index_request(3),
        authorization(),
        AuditOutcome::success(),
        legacy.content_hash(),
        &key,
    );
    let response = AuditEntry::create_with_principal(
        session.clone(),
        principal.clone(),
        AuditAction::HttpResponse {
            sequence: 3,
            run_id: "mixed".into(),
            request_entry_id: Some(completed.id.clone()),
            status: Some(200),
            body_hash: None,
            body_len: 0,
            complete: true,
            provider_request_ids: Vec::new(),
            actor: None,
        },
        authorization(),
        AuditOutcome::success(),
        completed.content_hash(),
        &key,
    );
    let indexed = AuditEntry::create_with_principal(
        session.clone(),
        principal,
        mixed_index_request(2),
        authorization(),
        AuditOutcome::success(),
        response.content_hash(),
        &key,
    );
    for entry in [&legacy, &indexed, &completed, &response] {
        storage
            .store
            .set(
                NS_ENTRIES,
                &entry.id.0.to_string(),
                serde_json::to_vec(entry).unwrap(),
            )
            .await
            .unwrap();
    }
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &session.0.to_string(),
            serde_json::to_vec(&[&legacy.id, &completed.id, &response.id]).unwrap(),
        )
        .await
        .unwrap();
    for (position, entry) in [(1, &completed), (2, &indexed)] {
        storage
            .store
            .set(
                NS_SESSION_ENTRIES,
                &format!("{}:{position:020}:{}", session.0, entry.id.0),
                vec![1],
            )
            .await
            .unwrap();
    }

    storage.prepare_http_pending_index().await.unwrap();
    let rows = storage.http_pending_page(None, 8).await.unwrap();
    assert_eq!(
        rows.into_iter().map(|row| row.id).collect::<HashSet<_>>(),
        HashSet::from([legacy.id, indexed.id])
    );
}

#[tokio::test]
async fn pending_index_rebuild_continues_after_a_full_indexed_page() {
    let storage = KvAuditStorage::in_memory();
    let key = test_keypair();
    let session = SessionId::new();
    let principal = astrid_core::PrincipalId::default();
    let mut previous = ContentHash::zero();
    let mut expected = HashSet::new();
    for position in 1..=129 {
        let entry = AuditEntry::create_with_principal(
            session.clone(),
            principal.clone(),
            mixed_index_request(position),
            AuthorizationProof::System {
                reason: "test".into(),
            },
            AuditOutcome::success(),
            previous,
            &key,
        );
        storage.store(&entry).await.unwrap();
        previous = entry.content_hash();
        expected.insert(entry.id);
    }

    storage.prepare_http_pending_index().await.unwrap();
    let pending = storage.http_pending_page(None, 130).await.unwrap();
    assert_eq!(
        pending
            .into_iter()
            .map(|row| row.id)
            .collect::<HashSet<_>>(),
        expected
    );
}

#[tokio::test]
async fn session_census_unifies_legacy_sequence_and_chain_indexes() {
    let storage = KvAuditStorage::in_memory();
    let legacy = SessionId::new();
    let indexed = SessionId::new();
    let headed = SessionId::new();
    let keys = [
        (NS_SESSION_INDEX, legacy.0.simple().to_string()),
        (
            NS_SESSION_ENTRIES,
            format!("{}:00000000000000000001:entry", indexed.0),
        ),
        (NS_CHAIN_HEADS, format!("{}:principal", headed.0)),
        (NS_CHAIN_HEADS, format!("{}:another-principal", indexed.0)),
        (NS_SESSION_INDEX, "invalid:session".to_owned()),
    ];
    for (namespace, key) in keys {
        storage.store.set(namespace, &key, vec![1]).await.unwrap();
    }

    let mut expected = vec![legacy, indexed, headed];
    expected.sort_by_key(|session| session.0);
    assert_eq!(storage.list_sessions().await.unwrap(), expected);
}

#[tokio::test]
async fn malformed_legacy_session_index_blocks_pending_index_publication() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &session.0.to_string(),
            b"[broken".to_vec(),
        )
        .await
        .unwrap();

    let error = storage.prepare_http_pending_index().await.unwrap_err();
    assert!(matches!(error, AuditError::SerializationError(_)));
    assert_eq!(
        storage
            .store
            .get(http_pending::NS_HTTP_PENDING_META, "version")
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn foreign_legacy_receipt_blocks_pending_index_publication() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    let foreign = AuditEntry::create_with_principal(
        SessionId::new(),
        astrid_core::PrincipalId::default(),
        mixed_index_request(1),
        AuthorizationProof::System {
            reason: "test".into(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &test_keypair(),
    );
    storage
        .store
        .set(
            NS_ENTRIES,
            &foreign.id.0.to_string(),
            serde_json::to_vec(&foreign).unwrap(),
        )
        .await
        .unwrap();
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &session.0.to_string(),
            serde_json::to_vec(&[&foreign.id]).unwrap(),
        )
        .await
        .unwrap();

    let error = storage.prepare_http_pending_index().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("does not belong to indexed session")
    );
    assert!(storage.http_pending_page(None, 8).await.unwrap().is_empty());
    assert_eq!(
        storage
            .store
            .get(http_pending::NS_HTTP_PENDING_META, "version")
            .await
            .unwrap(),
        None
    );
}

/// Every row in every audit namespace, ordered, so a test can compare whole
/// stores.
async fn snapshot_namespaces(store: &dyn KvStore) -> Vec<(String, String, Vec<u8>)> {
    let mut rows = Vec::new();
    for namespace in [
        NS_ENTRIES,
        NS_SESSION_INDEX,
        NS_SESSION_ENTRIES,
        NS_SESSION_SEQUENCE,
        NS_CHAIN_HEADS,
        NS_CHAIN_METADATA,
        NS_COMMITTED_ENTRIES,
        NS_APPEND_INTENTS,
        NS_MIGRATION,
        NS_PRUNE_RECEIPTS,
        NS_PRUNE_PLANS,
        NS_GLOBAL_METADATA,
        NS_SEGMENT_INDEX,
        NS_KEY_REGISTRY,
        http_pending::NS_HTTP_PENDING,
        http_pending::NS_HTTP_PENDING_META,
    ] {
        let mut keys = store.list_keys(namespace).await.unwrap();
        keys.sort();
        for key in keys {
            let value = store
                .get(namespace, &key)
                .await
                .unwrap()
                .unwrap_or_default();
            rows.push((namespace.to_owned(), key, value));
        }
    }
    rows
}

/// A durable intent whose recorded head is absent or names another entry is
/// refused before the replay writes anything. Every namespace keeps its rows
/// and the intent stays, so a later recovery or an operator can decide.
#[tokio::test]
async fn a_mismatched_intent_head_is_refused_before_any_replay_write() {
    let backing = Arc::new(MemoryKvStore::new());
    let keypair = Arc::new(KeyPair::generate());
    let session_id = SessionId::new();
    let setup = crate::AuditLog::with_test_storage(
        Box::new(KvAuditStorage {
            store: Arc::clone(&backing) as Arc<dyn KvStore>,
        }),
        Arc::clone(&keypair),
    );
    setup
        .append(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "setup".into(),
            },
            AuditOutcome::success(),
        )
        .await
        .expect("setup append must succeed");

    // The sequence fault leaves the intent durable with the session counter,
    // index, head and commit marker still unwritten, so a replay that ran its
    // projection would change the store.
    let fault_store: Arc<dyn KvStore> = Arc::new(FailAfterAppendStageStore {
        inner: Arc::clone(&backing) as Arc<dyn KvStore>,
        stage: AppendFailureStage::Sequence,
        fired: AtomicBool::new(false),
    });
    let failing = crate::AuditLog::with_test_storage(
        Box::new(KvAuditStorage {
            store: Arc::clone(&fault_store),
        }),
        Arc::clone(&keypair),
    );
    assert!(
        failing
            .append(
                session_id.clone(),
                AuditAction::ConfigReloaded,
                AuthorizationProof::System {
                    reason: "fault".into(),
                },
                AuditOutcome::success(),
            )
            .await
            .is_err(),
        "the sequence fault must leave a durable intent"
    );
    let original = fault_store
        .get(NS_APPEND_INTENTS, "current")
        .await
        .unwrap()
        .expect("the intent is durable");

    let foreign = uuid::Uuid::new_v4().to_string();
    for head in [serde_json::Value::Null, serde_json::Value::String(foreign)] {
        let mut intent: serde_json::Value = serde_json::from_slice(&original).unwrap();
        intent["next_metadata"]["head"] = head;
        let tampered = serde_json::to_vec(&intent).unwrap();
        fault_store
            .set(NS_APPEND_INTENTS, "current", tampered.clone())
            .await
            .unwrap();

        let before = snapshot_namespaces(fault_store.as_ref()).await;
        let recovered = KvAuditStorage {
            store: Arc::clone(&fault_store),
        };
        let error = recovered
            .prepare_http_pending_index()
            .await
            .expect_err("startup refuses a mismatched recorded head before preparing the index");
        assert!(
            matches!(
                &error,
                AuditError::StorageError(message)
                    if message == "audit append intent head does not match its entry"
            ),
            "{error:?}"
        );
        assert_eq!(
            before,
            snapshot_namespaces(fault_store.as_ref()).await,
            "a refused replay must not write"
        );
        assert_eq!(
            fault_store.get(NS_APPEND_INTENTS, "current").await.unwrap(),
            Some(tampered),
            "the refused intent must remain"
        );
    }
}

#[tokio::test]
async fn append_only_index_has_bounded_per_entry_records() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let session_id = SessionId::new();

    for _ in 0..64 {
        let entry = AuditEntry::create(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "bounded index test".to_string(),
            },
            AuditOutcome::success(),
            ContentHash::zero(),
            &keypair,
        );
        storage.store(&entry).await.unwrap();
    }

    let session_key = session_id.0.to_string();
    assert!(
        storage
            .store
            .get(NS_SESSION_INDEX, &session_key)
            .await
            .unwrap()
            .is_none(),
        "new appends must not rewrite the legacy growing array"
    );
    let keys = storage
        .store
        .list_keys_with_prefix(NS_SESSION_ENTRIES, &format!("{session_key}:"))
        .await
        .unwrap();
    assert_eq!(keys.len(), 64);
    for key in keys {
        let record = storage
            .store
            .get(NS_SESSION_ENTRIES, &key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record, vec![1]);
    }
    assert_eq!(
        storage
            .store
            .get(NS_SESSION_SEQUENCE, &session_key)
            .await
            .unwrap()
            .unwrap()
            .len(),
        std::mem::size_of::<u64>()
    );
}

#[tokio::test]
async fn legacy_and_append_only_indexes_merge_without_duplicates_in_order() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let session_id = SessionId::new();
    let create_entry = || {
        AuditEntry::create(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: "mixed index test".to_string(),
            },
            AuditOutcome::success(),
            ContentHash::zero(),
            &keypair,
        )
    };
    let legacy_first = create_entry();
    let overlap = create_entry();
    let appended = create_entry();

    for entry in [&legacy_first, &overlap] {
        storage
            .store
            .set(
                NS_ENTRIES,
                &entry.id.0.to_string(),
                serde_json::to_vec(entry).unwrap(),
            )
            .await
            .unwrap();
    }
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &session_id.0.to_string(),
            serde_json::to_vec(&vec![legacy_first.id.clone(), overlap.id.clone()]).unwrap(),
        )
        .await
        .unwrap();

    // Simulate a partially migrated overlap, then a normal new append.
    storage.store(&overlap).await.unwrap();
    storage.store(&appended).await.unwrap();

    let entries = storage.get_session_entries(&session_id).await.unwrap();
    let ids: Vec<_> = entries.into_iter().map(|entry| entry.id).collect();
    assert_eq!(
        ids,
        vec![legacy_first.id, overlap.id, appended.id],
        "legacy insertion order is the prefix and new records follow it"
    );
    assert_eq!(storage.count_session(&session_id).await.unwrap(), 3);
    assert_eq!(storage.list_sessions().await.unwrap(), vec![session_id]);
}

#[tokio::test]
async fn damaged_legacy_session_index_is_not_an_empty_history() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    let key = session.0.to_string();
    assert!(
        storage
            .get_session_entries(&session)
            .await
            .unwrap()
            .is_empty()
    );
    storage
        .store
        .set(NS_SESSION_INDEX, &key, b"[]".to_vec())
        .await
        .unwrap();
    assert_eq!(storage.count_session(&session).await.unwrap(), 0);
    storage
        .store
        .set(NS_SESSION_INDEX, &key, b"[".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        storage.get_session_entries(&session).await,
        Err(AuditError::SerializationError(_))
    ));
    assert!(matches!(
        storage.get_session_entries_page(&session, None, 1).await,
        Err(AuditError::SerializationError(_))
    ));
    assert!(matches!(
        storage.count_session(&session).await,
        Err(AuditError::SerializationError(_))
    ));
}

#[tokio::test]
async fn list_and_count_cover_legacy_and_new_sessions() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let legacy_session = SessionId::new();
    let new_session = SessionId::new();
    let legacy_entry = AuditEntry::create(
        legacy_session.clone(),
        AuditAction::ConfigReloaded,
        AuthorizationProof::System {
            reason: "legacy".to_string(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &keypair,
    );
    storage
        .store
        .set(
            NS_ENTRIES,
            &legacy_entry.id.0.to_string(),
            serde_json::to_vec(&legacy_entry).unwrap(),
        )
        .await
        .unwrap();
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &legacy_session.0.to_string(),
            serde_json::to_vec(&vec![legacy_entry.id]).unwrap(),
        )
        .await
        .unwrap();

    let new_entry = AuditEntry::create(
        new_session.clone(),
        AuditAction::ConfigReloaded,
        AuthorizationProof::System {
            reason: "new".to_string(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &keypair,
    );
    storage.store(&new_entry).await.unwrap();

    assert_eq!(storage.count_session(&legacy_session).await.unwrap(), 1);
    assert_eq!(storage.count_session(&new_session).await.unwrap(), 1);
    let sessions = storage.list_sessions().await.unwrap();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.contains(&legacy_session));
    assert!(sessions.contains(&new_session));
}

#[tokio::test]
async fn test_chain_head() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let session_id = SessionId::new();

    let entry1 = AuditEntry::create(
        session_id.clone(),
        AuditAction::SessionStarted {
            user_id: keypair.key_id(),
            platform: "cli".to_string(),
        },
        AuthorizationProof::System {
            reason: "test".to_string(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &keypair,
    );

    storage.store(&entry1).await.unwrap();

    let entry2 = AuditEntry::create(
        session_id.clone(),
        AuditAction::SessionEnded {
            reason: "done".to_string(),
            duration_secs: 100,
        },
        AuthorizationProof::System {
            reason: "test".to_string(),
        },
        AuditOutcome::success(),
        entry1.content_hash(),
        &keypair,
    );

    storage.store(&entry2).await.unwrap();

    let head = storage
        .get_chain_head(&session_id, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head, entry2.id);
}

#[tokio::test]
async fn get_chain_head_does_not_scan_session_entries() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let session_id = SessionId::new();
    let mut last = None;
    for i in 0..32 {
        let previous = last
            .as_ref()
            .map_or_else(ContentHash::zero, AuditEntry::content_hash);
        let entry = AuditEntry::create(
            session_id.clone(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: format!("scan-{i}"),
            },
            AuditOutcome::success(),
            previous,
            &keypair,
        );
        storage.store(&entry).await.unwrap();
        last = Some(entry);
    }
    let expected = last.unwrap().id;
    let head = storage
        .get_chain_head(&session_id, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head, expected);
    assert!(
        !storage.is_entry_committed(&expected).await.unwrap(),
        "store() does not mint committed-entry seals; lookup must not session-scan to true"
    );
}

/// Exercises the `block_in_place` branch that only fires under a
/// multi-threaded runtime (the production path fixed by #305).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_store_and_retrieve_multi_thread() {
    let storage = KvAuditStorage::in_memory();
    let keypair = test_keypair();
    let session_id = SessionId::new();

    let entry = AuditEntry::create(
        session_id.clone(),
        AuditAction::SessionStarted {
            user_id: keypair.key_id(),
            platform: "cli".to_string(),
        },
        AuthorizationProof::System {
            reason: "test".to_string(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &keypair,
    );

    let entry_id = entry.id.clone();
    storage.store(&entry).await.unwrap();

    let retrieved = storage.get(&entry_id).await.unwrap().unwrap();
    assert_eq!(retrieved.id, entry_id);

    // Also verify session queries work under a multi-threaded runtime.
    let entries = storage.get_session_entries(&session_id).await.unwrap();
    assert_eq!(entries.len(), 1);

    let head = storage
        .get_chain_head(&session_id, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head, entry_id);
}

/// Concurrent stores from multiple tasks under a multi-threaded runtime.
/// Exercises the async persist path under the load pattern from #305.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_stores_multi_thread() {
    let storage = std::sync::Arc::new(KvAuditStorage::in_memory());
    let mut handles = Vec::new();

    for _ in 0..8 {
        let s = std::sync::Arc::clone(&storage);
        handles.push(tokio::task::spawn(async move {
            let keypair = test_keypair();
            let session_id = SessionId::new();
            let entry = AuditEntry::create(
                session_id,
                AuditAction::SessionStarted {
                    user_id: keypair.key_id(),
                    platform: "cli".to_string(),
                },
                AuthorizationProof::System {
                    reason: "test".to_string(),
                },
                AuditOutcome::success(),
                ContentHash::zero(),
                &keypair,
            );
            s.store(&entry).await.unwrap();
            entry.id
        }));
    }

    for h in handles {
        let id = h.await.unwrap();
        assert!(storage.get(&id).await.unwrap().is_some());
    }

    // All 8 sessions should be visible.
    let sessions = storage.list_sessions().await.unwrap();
    assert_eq!(sessions.len(), 8);
}

#[path = "storage/index_binding_tests.rs"]
mod index_binding_tests;

/// Exercise the same host-only projection as native boot, with no graceful
/// drop or checkpoint between the interrupted append and startup recovery.
#[cfg(not(target_family = "wasm"))]
#[test]
fn append_intent_survives_abrupt_exit_on_hosted_audit_projection() {
    use astrid_core::dirs::AstridHome;
    use astrid_storage::{KvQuotaResolver, StateOwner, open_runtime_principal_store};

    const CHILD_ROOT: &str = "ASTRID_HOSTED_AUDIT_REPLAY_FIXTURE_ROOT";
    const TEST: &str = concat!(
        "storage::tests::",
        "append_intent_survives_abrupt_exit_on_hosted_audit_projection"
    );
    const CHILD_STAGE: &str = "ASTRID_HOSTED_AUDIT_REPLAY_FIXTURE_STAGE";
    const INTERRUPTED: i32 = 77;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let key = Arc::new(KeyPair::from_secret_key(&[42; 32]).unwrap());
    let session = SessionId::SYSTEM;
    if let Some(path) = std::env::var_os(CHILD_ROOT) {
        let stage = match std::env::var(CHILD_STAGE).as_deref() {
            Ok("Sequence") => AppendFailureStage::Sequence,
            Ok("EntryHead") => AppendFailureStage::EntryHead,
            Ok("Metadata") => AppendFailureStage::Metadata,
            Ok("Global") => AppendFailureStage::Global,
            stage => panic!("unexpected audit restart fixture stage: {stage:?}"),
        };
        runtime.block_on(async {
            let home = AstridHome::from_path(path);
            let store = open_runtime_principal_store(&home, quota).await.unwrap();
            let backend = store.system_control_kv("audit").unwrap().backend();
            let scoped: Arc<dyn KvStore> = Arc::new(AuditSystemNamespace::new(backend).unwrap());
            let fault = Arc::new(FailAfterAppendStageStore {
                inner: Arc::clone(&scoped),
                stage,
                fired: AtomicBool::new(false),
            });
            let log = crate::AuditLog::with_test_storage(
                Box::new(KvAuditStorage::from_test_store(fault)),
                key,
            );
            let error = log
                .append(
                    session,
                    AuditAction::ConfigReloaded,
                    AuthorizationProof::System {
                        reason: "interrupted append".into(),
                    },
                    AuditOutcome::success(),
                )
                .await
                .expect_err("the fault must interrupt the append");
            assert!(
                error
                    .to_string()
                    .contains(&format!("injected single-append failure after {stage:?}"))
            );
            assert!(
                scoped
                    .get(NS_APPEND_INTENTS, "current")
                    .await
                    .unwrap()
                    .is_some()
            );
            std::process::exit(INTERRUPTED);
        });
    }

    for stage in ["Sequence", "EntryHead", "Metadata", "Global"] {
        let directory = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD_ROOT, directory.path())
            .env(CHILD_STAGE, stage)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(INTERRUPTED),
            "{stage}: {}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );

        runtime.block_on(assert_hosted_append_replay(directory.path(), stage, &key));
    }
}

#[cfg(not(target_family = "wasm"))]
async fn assert_hosted_append_replay(path: &std::path::Path, stage: &str, key: &Arc<KeyPair>) {
    use astrid_core::dirs::AstridHome;
    use astrid_storage::{KvQuotaResolver, StateOwner, open_runtime_principal_store};

    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let session = SessionId::SYSTEM;
    let home = AstridHome::from_path(path);
    let store = open_runtime_principal_store(&home, quota).await.unwrap();
    let backend = store.system_control_kv("audit").unwrap().backend();
    let scoped = AuditSystemNamespace::new(Arc::clone(&backend)).unwrap();
    assert!(
        scoped
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_some()
    );
    let log = crate::AuditLog::open_with_kv_store(Arc::clone(&backend), Arc::clone(key)).unwrap();
    log.prepare_http_pending_index().await.unwrap();
    assert!(
        scoped
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_none()
    );
    let entries = log.get_session_entries(&session).await.unwrap();
    assert_eq!(entries.len(), 1, "{stage}: exactly one recovered entry");
    assert!(matches!(
        &entries[0].authorization,
        AuthorizationProof::System { reason } if reason == "interrupted append"
    ));
    let head = log.chain_stats(&session, None).await.unwrap().unwrap();
    assert_eq!(head.head.as_ref(), Some(&entries[0].id), "{stage}");
    assert_eq!(head.head_hash, entries[0].content_hash(), "{stage}");
    log.prepare_http_pending_index().await.unwrap();
    assert_eq!(
        log.get_session_entries(&session).await.unwrap().len(),
        1,
        "{stage}"
    );
    assert!(log.verify_chain(&session).await.unwrap().valid);
    log.close().await.unwrap();
}
