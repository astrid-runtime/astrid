use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;

use super::*;
use crate::{
    KvBatchMutation, KvBatchOutcome, KvMutationBatch, KvStore, MemoryKvStore, StorageError,
    StorageResult,
};

#[derive(Debug, Default)]
struct FailingSetKv {
    inner: MemoryKvStore,
    reject_sets: AtomicBool,
    reject_conditional_deletes: AtomicBool,
    reject_prefix_reads: AtomicBool,
    link_gets: AtomicUsize,
    prefix_reads: AtomicUsize,
    relink_after_scan: std::sync::Mutex<Option<(String, Vec<u8>)>>,
    reassign_before_delete: std::sync::Mutex<Option<(String, Vec<u8>)>>,
    scan_override: std::sync::Mutex<Option<Vec<crate::kv::KvEntry>>>,
    related_override: std::sync::Mutex<Option<(bool, crate::kv::KvEntry)>>,
    pause_user_delete: std::sync::Mutex<Option<Arc<PauseUserDelete>>>,
}

#[derive(Debug)]
struct PauseUserDelete {
    entered: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
}

impl Default for PauseUserDelete {
    fn default() -> Self {
        Self {
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

impl FailingSetKv {
    async fn reassign_at_delete_boundary(&self, namespace: &str, key: &str) -> StorageResult<()> {
        let replacement = {
            let mut pending = self.reassign_before_delete.lock().unwrap();
            if pending.as_ref().is_some_and(|(target, _)| target == key) {
                pending.take().map(|(_, value)| value)
            } else {
                None
            }
        };
        if let Some(value) = replacement {
            self.inner.set(namespace, key, value).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl KvStore for FailingSetKv {
    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        if key.starts_with("link/") {
            self.link_gets.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(namespace, key).await
    }

    async fn get_related(
        &self,
        namespace: &str,
        key: &str,
        select: crate::kv::KvRelatedKey,
    ) -> StorageResult<crate::kv::KvRelatedRead> {
        use crate::kv::KvRelatedRead;
        let outcome = self.related_override.lock().unwrap().take();
        let Some((run_selector, reply)) = outcome else {
            return Ok(KvRelatedRead::Unsupported);
        };
        if run_selector {
            let Some(link) = self.inner.get(namespace, key).await? else {
                return Ok(KvRelatedRead::Missing);
            };
            assert_ne!(select(&link)?, reply.key);
        }
        Ok(KvRelatedRead::Found(reply))
    }

    async fn list_entries_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StorageResult<Vec<crate::kv::KvEntry>> {
        self.prefix_reads.fetch_add(1, Ordering::SeqCst);
        if self.reject_prefix_reads.load(Ordering::SeqCst) {
            return Err(StorageError::Internal(
                "injected prefix read failure".to_owned(),
            ));
        }
        if let Some(entries) = self.scan_override.lock().unwrap().take() {
            return Ok(entries);
        }
        let entries = self
            .inner
            .list_entries_with_prefix(namespace, prefix)
            .await?;
        let replacement = self.relink_after_scan.lock().unwrap().take();
        if let Some((key, value)) = replacement {
            self.inner.set(namespace, &key, value).await?;
        }
        Ok(entries)
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        if self.reject_sets.load(Ordering::SeqCst) {
            return Err(StorageError::Internal("injected set failure".to_owned()));
        }
        self.inner.set(namespace, key, value).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        let pause = key
            .starts_with("user/")
            .then(|| self.pause_user_delete.lock().unwrap().take())
            .flatten();
        if let Some(pause) = pause {
            pause.entered.add_permits(1);
            pause
                .release
                .acquire()
                .await
                .expect("test releases the paused user deletion")
                .forget();
        }
        self.reassign_at_delete_boundary(namespace, key).await?;
        self.inner.delete(namespace, key).await
    }

    async fn compare_and_delete(
        &self,
        namespace: &str,
        key: &str,
        expected: Vec<u8>,
    ) -> StorageResult<bool> {
        if self.reject_conditional_deletes.load(Ordering::SeqCst) {
            return Err(StorageError::Internal(
                "injected conditional delete failure".to_owned(),
            ));
        }
        self.reassign_at_delete_boundary(namespace, key).await?;
        self.inner
            .compare_and_delete(namespace, key, expected)
            .await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.exists(namespace, key).await
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        self.inner.list_keys(namespace).await
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        self.inner
            .compare_and_swap(namespace, key, expected, new)
            .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        self.inner.clear_namespace(namespace).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_link_cannot_outlive_user_deletion() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let user = store.create_user(Some("target")).await.unwrap();
    let pause = Arc::new(PauseUserDelete::default());
    *backend.pause_user_delete.lock().unwrap() = Some(Arc::clone(&pause));

    let deleting = store.clone();
    let deletion = tokio::spawn(async move { deleting.delete_user(user.id).await });
    tokio::time::timeout(std::time::Duration::from_secs(3), pause.entered.acquire())
        .await
        .expect("deletion reaches its final user-record write")
        .expect("test deletion signal remains open")
        .forget();

    let linking = store.clone();
    let mut link =
        tokio::spawn(async move { linking.link("service", "late", user.id, "operator").await });
    let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut link)
        .await
        .ok();
    pause.release.add_permits(1);

    assert!(deletion.await.unwrap().unwrap());
    let linked = match early {
        Some(result) => result.unwrap(),
        None => link.await.unwrap(),
    };
    assert!(matches!(linked, Err(IdentityError::UserNotFound(id)) if id == user.id));
    assert!(store.get_user(user.id).await.unwrap().is_none());
    assert!(
        backend
            .inner
            .get(
                "system:identity",
                &KvIdentityStore::link_key("service", "late")
            )
            .await
            .unwrap()
            .is_none(),
        "a link to the deleted user survived the deletion"
    );
}

#[tokio::test]
async fn deletion_scans_links_without_point_reading_other_users() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let target = store.create_user(Some("target")).await.unwrap();
    let other = store.create_user(Some("other")).await.unwrap();
    for index in 0..2048 {
        store
            .link(
                "service",
                &index.to_string(),
                if index == 0 { target.id } else { other.id },
                "operator",
            )
            .await
            .unwrap();
    }
    backend.link_gets.store(0, Ordering::SeqCst);
    backend.prefix_reads.store(0, Ordering::SeqCst);

    assert!(store.delete_user(target.id).await.unwrap());
    eprintln!(
        "identity_deletion_scan link_gets={} prefix_reads={}",
        backend.link_gets.load(Ordering::SeqCst),
        backend.prefix_reads.load(Ordering::SeqCst)
    );
    assert_eq!(backend.prefix_reads.load(Ordering::SeqCst), 1);
    assert!(
        backend.link_gets.load(Ordering::SeqCst) <= 1,
        "deletion point-read unrelated frontend links"
    );
    assert!(store.get_user(target.id).await.unwrap().is_none());
    assert!(store.resolve("service", "0").await.unwrap().is_none());
    assert_eq!(
        store.resolve("service", "2047").await.unwrap().unwrap().id,
        other.id
    );
}

#[tokio::test]
async fn failed_link_scan_preserves_the_user_and_links() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let user = store.create_user(Some("target")).await.unwrap();
    store
        .link("service", "target", user.id, "operator")
        .await
        .unwrap();
    backend.reject_prefix_reads.store(true, Ordering::SeqCst);
    assert!(store.delete_user(user.id).await.is_err());
    assert_eq!(store.get_user(user.id).await.unwrap(), Some(user.clone()));
    assert_eq!(
        store
            .resolve("service", "target")
            .await
            .unwrap()
            .unwrap()
            .id,
        user.id
    );
}

#[tokio::test]
async fn deletion_keeps_a_link_reassigned_after_the_prefix_scan() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let target = store.create_user(Some("target")).await.unwrap();
    let other = store.create_user(Some("other")).await.unwrap();
    let mut link = store
        .link("service", "target", target.id, "operator")
        .await
        .unwrap();
    link.astrid_user_id = other.id;
    *backend.relink_after_scan.lock().unwrap() = Some((
        KvIdentityStore::link_key("service", "target"),
        serde_json::to_vec(&link).unwrap(),
    ));

    assert!(store.delete_user(target.id).await.unwrap());
    assert_eq!(
        store
            .resolve("service", "target")
            .await
            .unwrap()
            .unwrap()
            .id,
        other.id
    );
}

#[tokio::test]
async fn invalid_link_scan_entries_preserve_the_user_and_links() {
    for case in ["namespace", "prefix", "json"] {
        let backend = Arc::new(FailingSetKv::default());
        let store =
            KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
        let user = store.create_user(Some("target")).await.unwrap();
        let link = store
            .link("service", "target", user.id, "operator")
            .await
            .unwrap();
        let mut entry = crate::kv::KvEntry {
            namespace: "system:identity".to_owned(),
            key: KvIdentityStore::link_key("service", "target"),
            value: serde_json::to_vec(&link).unwrap(),
        };
        match case {
            "namespace" => entry.namespace = "other".to_owned(),
            "prefix" => entry.key = "user/target".to_owned(),
            "json" => entry.value = b"invalid-json".to_vec(),
            _ => unreachable!(),
        }
        *backend.scan_override.lock().unwrap() = Some(vec![entry]);
        assert!(store.delete_user(user.id).await.is_err(), "{case}");
        assert_eq!(
            store.get_user(user.id).await.unwrap(),
            Some(user.clone()),
            "{case}"
        );
        assert_eq!(
            store
                .resolve("service", "target")
                .await
                .unwrap()
                .unwrap()
                .id,
            user.id,
            "{case}"
        );
    }
}

#[tokio::test]
async fn failed_identity_persistence_restores_the_exact_directory_state() {
    let backend = Arc::new(FailingSetKv::default());
    let bootstrap =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let original = PrincipalId::new("Alice").unwrap();
    let renamed = PrincipalId::new("Alice-Renamed").unwrap();
    let user = bootstrap
        .create_principal(original.clone(), [0x11; 32])
        .await
        .unwrap();
    let identity = bootstrap
        .get_principal_identity(user.id)
        .await
        .unwrap()
        .unwrap();
    let principals = PrincipalDirectory::default();
    principals.register(original.clone(), identity.uid).unwrap();
    let store = KvIdentityStore::with_principal_directory(
        ScopedKvStore::new(backend.clone(), "system:identity").unwrap(),
        principals.clone(),
    );

    backend.reject_sets.store(true, Ordering::SeqCst);
    assert!(
        store
            .bind_principal_identity(user.id, original.clone(), [0x22; 32])
            .await
            .is_err()
    );
    assert_eq!(principals.uid_for(&original).unwrap(), identity.uid);

    assert!(
        store
            .bind_principal_identity(user.id, renamed.clone(), [0x22; 32])
            .await
            .is_err()
    );
    assert_eq!(principals.uid_for(&original).unwrap(), identity.uid);
    assert!(principals.uid_for(&renamed).is_err());
}

#[tokio::test]
async fn deletion_keeps_link_reassigned_after_its_final_ownership_read() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let target = store.create_user(Some("target")).await.unwrap();
    let other = store.create_user(Some("other")).await.unwrap();
    let mut link = store
        .link("service", "target", target.id, "operator")
        .await
        .unwrap();
    link.astrid_user_id = other.id;
    *backend.reassign_before_delete.lock().unwrap() = Some((
        KvIdentityStore::link_key("service", "target"),
        serde_json::to_vec(&link).unwrap(),
    ));

    assert!(store.delete_user(target.id).await.unwrap());
    assert_eq!(
        store
            .resolve("service", "target")
            .await
            .unwrap()
            .map(|user| user.id),
        Some(other.id),
        "cleanup deleted a link after another user acquired it"
    );
    assert!(store.get_user(target.id).await.unwrap().is_none());
}

#[tokio::test]
async fn deletion_keeps_name_reassigned_after_its_final_ownership_read() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let target = store.create_user(Some("target")).await.unwrap();
    let other = store.create_user(Some("other")).await.unwrap();
    *backend.reassign_before_delete.lock().unwrap() = Some((
        KvIdentityStore::name_key("target"),
        other.id.to_string().into_bytes(),
    ));

    assert!(store.delete_user(target.id).await.unwrap());
    assert_eq!(
        store
            .get_user_by_name("target")
            .await
            .unwrap()
            .map(|user| user.id),
        Some(other.id),
        "cleanup deleted a name index after another user acquired it"
    );
    assert!(store.get_user(target.id).await.unwrap().is_none());
}

#[tokio::test]
async fn deletion_rechecks_same_owner_refresh_and_accepts_legacy_json_bytes() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let target = store.create_user(Some("target")).await.unwrap();
    let link = store
        .link("service", "target", target.id, "operator")
        .await
        .unwrap();
    let key = KvIdentityStore::link_key("service", "target");
    let mut value = serde_json::to_value(&link).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("legacy_extension".to_owned(), serde_json::json!(true));
    *backend.reassign_before_delete.lock().unwrap() =
        Some((key.clone(), serde_json::to_vec_pretty(&value).unwrap()));
    assert!(store.delete_user(target.id).await.unwrap());
    assert!(
        backend
            .inner
            .get("system:identity", &key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.get_user(target.id).await.unwrap().is_none());
}

#[tokio::test]
async fn failed_conditional_cleanup_preserves_the_user_name_and_link() {
    let backend = Arc::new(FailingSetKv::default());
    let store =
        KvIdentityStore::new(ScopedKvStore::new(backend.clone(), "system:identity").unwrap());
    let target = store.create_user(Some("target")).await.unwrap();
    store
        .link("service", "target", target.id, "operator")
        .await
        .unwrap();
    backend
        .reject_conditional_deletes
        .store(true, Ordering::SeqCst);
    assert!(store.delete_user(target.id).await.is_err());
    assert_eq!(
        store.get_user(target.id).await.unwrap(),
        Some(target.clone())
    );
    assert_eq!(
        store.get_user_by_name("target").await.unwrap(),
        Some(target.clone())
    );
    assert_eq!(
        store.resolve("service", "target").await.unwrap(),
        Some(target)
    );
}

#[tokio::test]
async fn identity_snapshot_refuses_a_different_user_or_an_unselected_reply() {
    let backend = Arc::new(FailingSetKv::default());
    let scope = ScopedKvStore::new(backend.clone(), "system:identity").unwrap();
    let store = KvIdentityStore::new(scope.clone());
    let linked = store.create_user(Some("linked")).await.unwrap();
    let other = store.create_user(Some("other")).await.unwrap();
    store
        .link("matrix", "target", linked.id, "test")
        .await
        .unwrap();

    let key = KvIdentityStore::user_key(other.id);
    let value = scope.get(&key).await.unwrap().unwrap();
    for run_selector in [true, false] {
        let reply = crate::kv::KvEntry {
            namespace: "system:identity".to_owned(),
            key: key.clone(),
            value: value.clone(),
        };
        *backend.related_override.lock().unwrap() = Some((run_selector, reply));
        assert!(matches!(
            store.resolve("matrix", "target").await,
            Err(IdentityError::Storage(reason)) if reason.contains("did not return the selected user key")
        ));
    }
    assert_eq!(
        store.resolve("matrix", "target").await.unwrap(),
        Some(linked)
    );
}

#[tokio::test]
async fn identity_reads_refuse_records_stored_at_the_wrong_address() {
    let scope = ScopedKvStore::new(Arc::new(MemoryKvStore::new()), "system:identity").unwrap();
    let store = KvIdentityStore::new(scope.clone());
    let user = store.create_user(Some("target")).await.unwrap();
    let other = store.create_user(Some("other")).await.unwrap();
    let link = store
        .link("matrix", "target", user.id, "test")
        .await
        .unwrap();
    let wrong_key = KvIdentityStore::link_key("matrix", "other");
    scope.set_json(&wrong_key, &link).await.unwrap();

    assert!(matches!(
        store.resolve("matrix", "other").await,
        Err(IdentityError::Storage(reason)) if reason.contains("does not match address")
    ));
    assert!(matches!(
        store.list_links(user.id).await,
        Err(IdentityError::Storage(reason)) if reason.contains("does not match address")
    ));
    assert_eq!(
        store.resolve("matrix", "target").await.unwrap().unwrap().id,
        user.id
    );

    let original_key = KvIdentityStore::user_key(user.id);
    let other_key = KvIdentityStore::user_key(other.id);
    let transplanted = scope.get(&other_key).await.unwrap().unwrap();
    scope.set(&original_key, transplanted).await.unwrap();
    assert!(matches!(
        store.get_user(user.id).await,
        Err(IdentityError::Storage(reason)) if reason.contains("does not match address")
    ));
    assert!(matches!(
        store.resolve("matrix", "target").await,
        Err(IdentityError::Storage(reason)) if reason.contains("does not match address")
    ));
}

/// A store that records every atomic batch and every single-row write, so a
/// test can tell one batch from a split sequence.
#[derive(Debug, Default)]
struct RecordingBatchKv {
    inner: MemoryKvStore,
    batches: std::sync::Mutex<Vec<Vec<String>>>,
    sets: AtomicUsize,
}

#[async_trait]
impl KvStore for RecordingBatchKv {
    fn supports_atomic_batch(&self) -> bool {
        true
    }

    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        self.inner.get(namespace, key).await
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        self.sets.fetch_add(1, Ordering::SeqCst);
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

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        self.inner
            .compare_and_swap(namespace, key, expected, new)
            .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        self.inner.clear_namespace(namespace).await
    }

    async fn apply_batch(&self, batch: &KvMutationBatch) -> StorageResult<KvBatchOutcome> {
        let keys = batch
            .mutations()
            .iter()
            .map(|mutation| match mutation {
                KvBatchMutation::Set { key, .. } | KvBatchMutation::Delete { key } => {
                    key.key().to_owned()
                },
            })
            .collect();
        self.batches.lock().unwrap().push(keys);
        self.inner.apply_batch(batch).await
    }
}

/// A named user's row and index reach storage as one atomic batch, never as
/// two writes that a crash between them could split.
#[tokio::test]
async fn a_named_user_commits_its_row_and_index_in_one_batch() {
    let recorder = Arc::new(RecordingBatchKv::default());
    let backend: Arc<dyn KvStore> = recorder.clone();
    let store = KvIdentityStore::new(ScopedKvStore::new(backend, "system:identity").unwrap());

    store
        .create_user(Some("named fixture"))
        .await
        .expect("the named user is created");

    assert_eq!(
        recorder.sets.load(Ordering::SeqCst),
        0,
        "a split write would leave the index behind a crash"
    );
    let batches = recorder.batches.lock().unwrap();
    assert_eq!(batches.len(), 1, "the row and index are one batch");
    assert!(
        batches[0].iter().any(|key| key.starts_with("user/")),
        "the batch carries the user row: {:?}",
        batches[0]
    );
    assert!(
        batches[0].iter().any(|key| key.starts_with("name/")),
        "the batch carries the name index: {:?}",
        batches[0]
    );
}
