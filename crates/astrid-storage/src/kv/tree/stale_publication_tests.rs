//! Delayed historical readers must not evict current checkpoint validation.

use super::*;
use std::sync::{Mutex, mpsc};
use std::time::Duration;

struct HeadReadGate {
    object: ObjectId,
    entered: mpsc::SyncSender<()>,
    release: mpsc::Receiver<()>,
}

struct RootCommitGate {
    entered: mpsc::SyncSender<RootState>,
    release: mpsc::Receiver<()>,
}

struct GatedEngine {
    measured: MeasuringEngine,
    gate: Mutex<Option<HeadReadGate>>,
    committed_root: Mutex<Option<RootCommitGate>>,
}

impl GatedEngine {
    fn new() -> Self {
        Self {
            measured: MeasuringEngine::new(),
            gate: Mutex::new(None),
            committed_root: Mutex::new(None),
        }
    }

    fn gate_once(&self, object: ObjectId) -> (mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        let (entered, receiver) = mpsc::sync_channel(1);
        let (release, released) = mpsc::sync_channel(1);
        let mut gate = self.gate.lock().unwrap();
        assert!(gate.is_none());
        *gate = Some(HeadReadGate {
            object,
            entered,
            release: released,
        });
        (receiver, release)
    }

    // Arm immediately before the root commit controlled by the test.
    fn gate_next_root_commit(&self) -> (mpsc::Receiver<RootState>, mpsc::SyncSender<()>) {
        let (entered, receiver) = mpsc::sync_channel(1);
        let (release, released) = mpsc::sync_channel(1);
        let mut gate = self.committed_root.lock().unwrap();
        assert!(gate.is_none());
        *gate = Some(RootCommitGate {
            entered,
            release: released,
        });
        (receiver, release)
    }

    fn pause_committed_root(&self, root: RootState) {
        let gate = self.committed_root.lock().unwrap().take();
        if let Some(gate) = gate {
            // Underlying admission already returned: no engine/cache/gate lock
            // is held while newer foreground operations publish their roots.
            gate.entered.send(root).unwrap();
            gate.release.recv_timeout(Duration::from_secs(30)).unwrap();
        }
    }

    fn wait_if_gated(&self, object: ObjectId) {
        let gate = {
            let mut gate = self.gate.lock().unwrap();
            if gate.as_ref().is_some_and(|gate| gate.object == object) {
                gate.take()
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            // No engine/cache/gate mutex remains held across this explicit interleaving.
            gate.entered.send(()).unwrap();
            gate.release.recv_timeout(Duration::from_secs(30)).unwrap();
        }
    }
}

impl KvProjectionEngine<String> for GatedEngine {
    fn identify_kv_object(&self, record: &ObjectRecord) -> ObjectId {
        self.measured.identify_kv_object(record)
    }

    fn current_kv_root(&self, principal: &String) -> Result<Option<RootState>, KvProjectionError> {
        self.measured.current_kv_root(principal)
    }

    fn load_kv_object(&self, object: ObjectId) -> Result<Option<ObjectRecord>, KvProjectionError> {
        self.wait_if_gated(object);
        self.measured.load_kv_object(object)
    }

    fn snapshot_kv_root(
        &self,
        principal: &String,
    ) -> Result<Option<RootSnapshot>, KvProjectionError> {
        self.measured.snapshot_kv_root(principal)
    }

    fn commit_kv_root(
        &self,
        transaction: RootTransaction<String>,
    ) -> Result<CommitOutcome, KvProjectionError> {
        let outcome = self.measured.commit_kv_root(transaction)?;
        self.pause_committed_root(outcome.root());
        Ok(outcome)
    }

    fn flush_kv(&self) -> Result<(), KvProjectionError> {
        self.measured.flush_kv()
    }
}

type GatedStore = TreeKvStore<String, TestIdentity, Resolver, GatedEngine>;

struct SnapshotRead {
    release: Option<mpsc::SyncSender<()>>,
    reader: Option<std::thread::JoinHandle<StorageResult<Option<Vec<u8>>>>>,
}

impl SnapshotRead {
    fn finish(mut self) -> StorageResult<Option<Vec<u8>>> {
        self.release.take().unwrap().send(()).unwrap();
        self.reader.take().unwrap().join().unwrap()
    }
}

impl Drop for SnapshotRead {
    fn drop(&mut self) {
        // Release and join the owned reader even when a writer assertion fails.
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[tokio::test]
async fn captured_delta_read_keeps_only_its_own_projection_until_completion() {
    let owner = "alice".to_owned();
    let namespace = "alice:capsule:ownership";
    let engine = Arc::new(GatedEngine::new());
    let store = Arc::new(GatedStore::from_engine(Arc::clone(&engine), Resolver));
    // Below automatic checkpoint admission: the test orders the sole checkpoint.
    let mut seed = 0x12ab_56cd_90ef_3412;
    let original: Vec<u8> = (0..512 * 1024)
        .map(|_| next(&mut seed).to_le_bytes()[0])
        .collect();
    store
        .set(namespace, "graph", original.clone())
        .await
        .unwrap();
    let root = engine.measured.inner.root(&owner).unwrap();
    let (entered, release) = engine.gate_once(root.commit);
    let reader_store = Arc::clone(&store);
    let reader = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(reader_store.get(namespace, "graph"))
    });
    let reader = SnapshotRead {
        release: Some(release),
        reader: Some(reader),
    };
    // Root capture precedes this blocked commit-object load. Publication may
    // now replace the shared owner cache, but must not discard this read's pin.
    entered.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(store.checkpoint_for_test(owner.clone()).unwrap());
    let checkpoint = store.cached_checkpoint_for_test(&owner);
    engine
        .measured
        .loaded_chunk_bytes
        .store(0, Ordering::Relaxed);
    assert_eq!(reader.finish().unwrap(), Some(original));
    assert_eq!(
        engine.measured.loaded_chunk_bytes.load(Ordering::Relaxed),
        0,
        "a captured warm delta must not reconstruct its evicted overlay"
    );
    assert_eq!(store.cached_checkpoint_for_test(&owner), checkpoint);
    store.close().await.unwrap();
}

#[tokio::test]
async fn purging_an_owner_fences_a_delayed_snapshot_at_the_same_root() {
    let owner = "alice".to_owned();
    let namespace = "alice:capsule:ownership";
    let engine = Arc::new(GatedEngine::new());
    let head = {
        let initial = GatedStore::from_engine(Arc::clone(&engine), Resolver);
        initial
            .set(namespace, "graph", b"retained".to_vec())
            .await
            .unwrap();
        assert!(initial.checkpoint_for_test(owner.clone()).unwrap());
        initial.cached_checkpoint_for_test(&owner).0.unwrap()
    };
    let root = engine.measured.inner.root(&owner).unwrap();
    let store = Arc::new(GatedStore::from_engine(Arc::clone(&engine), Resolver));
    let (entered, release) = engine.gate_once(head);
    let reader_store = Arc::clone(&store);
    let reader = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(reader_store.get(namespace, "graph"))
    });
    let reader = SnapshotRead {
        release: Some(release),
        reader: Some(reader),
    };

    // The read has captured the old epoch and is decoding its own checkpoint.
    entered.recv_timeout(Duration::from_secs(30)).unwrap();
    let cache = store.validation_cache();
    let catalogs = parking_lot::Mutex::new(std::collections::BTreeMap::new());
    cache.forget_owner(&owner, &catalogs);
    assert_eq!(reader.finish().unwrap(), Some(b"retained".to_vec()));
    assert_eq!(engine.measured.inner.root(&owner), Some(root));
    assert_eq!(store.cached_checkpoint_for_test(&owner), (None, None));

    // A fresh reader can still validate and publish for this unchanged root.
    assert_eq!(
        store.get(namespace, "graph").await.unwrap(),
        Some(b"retained".to_vec())
    );
    assert_eq!(store.cached_checkpoint_for_test(&owner).0, Some(head));
}

#[tokio::test]
async fn delayed_snapshot_read_cannot_evict_newer_checkpoint_validation() {
    let owner = "alice".to_owned();
    let namespace = "alice:capsule:ownership";
    let engine = Arc::new(GatedEngine::new());
    // Remain below automatic checkpoint admission; only explicit real checkpoints run.
    let mut seed = 0x12ab_56cd_90ef_3412;
    let original: Vec<u8> = (0..512 * 1024)
        .map(|_| next(&mut seed).to_le_bytes()[0])
        .collect();
    let mut replacement = original.clone();
    replacement[200_000..204_096].fill(0x55);
    let checkpoint_a = {
        let initial = GatedStore::from_engine(Arc::clone(&engine), Resolver);
        initial
            .set(namespace, "graph", original.clone())
            .await
            .unwrap();
        assert!(initial.checkpoint_for_test(owner.clone()).unwrap());
        initial.cached_checkpoint_for_test(&owner)
    };
    let head_a = checkpoint_a.0.expect("checkpoint A must have a head");
    assert!(checkpoint_a.1.is_some());
    // A fresh adapter is genuinely cold; no fake cache insertion/clearing causes the miss.
    let store = Arc::new(GatedStore::from_engine(Arc::clone(&engine), Resolver));
    let (entered, release) = engine.gate_once(head_a);
    let reader_store = Arc::clone(&store);
    let reader = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(reader_store.get(namespace, "graph"))
    });
    let reader = SnapshotRead {
        release: Some(release),
        reader: Some(reader),
    };
    // This bounded receive is a failure deadline, not the race trigger. The one-shot gate
    // proves the reader captured root A and is paused before decoding its NamespaceMap.
    entered.recv_timeout(Duration::from_secs(30)).unwrap();
    store
        .set(namespace, "graph", replacement.clone())
        .await
        .unwrap();
    assert!(store.checkpoint_for_test(owner.clone()).unwrap());
    let root_b = engine.measured.inner.root(&owner).unwrap();
    let checkpoint_b = store.cached_checkpoint_for_test(&owner);
    assert_ne!(checkpoint_b.0, checkpoint_a.0);
    assert_ne!(checkpoint_b.1, checkpoint_a.1);
    assert!(checkpoint_b.0.is_some() && checkpoint_b.1.is_some());
    assert_eq!(reader.finish().unwrap(), Some(original));
    assert_eq!(engine.measured.inner.root(&owner), Some(root_b));
    let after_old_reader = store.cached_checkpoint_for_test(&owner);
    engine
        .measured
        .loaded_chunk_bytes
        .store(0, Ordering::Relaxed);
    assert_eq!(
        store.get(namespace, "graph").await.unwrap(),
        Some(replacement.clone())
    );
    let loaded = engine.measured.loaded_chunk_bytes.load(Ordering::Relaxed);
    assert_eq!(
        after_old_reader, checkpoint_b,
        "historical read replaced B's validation; next B read loaded {loaded} chunk bytes"
    );
    assert_eq!(
        loaded,
        replacement.len() as u64,
        "a warm checkpoint read must traverse content once, without a discarded validating read"
    );
    assert_eq!(engine.measured.inner.root(&owner), Some(root_b));
    store.close().await.unwrap();
}

struct CheckpointPublication {
    release: Option<mpsc::SyncSender<()>>,
    worker: Option<std::thread::JoinHandle<StorageResult<bool>>>,
}

impl CheckpointPublication {
    fn finish(mut self) -> StorageResult<bool> {
        self.release.take().unwrap().send(()).unwrap();
        self.worker.take().unwrap().join().unwrap()
    }
}

impl Drop for CheckpointPublication {
    fn drop(&mut self) {
        // Unblock and join the owned checkpoint even if a B assertion unwinds.
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[tokio::test]
async fn delayed_successful_checkpoint_cannot_evict_newer_checkpoint_validation() {
    let owner = "alice".to_owned();
    let namespace = "alice:capsule:ownership";
    let engine = Arc::new(GatedEngine::new());
    let store = Arc::new(GatedStore::from_engine(Arc::clone(&engine), Resolver));
    // Below automatic checkpoint threshold: A is the sole commit after arming.
    let mut seed = 0x12ab_56cd_90ef_3412;
    let original: Vec<u8> = (0..512 * 1024)
        .map(|_| next(&mut seed).to_le_bytes()[0])
        .collect();
    let mut replacement = original.clone();
    replacement[200_000..204_096].fill(0x55);
    store.set(namespace, "graph", original).await.unwrap();
    let seed_root = engine.measured.inner.root(&owner).unwrap();
    let (entered, release) = engine.gate_next_root_commit();
    let checkpoint_store = Arc::clone(&store);
    let checkpoint_owner = owner.clone();
    let worker = std::thread::spawn(move || checkpoint_store.checkpoint_for_test(checkpoint_owner));
    let checkpoint = CheckpointPublication {
        release: Some(release),
        worker: Some(worker),
    };
    // Notification is sent only after real A admission succeeds and its lock
    // is released; return to the adapter's cache publisher remains gated.
    let root_a = entered.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_ne!(root_a, seed_root);
    assert_eq!(engine.measured.inner.root(&owner), Some(root_a));
    store
        .set(namespace, "graph", replacement.clone())
        .await
        .unwrap();
    assert!(store.checkpoint_for_test(owner.clone()).unwrap());
    let root_b = engine.measured.inner.root(&owner).unwrap();
    let checkpoint_b = store.cached_checkpoint_for_test(&owner);
    assert_ne!(root_b, root_a);
    assert!(checkpoint_b.0.is_some() && checkpoint_b.1.is_some());
    assert!(
        checkpoint.finish().unwrap(),
        "A committed successfully before B"
    );
    assert_eq!(engine.measured.inner.root(&owner), Some(root_b));
    let after_delayed_a = store.cached_checkpoint_for_test(&owner);
    engine
        .measured
        .loaded_chunk_bytes
        .store(0, Ordering::Relaxed);
    assert_eq!(
        store.get(namespace, "graph").await.unwrap(),
        Some(replacement.clone())
    );
    let loaded = engine.measured.loaded_chunk_bytes.load(Ordering::Relaxed);
    assert_eq!(
        after_delayed_a, checkpoint_b,
        "late successful A checkpoint evicted B validation; B get loaded {loaded} bytes"
    );
    assert_eq!(
        loaded,
        replacement.len() as u64,
        "B read must traverse chunks once"
    );
    assert_eq!(engine.measured.inner.root(&owner), Some(root_b));
    store.close().await.unwrap();
}

#[tokio::test]
async fn admitted_write_retains_permit_after_waiter_is_cancelled() {
    check_cancelled_waiter(false).await;
}

#[tokio::test]
async fn admitted_batch_retains_permit_after_waiter_is_cancelled() {
    check_cancelled_waiter(true).await;
}

async fn check_cancelled_waiter(batch: bool) {
    use crate::kv::{KvBatchMutation, KvEntryKey, KvMutationBatch, KvWriteAdmission};

    struct Permit(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for Permit {
        fn drop(&mut self) {
            if let Some(dropped) = self.0.take() {
                let _ = dropped.send(());
            }
        }
    }

    let namespace = "alice:capsule:credentials";
    let key = "__secret:provider";
    let engine = Arc::new(GatedEngine::new());
    let store = Arc::new(GatedStore::from_engine(Arc::clone(&engine), Resolver));
    store.set(namespace, key, b"old".to_vec()).await.unwrap();
    let (entered, release) = engine.gate_next_root_commit();
    let (dropped, mut dropped_receiver) = tokio::sync::oneshot::channel();
    let writer = Arc::clone(&store);
    let waiter = tokio::spawn(async move {
        let admit: KvWriteAdmission = Box::new(move || Some(Box::new(Permit(Some(dropped)))));
        if batch {
            let batch = KvMutationBatch::new(
                [],
                [KvBatchMutation::Set {
                    key: KvEntryKey::new(namespace, key).unwrap(),
                    value: b"new".to_vec(),
                }],
            )
            .unwrap();
            writer
                .apply_batch_with_admission(&batch, admit)
                .await
                .unwrap();
        } else {
            writer
                .set_with_admission(namespace, key, b"new".to_vec(), admit)
                .await
                .unwrap();
        }
    });
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(30)).unwrap())
        .await
        .unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    let permit_while_blocked = dropped_receiver.try_recv();
    release.send(()).unwrap();

    assert_eq!(
        permit_while_blocked,
        Err(tokio::sync::oneshot::error::TryRecvError::Empty),
    );
    tokio::time::timeout(Duration::from_secs(30), dropped_receiver)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        store.get(namespace, key).await.unwrap(),
        Some(b"new".to_vec())
    );
}
