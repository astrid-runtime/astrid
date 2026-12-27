//! Large evolving values must share unchanged immutable content.
use super::*;

#[tokio::test]
async fn local_edit_to_large_value_does_not_retain_another_full_blob() {
    let engine = Arc::new(MeasuringEngine::new());
    let store = TreeKvStore::<String, TestIdentity, Resolver, MeasuringEngine>::from_engine(
        engine.clone(),
        Resolver,
    );
    let mut seed = 0x12ab_56cd_90ef_3412;
    let original: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|_| next(&mut seed).to_le_bytes()[0])
        .collect();
    store
        .set("alice:capsule:ownership", "graph", original.clone())
        .await
        .unwrap();
    let before = settled_admission_census(&engine).await;
    let old_root = engine.inner.root(&"alice".to_owned()).unwrap();
    let old_snapshot = engine.inner.snapshot(&"alice".to_owned()).unwrap().unwrap();
    let mut edited = original.clone();
    edited.splice(3_000_000..3_000_000, [0x55; 4096]);
    assert!(
        store
            .compare_and_swap(
                "alice:capsule:ownership",
                "graph",
                Some(&original),
                edited.clone()
            )
            .await
            .unwrap()
    );
    assert_eq!(
        store.get("alice:capsule:ownership", "graph").await.unwrap(),
        Some(edited)
    );
    assert_ne!(engine.inner.root(&"alice".to_owned()), Some(old_root));
    for (id, record) in old_snapshot.records() {
        assert_eq!(
            engine.inner.object(*id).as_ref(),
            Some(record),
            "history object {id:?} changed"
        );
    }
    let after = settled_admission_census(&engine).await;
    let appended = after.logical_wire_growth(&before);
    eprintln!(
        "existing_bytes={} inserted_bytes=4096 admitted_logical_wire_bytes={appended}",
        original.len()
    );
    assert!(
        appended < original.len() as u64 / 4,
        "local insertion retained {appended} new bytes for an {}-byte existing value",
        original.len()
    );
}

#[tokio::test]
async fn failed_cas_and_quota_cannot_admit_chunked_content() {
    use crate::kv::KvQuotaResolver;
    let engine = Arc::new(InMemoryEngine::new(TestIdentity));
    let quota: Arc<dyn KvQuotaResolver<String>> = Arc::new(|_: &String| Ok(Some(600_000)));
    let store = TreeKvStore::<String, TestIdentity, Resolver, _>::from_engine_with_quota(
        engine.clone(),
        Resolver,
        quota,
    );
    let original = vec![0x42; 512 * 1024];
    store
        .set("alice:capsule:ownership", "graph", original.clone())
        .await
        .unwrap();
    drain_checkpoint_tasks(&engine).await;
    let count = engine.object_count();
    let root = engine.root(&"alice".to_owned());
    assert!(
        !store
            .compare_and_swap(
                "alice:capsule:ownership",
                "graph",
                Some(b"wrong"),
                vec![0x55; 512 * 1024]
            )
            .await
            .unwrap()
    );
    assert!(
        store
            .set("alice:capsule:ownership", "graph", vec![0x55; 700_000])
            .await
            .is_err()
    );
    assert_eq!(engine.object_count(), count);
    assert_eq!(engine.root(&"alice".to_owned()), root);
    assert_eq!(
        store.get("alice:capsule:ownership", "graph").await.unwrap(),
        Some(original)
    );
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn chunked_values_survive_durable_reopen_and_checkpoint() {
    let directory = tempfile::tempdir().unwrap();
    let original = vec![0x42; 512 * 1024];
    let mut edited = original.clone();
    edited.splice(250_000..250_000, [0x55; 4096]);
    {
        let engine = Arc::new(
            DurableEngine::open(
                directory.path(),
                TestIdentity,
                Utf8Codec,
                RecoveryLimits::process_addressable(),
            )
            .unwrap(),
        );
        let store = TreeKvStore::<String, TestIdentity, Resolver, _>::from_engine(engine, Resolver);
        store
            .set("alice:capsule:ownership", "graph", original.clone())
            .await
            .unwrap();
        assert!(
            store
                .compare_and_swap(
                    "alice:capsule:ownership",
                    "graph",
                    Some(&original),
                    edited.clone()
                )
                .await
                .unwrap()
        );
        assert!(store.checkpoint_for_test("alice".to_owned()).unwrap());
        store.close().await.unwrap();
    }
    let engine = Arc::new(
        DurableEngine::open(
            directory.path(),
            TestIdentity,
            Utf8Codec,
            RecoveryLimits::process_addressable(),
        )
        .unwrap(),
    );
    let store = TreeKvStore::<String, TestIdentity, Resolver, _>::from_engine(engine, Resolver);
    assert_eq!(
        store.get("alice:capsule:ownership", "graph").await.unwrap(),
        Some(edited)
    );
    assert_eq!(
        store.get("bob:capsule:ownership", "graph").await.unwrap(),
        None
    );
    store.close().await.unwrap();
}

#[tokio::test]
async fn checkpoint_reuses_unchanged_chunked_values() {
    let engine = Arc::new(MeasuringEngine::new());
    let store =
        TreeKvStore::<String, TestIdentity, Resolver, _>::from_engine(engine.clone(), Resolver);
    let namespace = "alice:capsule:ownership";
    let original = vec![0x42; 512 * 1024];
    store
        .set(namespace, "large", original.clone())
        .await
        .unwrap();
    store
        .set(namespace, "updated", b"old".to_vec())
        .await
        .unwrap();
    store
        .set(namespace, "deleted", b"old".to_vec())
        .await
        .unwrap();
    assert!(store.checkpoint_for_test("alice".to_owned()).unwrap());
    store
        .set(namespace, "updated", b"new".to_vec())
        .await
        .unwrap();
    store
        .set(namespace, "updated", b"latest".to_vec())
        .await
        .unwrap();
    assert!(store.delete(namespace, "deleted").await.unwrap());
    engine.identified_chunk_bytes.store(0, Ordering::Relaxed);

    assert!(store.checkpoint_for_test("alice".to_owned()).unwrap());
    assert_eq!(
        engine.identified_chunk_bytes.load(Ordering::Relaxed),
        0,
        "metadata checkpoint must reuse admitted immutable content instead of rebuilding chunks"
    );
    assert_eq!(store.get(namespace, "large").await.unwrap(), Some(original));
    assert_eq!(
        store.get(namespace, "updated").await.unwrap(),
        Some(b"latest".to_vec())
    );
    assert_eq!(store.get(namespace, "deleted").await.unwrap(), None);
    assert!(store.delete(namespace, "large").await.unwrap());
    assert!(store.delete(namespace, "updated").await.unwrap());
    assert!(store.checkpoint_for_test("alice".to_owned()).unwrap());
    assert_eq!(store.get(namespace, "large").await.unwrap(), None);
    assert_eq!(store.get(namespace, "updated").await.unwrap(), None);
    assert_eq!(store.list_keys(namespace).await.unwrap().len(), 0);
    store.close().await.unwrap();
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn named_identity_creation_survives_abrupt_exit_as_one_batch() {
    use crate::{IdentityStore, KvIdentityStore, ScopedKvStore};

    /// Where the child run opens its store. Named so it cannot be mistaken
    /// for an operator setting.
    const CHILD_ROOT: &str = "ASTRID_NAMED_IDENTITY_BATCH_FIXTURE";
    /// Set only on the child run. A shell that carries `CHILD_ROOT` alone must
    /// not make a developer's test binary exit.
    const CHILD_RUN: &str = "ASTRID_NAMED_IDENTITY_BATCH_FIXTURE_RUN";
    /// A filter, not an exact name, so a move of this module does not make the
    /// child run zero tests.
    const TEST: &str = "named_identity_creation_survives_abrupt_exit_as_one_batch";
    const COMMITTED: i32 = 76;

    let open = |root: &std::path::Path| {
        let engine = Arc::new(
            DurableEngine::open(
                root,
                TestIdentity,
                Utf8Codec,
                RecoveryLimits::process_addressable(),
            )
            .unwrap(),
        );
        let backend: Arc<dyn crate::KvStore> =
            Arc::new(
                TreeKvStore::<String, TestIdentity, Resolver, _>::from_engine(engine, Resolver),
            );
        let scope = ScopedKvStore::new(Arc::clone(&backend), "alice:capsule:identity").unwrap();
        (KvIdentityStore::new(scope), backend)
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    if std::env::var_os(CHILD_RUN).is_some() {
        let path = std::env::var_os(CHILD_ROOT).expect("child root");
        runtime.block_on(async {
            let (store, _backend) = open(std::path::Path::new(&path));
            store.create_user(Some("named fixture")).await.unwrap();
            // Do not run destructors, checkpoint, or close the store.
            std::process::exit(COMMITTED);
        });
    }
    let temp = tempfile::tempdir().unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([TEST])
        .env(CHILD_ROOT, temp.path())
        .env(CHILD_RUN, "1")
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(COMMITTED),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );

    runtime.block_on(async {
        let (store, backend) = open(temp.path());
        let from_name = store
            .get_user_by_name("named fixture")
            .await
            .unwrap()
            .unwrap();
        let from_id = store.get_user(from_name.id).await.unwrap().unwrap();
        assert_eq!(from_name.id, from_id.id);
        assert_eq!(from_id.display_name.as_deref(), Some("named fixture"));
        backend.close().await.unwrap();
    });
}
