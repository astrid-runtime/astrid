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

#[cfg(not(target_family = "wasm"))]
fn open_durable_identity(root: &std::path::Path) -> crate::KvIdentityStore {
    crate::KvIdentityStore::new(open_durable_identity_scope(root))
}

#[cfg(not(target_family = "wasm"))]
fn open_durable_identity_scope(root: &std::path::Path) -> crate::ScopedKvStore {
    let engine = Arc::new(
        DurableEngine::open(
            root,
            TestIdentity,
            Utf8Codec,
            RecoveryLimits::process_addressable(),
        )
        .unwrap(),
    );
    let backend = TreeKvStore::<String, TestIdentity, Resolver, _>::from_engine(engine, Resolver);
    crate::ScopedKvStore::new(Arc::new(backend), "alice:capsule:identity").unwrap()
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn acknowledged_identity_link_and_unlink_survive_abrupt_exit() {
    use crate::IdentityStore;

    const CHILD: &str = "ASTRID_IDENTITY_LINK_RESTART_FIXTURE";
    const ROOT: &str = "ASTRID_IDENTITY_LINK_RESTART_ROOT";
    const TEST: &str = "kv::tree_tests::chunked_value_tests::acknowledged_identity_link_and_unlink_survive_abrupt_exit";
    const ACKNOWLEDGED: i32 = 77;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    if let Ok(stage) = std::env::var(CHILD) {
        runtime.block_on(async {
            let path = std::env::var_os(ROOT).unwrap();
            let store = open_durable_identity(std::path::Path::new(&path));
            match stage.as_str() {
                "link" => {
                    let subject = store.create_user(Some("link subject")).await.unwrap();
                    let other = store.create_user(Some("other subject")).await.unwrap();
                    store
                        .link("Matrix", "same-id", subject.id, "verified")
                        .await
                        .unwrap();
                    store
                        .link("discord", "same-id", other.id, "fixture")
                        .await
                        .unwrap();
                },
                "unlink" => assert!(store.unlink("Matrix", "same-id").await.unwrap()),
                _ => panic!("unknown identity fixture stage {stage}"),
            }
            // Return only after the native backend acknowledged each mutation.
            std::process::exit(ACKNOWLEDGED);
        });
    }

    let temp = tempfile::tempdir().unwrap();
    let run_child = |stage: &str| {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(CHILD, stage)
            .env(ROOT, temp.path())
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(ACKNOWLEDGED),
            "{stage} fixture: {}",
            String::from_utf8_lossy(&child.stderr)
        );
    };

    run_child("link");
    let subject = runtime.block_on(async {
        let store = open_durable_identity(temp.path());
        let subject = store
            .get_user_by_name("link subject")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            store
                .resolve("Matrix", "same-id")
                .await
                .unwrap()
                .unwrap()
                .id,
            subject.id
        );
        let links = store.list_links(subject.id).await.unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].platform, "matrix");
        assert_eq!(links[0].platform_user_id, "same-id");
        assert_eq!(links[0].astrid_user_id, subject.id);
        assert_eq!(links[0].method, "verified");
        subject.id
    });

    run_child("unlink");
    runtime.block_on(async {
        let store = open_durable_identity(temp.path());
        assert!(store.resolve("Matrix", "same-id").await.unwrap().is_none());
        assert_eq!(store.list_links(subject).await.unwrap().len(), 0);
        assert!(store.get_user(subject).await.unwrap().is_some());
        let other = store
            .get_user_by_name("other subject")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            store
                .resolve("discord", "same-id")
                .await
                .unwrap()
                .unwrap()
                .id,
            other.id
        );
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_related_read_keeps_both_rows_at_one_root() {
    use crate::kv::KvRelatedRead;
    use std::time::Duration;
    use tokio::sync::oneshot;

    let store = Arc::new(
        TreeKvStore::<String, TestIdentity, Resolver, MeasuringEngine>::from_engine(
            Arc::new(MeasuringEngine::new()),
            Resolver,
        ),
    );
    let namespace = "alice:capsule:identity";
    store
        .set(namespace, "link", b"user".to_vec())
        .await
        .unwrap();
    store
        .set(namespace, "user", b"before".to_vec())
        .await
        .unwrap();

    let (entered, paused) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let reader = store.clone();
    let bound = Duration::from_secs(10);
    let pending = tokio::spawn(async move {
        reader
            .get_related(
                namespace,
                "link",
                Box::new(move |row| {
                    let key = std::str::from_utf8(row).unwrap().to_owned();
                    entered.send(()).unwrap();
                    resume.recv_timeout(bound).unwrap();
                    Ok(key)
                }),
            )
            .await
            .unwrap()
    });

    tokio::time::timeout(bound, paused).await.unwrap().unwrap();
    let updated =
        tokio::time::timeout(bound, store.set(namespace, "user", b"after".to_vec())).await;
    release.send(()).unwrap();
    updated.unwrap().unwrap();

    let KvRelatedRead::Found(row) = tokio::time::timeout(bound, pending).await.unwrap().unwrap()
    else {
        panic!("related user was missing from the captured root");
    };
    assert_eq!(row.namespace, namespace);
    assert_eq!(row.key, "user");
    assert_eq!(row.value, b"before");
    assert_eq!(
        store.get(namespace, "user").await.unwrap().unwrap(),
        b"after"
    );
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn identity_native_snapshot_checks_the_selected_user_row() {
    use crate::{IdentityError, IdentityStore, KvIdentityStore};

    let root = tempfile::tempdir().unwrap();
    let scope = open_durable_identity_scope(root.path());
    let store = KvIdentityStore::new(scope.clone());
    let original = store.create_user(Some("original")).await.unwrap();
    let unrelated = store.create_user(Some("unrelated")).await.unwrap();
    store
        .link("matrix", "fixture", original.id, "test")
        .await
        .unwrap();

    assert_eq!(
        store.resolve("matrix", "fixture").await.unwrap(),
        Some(original.clone())
    );
    let unrelated_row = scope
        .get(&format!("user/{}", unrelated.id))
        .await
        .unwrap()
        .unwrap();
    scope
        .set(&format!("user/{}", original.id), unrelated_row)
        .await
        .unwrap();

    assert!(matches!(
        store.resolve("matrix", "fixture").await,
        Err(IdentityError::Storage(error)) if error.contains("does not match address")
    ));
    assert_eq!(store.get_user(unrelated.id).await.unwrap(), Some(unrelated));
}
