use super::*;
use crate::principal_state::{open_runtime_principal_store, runtime_tests::unlimited_quota};
use astrid_core::dirs::AstridHome;

#[tokio::test]
async fn mount_watermark_compares_namespace_and_survives_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("home"));
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    assert_eq!(store.mount_watermark().await.unwrap(), None);
    assert!(store.initialize_mount_watermark(7).await.unwrap());
    assert!(!store.initialize_mount_watermark(9).await.unwrap());
    assert_eq!(
        store
            .advance_mount_watermark(MountWatermark::initial(9).unwrap())
            .await
            .unwrap(),
        None,
    );
    let initial = store.mount_watermark().await.unwrap().unwrap();
    let next = store
        .advance_mount_watermark(initial)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((next.namespace(), next.sequence()), (7, 1));
    assert_eq!(store.advance_mount_watermark(initial).await.unwrap(), None);
    let owner = crate::principal_state::StateOwner::System;
    let watermark_root = store.engine.root(&owner).unwrap().unwrap();
    store
        .kv
        .set(
            "system:identity",
            "mount-recovery-test",
            b"unrelated".to_vec(),
        )
        .await
        .unwrap();
    let committed_root = store.engine.root(&owner).unwrap().unwrap();
    assert!(committed_root.generation > watermark_root.generation);
    drop(store);

    let reopened = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let recovered_root = reopened.engine.root(&owner).unwrap().unwrap();
    assert_eq!(recovered_root, committed_root);
    let cache = reopened.runtime_kv.validation_cache();
    // Store open has already loaded the identity namespace through System.
    assert!(cache.cached_owners_for_test().contains(&owner));
    let before_warm = cache.tree_validation_invocations_for_test();
    let warmed = reopened.startup_mount_watermark().await.unwrap();
    let warmed_point = reopened
        .runtime_kv
        .read_owner_point(owner, "system:control:mount-watermark", "sequence-v1")
        .await
        .unwrap();
    assert_eq!(warmed, (Some(recovered_root), Some(next)));
    assert_eq!(cache.tree_validation_invocations_for_test(), before_warm);

    cache.forget_owner(&owner, reopened.content.validated_catalogs());
    assert!(!cache.cached_owners_for_test().contains(&owner));
    let before = cache.tree_validation_invocations_for_test();

    let (root, watermark) = reopened.startup_mount_watermark().await.unwrap();
    assert_eq!((root, watermark), warmed);
    assert!(cache.tree_validation_invocations_for_test() > before);
    assert!(cache.cached_owners_for_test().contains(&owner));
    let after_cold = cache.tree_validation_invocations_for_test();
    assert_eq!(
        reopened.startup_mount_watermark().await.unwrap(),
        (root, watermark),
    );
    assert_eq!(cache.tree_validation_invocations_for_test(), after_cold);
    assert_eq!(reopened.mount_watermark().await.unwrap(), Some(next));
    let (selected, row) = reopened
        .runtime_kv
        .read_owner_point(
            crate::principal_state::StateOwner::System,
            "system:control:mount-watermark",
            "sequence-v1",
        )
        .await
        .unwrap();
    assert!(root.is_some());
    assert_eq!(root, selected);
    assert_eq!(
        (selected, row.as_ref()),
        (warmed_point.0, warmed_point.1.as_ref())
    );
    assert_eq!(row, Some(next.encode()));
    assert_eq!(watermark, Some(next));
}

#[tokio::test]
async fn mount_watermark_survives_system_checkpoint_and_cold_reopen() {
    use crate::principal_state::StateOwner;

    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("home"));
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    assert!(store.initialize_mount_watermark(7).await.unwrap());
    let initial = store.mount_watermark().await.unwrap().unwrap();
    let reserved = store
        .advance_mount_watermark(initial)
        .await
        .unwrap()
        .unwrap();
    let owner = StateOwner::System;
    let prior_root = store.engine.root(&owner).unwrap().unwrap();
    assert!(store.runtime_kv.delta_depth_for_test(owner).unwrap() > 0);

    assert!(
        store
            .runtime_kv
            .checkpoint_before_compaction(owner)
            .unwrap()
    );
    assert_eq!(store.runtime_kv.delta_depth_for_test(owner).unwrap(), 0);
    let checkpoint_root = store.engine.root(&owner).unwrap().unwrap();
    assert!(checkpoint_root.generation > prior_root.generation);
    assert_ne!(checkpoint_root.commit, prior_root.commit);
    assert_eq!(
        store.startup_mount_watermark().await.unwrap(),
        (Some(checkpoint_root), Some(reserved)),
    );
    store.engine.close().unwrap();
    drop(store);

    let reopened = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let cache = reopened.runtime_kv.validation_cache();
    cache.forget_owner(&owner, reopened.content.validated_catalogs());
    assert_eq!(
        reopened.startup_mount_watermark().await.unwrap(),
        (Some(checkpoint_root), Some(reserved)),
    );
    assert_eq!(reopened.runtime_kv.delta_depth_for_test(owner).unwrap(), 0);
    reopened.engine.close().unwrap();
}

#[tokio::test]
async fn startup_watermark_rejects_stale_root_with_or_without_a_row() {
    use crate::principal_state::StateOwner;

    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("home"));
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let absent = store.read_mount_watermark_point().await.unwrap();
    assert!(absent.1.is_none());

    assert!(store.initialize_mount_watermark(7).await.unwrap());
    let present = store.read_mount_watermark_point().await.unwrap();
    let initial = MountWatermark::decode_row(present.1.clone())
        .unwrap()
        .unwrap();
    assert!(
        store
            .advance_mount_watermark(initial)
            .await
            .unwrap()
            .is_some()
    );
    let expected = store.engine.root(&StateOwner::System).unwrap();
    assert_ne!(absent.0, expected);
    assert_ne!(present.0, expected);

    for stale in [absent, present] {
        assert_eq!(
            codec::admit_startup_watermark(
                expected,
                Ok(stale),
                "missing startup root",
                "stale startup observation",
                |_| -> Result<Option<MountWatermark>, &str> {
                    panic!("startup must reject a stale root before decoding its row")
                },
            ),
            Err("stale startup observation"),
        );
    }
    let current = store.startup_mount_watermark().await.unwrap();
    assert_eq!(current.0, expected);
    assert_eq!(current.1.unwrap().sequence(), 1);
}

#[test]
fn mount_watermark_refuses_malformed_records() {
    assert_eq!(MountWatermark::decode_row(None).unwrap(), None);
    assert!(MountWatermark::decode_row(Some(vec![0; 15])).is_err());
    assert!(MountWatermark::decode_row(Some(vec![0xff; 16])).is_err());
    let maximum = MountWatermark {
        namespace: NAMESPACE_LIMIT - 1,
        sequence: u64::MAX,
    };
    assert_eq!(
        MountWatermark::decode_row(Some(maximum.encode())).unwrap(),
        Some(maximum)
    );
}

#[tokio::test]
async fn system_content_publication_preserves_the_mount_watermark() {
    use crate::filesystem::AstridFilesystem;
    use crate::principal_state::StateOwner;

    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("home"));
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    assert!(store.initialize_mount_watermark(7).await.unwrap());
    let before = store.mount_watermark().await.unwrap().unwrap();
    let committed = store
        .advance_mount_watermark(before)
        .await
        .unwrap()
        .unwrap();
    let content = AstridFilesystem::new(store.content(), StateOwner::System);
    let path = crate::FilesystemPath::new("mount-watermark-peer").unwrap();
    content.write(&path, b"system content").unwrap();
    assert_eq!(store.mount_watermark().await.unwrap(), Some(committed));
    drop(content);
    drop(store);

    let reopened = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    assert_eq!(reopened.mount_watermark().await.unwrap(), Some(committed));
}

#[test]
fn acknowledged_watermark_and_system_content_survive_process_exit() {
    const CHILD_ROOT: &str = "ASTRID_MOUNT_WATERMARK_CRASH_FIXTURE_ROOT";
    const CHILD_CHECKPOINT: &str = "ASTRID_MOUNT_WATERMARK_CRASH_FIXTURE_CHECKPOINT";
    const ACKNOWLEDGED: i32 = 77;
    const CONTENT: &[u8] = b"acknowledged";
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        runtime.block_on(async {
            let home = AstridHome::from_path(std::path::Path::new(&root));
            let store = open_runtime_principal_store(&home, unlimited_quota())
                .await
                .unwrap();
            assert!(store.initialize_mount_watermark(7).await.unwrap());
            let initial = store.mount_watermark().await.unwrap().unwrap();
            let committed = store
                .advance_mount_watermark(initial)
                .await
                .unwrap()
                .unwrap();
            assert_eq!((committed.namespace(), committed.sequence()), (7, 1));
            let content = crate::AstridFilesystem::new(store.content(), crate::StateOwner::System);
            let path = crate::FilesystemPath::new("mount-crash-peer").unwrap();
            content.write(&path, CONTENT).unwrap();
            if std::env::var_os(CHILD_CHECKPOINT).is_some() {
                assert!(
                    store
                        .runtime_kv
                        .checkpoint_before_compaction(crate::StateOwner::System)
                        .unwrap()
                );
                assert_eq!(
                    store
                        .runtime_kv
                        .delta_depth_for_test(crate::StateOwner::System)
                        .unwrap(),
                    0,
                );
            }
            std::process::exit(ACKNOWLEDGED);
        });
    }

    let test = concat!(
        module_path!(),
        "::acknowledged_watermark_and_system_content_survive_process_exit"
    )
    .strip_prefix(concat!(env!("CARGO_CRATE_NAME"), "::"))
    .unwrap();
    for checkpoint in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path().join("home"));
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", test])
            .env(CHILD_ROOT, home.root())
            .env_remove(CHILD_CHECKPOINT);
        if checkpoint {
            child.env(CHILD_CHECKPOINT, "1");
        }
        let output = child.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(ACKNOWLEDGED),
            "checkpoint={checkpoint}\nsubprocess stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        runtime.block_on(async {
            let store = open_runtime_principal_store(&home, unlimited_quota())
                .await
                .unwrap();
            let owner = crate::StateOwner::System;
            let selected = store.engine.root(&owner).unwrap().unwrap();
            let cache = store.runtime_kv.validation_cache();
            cache.forget_owner(&owner, store.content.validated_catalogs());
            let (root, recovered) = store.startup_mount_watermark().await.unwrap();
            assert_eq!(root, Some(selected));
            let recovered = recovered.unwrap();
            assert_eq!((recovered.namespace(), recovered.sequence()), (7, 1));
            let depth = store.runtime_kv.delta_depth_for_test(owner).unwrap();
            assert_eq!(depth == 0, checkpoint);
            let content = crate::AstridFilesystem::new(store.content(), owner);
            let path = crate::FilesystemPath::new("mount-crash-peer").unwrap();
            assert_eq!(
                content.read(&path, 0, CONTENT.len() as u64).unwrap(),
                CONTENT
            );
        });
    }
}
