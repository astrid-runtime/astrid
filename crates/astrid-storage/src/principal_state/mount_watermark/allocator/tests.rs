use super::*;
use crate::principal_state::{open_runtime_principal_store, runtime_tests::unlimited_quota};
use astrid_core::dirs::AstridHome;
use astrid_core::platform_fs::ensure_private_directory;

#[tokio::test]
async fn native_mount_allocator_retains_sequence_and_owner_across_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let registry = temp.path().join("registry");
    let different_owner = temp.path().join("different-owner");
    ensure_private_directory(&registry).unwrap();
    ensure_private_directory(&different_owner).unwrap();
    let home = AstridHome::from_path(temp.path().join("home"));
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let allocator = NativeMountAllocator::open(store, &registry, &home)
        .await
        .unwrap();

    assert!(allocator.reserve().await.is_err());
    allocator.enroll(7).await.unwrap();
    let first = allocator.reserve().await.unwrap();
    assert_eq!(first.as_uuid().get_version_num(), 8);
    drop(allocator);

    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let different_home = AstridHome::from_path(different_owner);
    assert!(
        NativeMountAllocator::open(store.clone(), &registry, &different_home)
            .await
            .is_err()
    );
    let allocator = NativeMountAllocator::open(store, &registry, &home)
        .await
        .unwrap();
    let (root, observed) = allocator.store.startup_mount_watermark().await.unwrap();
    let root = root.unwrap();
    let observed = observed.unwrap();
    let higher_floor = MountWatermark {
        namespace: observed.namespace(),
        sequence: observed.sequence() + 1,
    };
    let different_namespace = MountWatermark::initial(observed.namespace() + 1).unwrap();
    for invalid_floor in [higher_floor, different_namespace] {
        assert!(matches!(
            allocator.reserve_from_floor(invalid_floor).await,
            Err(StorageError::Internal(message)) if message == "mount watermark changed namespace or moved backwards"
        ));
        assert_eq!(
            allocator.store.startup_mount_watermark().await.unwrap(),
            (Some(root), Some(observed)),
        );
    }
    let second = allocator.reserve_from_floor(observed).await.unwrap();
    assert_ne!(first, second);
    assert_eq!(second.as_uuid().as_u128() & 0x3fff_ffff_ffff_ffff, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reservations_from_one_startup_floor_issue_distinct_ids() {
    const RESERVATIONS: usize = 16;

    let temp = tempfile::tempdir().unwrap();
    let registry = temp.path().join("registry");
    ensure_private_directory(&registry).unwrap();
    let home = AstridHome::from_path(temp.path().join("home"));
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let allocator = NativeMountAllocator::open(store, &registry, &home)
        .await
        .unwrap();
    allocator.enroll(7).await.unwrap();
    allocator.reserve().await.unwrap();
    drop(allocator);

    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let (root, floor) = store.startup_mount_watermark().await.unwrap();
    assert!(root.is_some());
    let floor = floor.unwrap();
    assert_eq!((floor.namespace(), floor.sequence()), (7, 1));
    let allocator = std::sync::Arc::new(
        NativeMountAllocator::open(store.clone(), &registry, &home)
            .await
            .unwrap(),
    );
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(RESERVATIONS));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..RESERVATIONS {
        let allocator = allocator.clone();
        let start = start.clone();
        tasks.spawn(async move {
            start.wait().await;
            allocator.reserve_from_floor(floor).await.unwrap()
        });
    }
    let mut sequences = std::collections::BTreeSet::new();
    while let Some(result) = tasks.join_next().await {
        let wire = result.unwrap().as_uuid().as_u128();
        assert_eq!((wire >> 80) << 10 | (wire >> 66 & 0x3ff), 7);
        let sequence = (wire & 0x3fff_ffff_ffff_ffff) | (((wire >> 64) & 3) << 62);
        assert!(sequences.insert(sequence));
    }
    assert!(sequences.into_iter().eq(2..=(RESERVATIONS as u128 + 1)));
    let persisted = store.mount_watermark().await.unwrap().unwrap();
    assert_eq!(persisted.namespace(), floor.namespace());
    assert_eq!(persisted.sequence(), floor.sequence() + RESERVATIONS as u64);
}

#[tokio::test]
async fn stale_first_observation_retries_above_the_recovered_floor() {
    let temp = tempfile::tempdir().unwrap();
    let registry = temp.path().join("registry");
    ensure_private_directory(&registry).unwrap();
    let home = AstridHome::from_path(temp.path().join("home"));
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let allocator = NativeMountAllocator::open(store, &registry, &home)
        .await
        .unwrap();
    allocator.enroll(7).await.unwrap();
    allocator.reserve().await.unwrap();
    drop(allocator);

    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let (_, floor) = store.startup_mount_watermark().await.unwrap();
    let floor = floor.unwrap();
    assert_eq!((floor.namespace(), floor.sequence()), (7, 1));
    let allocator = NativeMountAllocator::open(store, &registry, &home)
        .await
        .unwrap();
    let competing = allocator.reserve_from_floor(floor).await.unwrap();
    let advanced = allocator.read_watermark().await.unwrap();
    assert_eq!(advanced.sequence(), 2);
    assert_eq!(competing, encode_mount_id(advanced));

    // Feed the observation taken before the competing reservation into
    // the same loop used by the public entry point. Its first CAS must miss.
    let replacement = allocator.reserve_at_or_above(floor, floor).await.unwrap();
    let persisted = allocator.read_watermark().await.unwrap();
    assert_eq!((persisted.namespace(), persisted.sequence()), (7, 3));
    assert_eq!(replacement, encode_mount_id(persisted));
}

#[test]
fn native_mount_encoding_preserves_all_namespace_and_sequence_bits() {
    let watermark = MountWatermark {
        namespace: super::super::NAMESPACE_LIMIT - 1,
        sequence: u64::MAX,
    };
    let encoded = encode_mount_id(watermark).as_uuid().as_u128();
    assert_eq!(encoded >> 76 & 0xf, 8);
    assert_eq!(encoded >> 62 & 3, 2);
    assert_eq!(
        (encoded >> 80) << 10 | (encoded >> 66 & 0x3ff),
        u128::from(watermark.namespace())
    );
    assert_eq!(
        encoded & 0x3fff_ffff_ffff_ffff | ((encoded >> 64 & 3) << 62),
        u128::from(watermark.sequence())
    );
}
