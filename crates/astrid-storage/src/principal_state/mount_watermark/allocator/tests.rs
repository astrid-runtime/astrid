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
    let second = allocator.reserve().await.unwrap();
    assert_ne!(first, second);
    assert_eq!(second.as_uuid().as_u128() & 0x3fff_ffff_ffff_ffff, 2);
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
