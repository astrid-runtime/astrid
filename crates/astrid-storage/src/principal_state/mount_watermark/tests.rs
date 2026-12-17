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
    drop(store);

    let reopened = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    assert_eq!(reopened.mount_watermark().await.unwrap(), Some(next));
}

#[test]
fn mount_watermark_refuses_malformed_records() {
    assert!(MountWatermark::decode(&[0; 15]).is_err());
    assert!(MountWatermark::decode(&[0xff; 16]).is_err());
    let maximum = MountWatermark {
        namespace: NAMESPACE_LIMIT - 1,
        sequence: u64::MAX,
    };
    assert_eq!(MountWatermark::decode(&maximum.encode()).unwrap(), maximum);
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
