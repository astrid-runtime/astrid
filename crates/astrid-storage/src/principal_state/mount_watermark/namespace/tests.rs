use super::*;
use astrid_core::platform_fs::ensure_private_directory;

#[test]
fn native_namespace_reopen_preserves_exclusive_store_binding() {
    let directory = tempfile::tempdir().unwrap();
    let registry = directory.path().join("registry");
    let original = directory.path().join("original");
    let replacement = directory.path().join("replacement");
    for path in [&registry, &original, &replacement] {
        ensure_private_directory(path).unwrap();
    }
    let owner = private_directory_identity(&original).unwrap();
    let other = private_directory_identity(&replacement).unwrap();
    let watermark = MountWatermark::initial(7).unwrap();

    let registry = MountNamespaceRegistry::open(&registry).unwrap();
    assert!(registry.verify(watermark, owner).is_err());
    registry.claim(7, owner).unwrap();
    assert_eq!(
        registry.claim(7, other).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists,
    );

    let registry = MountNamespaceRegistry::open(&registry.root).unwrap();
    registry.verify(watermark, owner).unwrap();
    assert!(registry.verify(watermark, other).is_err());
}
