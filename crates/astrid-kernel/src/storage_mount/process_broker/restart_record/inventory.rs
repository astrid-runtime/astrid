use super::*;

#[test]
fn restart_rejects_an_unrecorded_root_entry() {
    let directory = tempfile::tempdir().unwrap();
    let projection = uuid::Uuid::new_v4();
    let root = directory.path().join(projection.simple().to_string());
    astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
    let layout = prepare_test_layout(&root);
    record_launch(&root, projection, 42, "daemon", &layout).unwrap();
    let record = read_launch(&root).unwrap();
    assert!(!record.root_inventory_matches(&root));
    for role in [ProviderRole::Owner, ProviderRole::Workspace] {
        std::fs::write(root.join(role.receipt_name()), b"fixture").unwrap();
    }
    assert!(record.root_inventory_matches(&root));
    let extra = root.join("unrecorded");
    std::fs::write(&extra, b"retain").unwrap();
    assert!(!record.root_inventory_matches(&root));
    assert_eq!(std::fs::read(extra).unwrap(), b"retain");
}
