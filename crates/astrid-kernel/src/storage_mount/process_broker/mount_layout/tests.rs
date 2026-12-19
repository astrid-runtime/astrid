use super::create_process_mount_root;

#[test]
fn process_mount_root_refuses_to_adopt_a_retained_directory() {
    let process_root = tempfile::tempdir().unwrap();
    let projection = uuid::Uuid::new_v4();
    let retained = create_process_mount_root(process_root.path(), projection).unwrap();
    let record = retained.join("launch-custody.json");
    std::fs::write(&record, b"retained launch").unwrap();

    let error = create_process_mount_root(process_root.path(), projection).unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&record).unwrap(), b"retained launch");
    assert!(create_process_mount_root(process_root.path(), uuid::Uuid::new_v4()).is_ok());
}
