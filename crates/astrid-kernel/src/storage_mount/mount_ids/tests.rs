use super::*;

#[test]
fn windows_mount_registry_uses_local_app_data_before_astrid_is_installed() {
    let local_data = tempfile::tempdir().unwrap();
    let default_runtime = local_data.path().join("Astrid").join("Runtime");
    assert_eq!(
        windows_registry_parent(&default_runtime).unwrap(),
        local_data.path()
    );
    assert!(!default_runtime.parent().unwrap().exists());
}
