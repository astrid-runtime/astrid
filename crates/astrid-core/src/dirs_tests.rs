//! Tests for `dirs.rs`. Split out to keep `dirs.rs` under the 1000-line CI
//! threshold. Included via `#[path]` from its sibling.

use super::*;

fn migration_target() -> LayoutMigrationTarget {
    LayoutMigrationTarget::new("test-store/3;state-owner-codec/2", "test-binary/1").unwrap()
}

#[test]
fn receipt_path_decoder_round_trips_portable_bytes() {
    let encoded = b"/tmp/astrid.volume".to_vec();

    let decoded = dirs_layout::decode_layout_receipt_path_for_test(encoded.clone())
        .expect("portable path bytes must decode");

    assert_eq!(decoded.as_encoded_bytes(), encoded);
}

#[cfg(unix)]
#[test]
fn receipt_path_decoder_preserves_non_utf8_unix_bytes() {
    let encoded = b"/tmp/astrid-\xff.volume".to_vec();

    let decoded = dirs_layout::decode_layout_receipt_path_for_test(encoded.clone())
        .expect("Unix path bytes must decode without normalization");

    assert_eq!(decoded.as_encoded_bytes(), encoded);
}

#[cfg(not(unix))]
#[test]
fn receipt_path_decoder_rejects_nonportable_bytes() {
    let error = dirs_layout::decode_layout_receipt_path_for_test(vec![0xff])
        .expect_err("non-UTF-8 receipt bytes must fail closed");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("not portable UTF-8"));
}

#[cfg(not(windows))]
fn write_released_legacy_store(home: &AstridHome, bytes: &[u8]) -> PathBuf {
    let manifest = home.state_db_path().join("manifest");
    std::fs::create_dir_all(&manifest).unwrap();
    let file = manifest.join("00000000000000000001.manifest");
    std::fs::write(&file, bytes).unwrap();
    file
}

#[cfg(not(windows))]
fn write_test_storage_volume(home: &AstridHome, bytes: &[u8]) {
    std::fs::write(home.storage_volume_path(), bytes).unwrap();
}

fn test_home_root(dir: &tempfile::TempDir) -> PathBuf {
    #[cfg(windows)]
    {
        dir.path().join("astrid-home")
    }
    #[cfg(not(windows))]
    {
        dir.path().to_path_buf()
    }
}

#[test]
fn storage_volume_path_is_canonical_media() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));

    assert_eq!(
        home.storage_volume_path(),
        home.root().join("astrid.volume")
    );
    assert_ne!(
        home.storage_volume_path(),
        home.legacy_storage_volume_path()
    );
    assert_ne!(
        home.storage_volume_path(),
        home.retired_root_storage_volume_path()
    );
    assert!(!home.storage_volume_path().starts_with(home.var_dir()));
}

fn parent_traversal_path() -> String {
    #[cfg(windows)]
    {
        r"C:\tmp\..\etc".to_owned()
    }
    #[cfg(not(windows))]
    {
        "/tmp/../etc".to_owned()
    }
}

fn absolute_test_home() -> String {
    #[cfg(windows)]
    {
        r"C:\Users\astrid-test".to_owned()
    }
    #[cfg(not(windows))]
    {
        std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_owned())
    }
}

// ── AstridHome resolution ────────────────────────────────────────

#[test]
fn test_astrid_home_resolve_with_env() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let path_str = path.to_string_lossy().to_string();

    let home = AstridHome::resolve_with_env(Some(path_str), None).unwrap();
    assert_eq!(home.root(), path);
}

#[test]
fn test_astrid_home_resolve_default() {
    let home_val = absolute_test_home();
    let home = AstridHome::resolve_with_env(None, Some(home_val.clone())).unwrap();
    let expected = PathBuf::from(home_val).join(".astrid");
    assert_eq!(home.root(), expected);
}

#[test]
fn test_astrid_home_rejects_traversal_in_astrid_home() {
    let result = AstridHome::resolve_with_env(Some(parent_traversal_path()), None);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("'..'"),
        "expected path traversal error, got: {err}"
    );
}

#[test]
fn test_astrid_home_rejects_traversal_in_home() {
    let result = AstridHome::resolve_with_env(None, Some(parent_traversal_path()));
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("'..'"),
        "expected path traversal error, got: {err}"
    );
}

#[test]
fn test_astrid_home_rejects_relative_env() {
    let result = AstridHome::resolve_with_env(Some("relative/path".to_string()), None);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("absolute"));
}

#[test]
fn test_astrid_home_rejects_empty_env() {
    let result = AstridHome::resolve_with_env(Some(String::new()), None);
    assert!(result.is_err());
}

#[test]
fn test_astrid_home_rejects_relative_home() {
    let result = AstridHome::resolve_with_env(None, Some("relative/path".to_string()));
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("absolute"));
}

// ── AstridHome ensure ────────────────────────────────────────────

#[test]
fn test_astrid_home_ensure_does_not_create_parallel_state_tree() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();

    assert!(home.root().is_dir());
    assert!(!home.etc_dir().exists());
    assert!(!home.hooks_dir().exists());
    assert!(!home.var_dir().exists());
    assert!(!home.run_dir().exists());
    assert!(!home.log_dir().exists());
    assert!(!home.keys_dir().exists());
    assert!(!home.secrets_dir().exists());
    assert!(!home.bin_dir().exists());
    assert!(!home.wit_dir().exists());
    // `home/` is a legacy import source and is not recreated on a fresh v2
    // boot. It is created only when an upgrade fixture explicitly provides it.
    assert!(!home.home_dir().exists());
    assert!(!home.content_staging_path().exists());
    assert!(!home.migrations_dir().exists());
    assert!(!home.cow_dir().exists());
    assert!(!home.root().join("srv").exists());
}

#[test]
fn test_fresh_ensure_writes_no_layout_sentinel() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();

    let version_path = home.etc_dir().join("layout-version");
    assert!(!version_path.exists());
    assert_eq!(
        home.layout_version().unwrap(),
        None,
        "fresh authority is established by verified astrid.volume, not a sidecar"
    );
}

#[test]
fn test_astrid_home_ensure_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    home.ensure().unwrap(); // second call should not fail
}

#[test]
fn pre_volume_runtime_key_bootstrap_admits_repeated_ensure() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    crate::platform_fs::ensure_private_directory(&home.keys_dir()).unwrap();

    home.ensure().unwrap();
    std::fs::write(home.runtime_key_path(), b"bootstrap-key").unwrap();
    crate::platform_fs::restrict_private_file(&home.runtime_key_path()).unwrap();
    home.ensure().unwrap();

    assert!(!home.storage_volume_path().exists());
    assert_eq!(
        std::fs::read(home.runtime_key_path()).unwrap(),
        b"bootstrap-key"
    );
}

#[test]
fn pre_volume_runtime_key_bootstrap_rejects_extra_entry() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    crate::platform_fs::ensure_private_directory(&home.keys_dir()).unwrap();
    let extra = home.keys_dir().join("operator.pub");
    std::fs::write(&extra, b"unadmitted").unwrap();
    crate::platform_fs::restrict_private_file(&extra).unwrap();

    let error = home.ensure().unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("fresh runtime-key bootstrap"));
    assert_eq!(std::fs::read(extra).unwrap(), b"unadmitted");
}

#[test]
fn stopped_volume_rejects_runtime_key_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    std::fs::write(home.storage_volume_path(), b"stopped-volume").unwrap();
    crate::platform_fs::restrict_private_file(&home.storage_volume_path()).unwrap();
    crate::platform_fs::ensure_private_directory(&home.keys_dir()).unwrap();

    let error = home.ensure().unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(home.storage_volume_path().exists());
    assert!(home.keys_dir().exists());
}

#[cfg(unix)]
#[test]
fn pre_volume_runtime_key_bootstrap_rejects_unsafe_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    crate::platform_fs::ensure_private_directory(&home.keys_dir()).unwrap();
    std::fs::set_permissions(home.keys_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        home.ensure().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    crate::platform_fs::ensure_private_directory(&home.keys_dir()).unwrap();
    std::fs::write(home.runtime_key_path(), b"bootstrap-key").unwrap();
    std::fs::set_permissions(
        home.runtime_key_path(),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_eq!(
        home.ensure().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn test_fresh_home_restart_does_not_recreate_legacy_secret_dir() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    assert!(!home.secrets_dir().exists());
    home.ensure().unwrap();
    assert!(!home.secrets_dir().exists());
}

#[test]
fn test_nonempty_home_without_layout_sentinel_is_refused_without_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    let legacy = home.var_dir().join("state.db");
    crate::platform_fs::ensure_private_directory(&legacy).unwrap();
    std::fs::write(legacy.join("legacy"), b"preserve-me").unwrap();

    let error = home.ensure().unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!home.layout_version_path().exists());
    assert_eq!(
        std::fs::read(legacy.join("legacy")).unwrap(),
        b"preserve-me"
    );
    assert!(!home.root().join("srv").exists());
}

#[cfg(unix)]
#[test]
fn volume_only_stopped_root_admits_restart_without_layout_sentinel() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    std::fs::create_dir_all(home.root()).unwrap();
    std::fs::write(home.storage_volume_path(), b"stopped-volume").unwrap();
    std::fs::set_permissions(
        home.storage_volume_path(),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    home.ensure().unwrap();

    assert_eq!(
        home.layout_version().unwrap(),
        None,
        "volume authority does not need a host layout sentinel"
    );
    assert_eq!(
        std::fs::read(home.storage_volume_path()).unwrap(),
        b"stopped-volume"
    );
}

#[cfg(unix)]
#[test]
fn non_volume_stopped_sidecars_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    for relative in [
        "bin", "etc", "keys", "log", "run", "trust", "var", "volume", "extra",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(test_home_root(&dir));
        std::fs::create_dir_all(home.root()).unwrap();
        std::fs::write(home.storage_volume_path(), b"stopped-volume").unwrap();
        std::fs::set_permissions(
            home.storage_volume_path(),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let sidecar = home.root().join(relative);
        std::fs::create_dir_all(&sidecar).unwrap();

        let error = home.ensure().unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{relative}");
        assert!(sidecar.exists(), "{relative} was mutated");
    }
}

#[test]
fn test_layout_version_requires_canonical_exact_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), b"1\n").unwrap();

    let error = home.ensure().unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!home.var_dir().exists());
}

#[test]
fn test_astrid_home_rejects_unknown_layout_before_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), "999").unwrap();

    let error = home.ensure().unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!home.var_dir().exists());
    assert_eq!(
        std::fs::read_to_string(home.layout_version_path()).unwrap(),
        "999"
    );
}

#[test]
fn test_layout_v1_is_not_committed_until_store_and_ownership_finish() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();

    home.ensure().unwrap();

    assert_eq!(
        std::fs::read_to_string(home.layout_version_path()).unwrap(),
        LEGACY_LAYOUT_VERSION
    );
    assert!(!home.root().join("srv").exists());
    assert!(!home.migrations_dir().exists());
}

#[cfg(not(windows))]
#[test]
fn test_layout_v1_completion_preserves_private_home_without_served_projections() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    let preserved = home
        .principal_home(&PrincipalId::default())
        .root()
        .join("note");
    std::fs::create_dir_all(preserved.parent().unwrap()).unwrap();
    std::fs::write(&preserved, b"released-home-bytes").unwrap();
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();

    assert_eq!(std::fs::read(&preserved).unwrap(), b"released-home-bytes");
    assert!(!home.root().join("srv").exists());
    assert!(
        home.migrations_dir()
            .join("layout-v1-to-v2.intent")
            .is_file()
    );
    assert!(
        home.migrations_dir()
            .join("layout-v1-to-v2.complete")
            .is_file()
    );
    assert_eq!(
        std::fs::read_to_string(home.layout_version_path()).unwrap(),
        LAYOUT_VERSION
    );
    home.complete_layout_v2(&migration_target()).unwrap();
}

#[cfg(not(windows))]
#[test]
fn test_layout_migration_records_are_canonical_and_content_bound() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    write_released_legacy_store(&home, b"legacy-bytes");
    std::fs::create_dir_all(home.principal_store_path()).unwrap();
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();

    let intent_path = home.migrations_dir().join("layout-v1-to-v2.intent");
    let receipt_path = home.migrations_dir().join("layout-v1-to-v2.complete");
    let intent = std::fs::read(&intent_path).unwrap();
    let receipt = std::fs::read(&receipt_path).unwrap();
    assert_eq!(intent.last(), Some(&b'\n'));
    let value: serde_json::Value = serde_json::from_slice(&intent).unwrap();
    let receipt_value: serde_json::Value = serde_json::from_slice(&receipt).unwrap();
    assert_eq!(value["schema"], 1);
    assert_eq!(value["material"]["source"]["entries"], 2);
    assert_eq!(value["material"]["source"]["bytes"], 12);
    assert_eq!(
        value["material"]["target_store_format"],
        "test-store/3;state-owner-codec/2"
    );
    assert_eq!(value["transaction_id"].as_str().unwrap().len(), 64);
    assert_eq!(receipt_value["intent"], value);
    assert_eq!(receipt_value["transaction_id"], value["transaction_id"]);
    assert!(receipt_value.get("fleet_uids").is_none());
    assert!(!home.state_db_path().exists());

    home.complete_layout_v2(&migration_target()).unwrap();
    assert_eq!(std::fs::read(intent_path).unwrap(), intent);
}

#[cfg(unix)]
#[test]
fn test_layout_migration_rejects_redirected_destination_before_intent() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    symlink(outside.path(), home.principal_store_path()).unwrap();

    let error = home
        .begin_layout_v2_migration(&migration_target())
        .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!home.migrations_dir().exists());
    assert_eq!(
        std::fs::read_to_string(home.layout_version_path()).unwrap(),
        LEGACY_LAYOUT_VERSION
    );
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
}

#[cfg(not(windows))]
#[test]
fn test_layout_migration_rejects_unreleased_legacy_shape_before_intent() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    std::fs::create_dir_all(home.state_db_path()).unwrap();
    let unexpected = home.state_db_path().join("operator-notes.txt");
    std::fs::write(&unexpected, b"do-not-delete").unwrap();

    let error = home
        .begin_layout_v2_migration(&migration_target())
        .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("unexpected entry"), "{error}");
    assert_eq!(std::fs::read(&unexpected).unwrap(), b"do-not-delete");
    assert!(!home.migrations_dir().exists());
    assert_eq!(
        std::fs::read_to_string(home.layout_version_path()).unwrap(),
        LEGACY_LAYOUT_VERSION
    );
}

#[cfg(windows)]
#[test]
fn test_windows_layout_one_requires_explicit_developer_import() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();

    let error = home
        .begin_layout_v2_migration(&migration_target())
        .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(!home.migrations_dir().exists());
    assert_eq!(
        std::fs::read_to_string(home.layout_version_path()).unwrap(),
        LEGACY_LAYOUT_VERSION
    );
}

#[cfg(unix)]
#[test]
fn test_layout_v1_completion_removes_verified_legacy_store() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    let legacy_file = write_released_legacy_store(&home, b"legacy");

    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();

    assert!(!legacy_file.exists());
    assert!(!home.state_db_path().exists());
}

#[cfg(not(windows))]
#[test]
fn test_layout_migration_accepts_regular_finder_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    write_released_legacy_store(&home, b"legacy");
    for relative in [".DS_Store", "manifest/.DS_Store"] {
        std::fs::write(home.state_db_path().join(relative), b"Finder metadata").unwrap();
    }

    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();
    assert!(!home.state_db_path().exists());
    home.complete_layout_v2(&migration_target()).unwrap();
    assert_eq!(
        std::fs::read(home.storage_volume_path()).unwrap(),
        b"test-volume"
    );
}

#[cfg(not(windows))]
#[test]
fn test_layout_retirement_accepts_finder_metadata_added_after_cutover() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    write_released_legacy_store(&home, b"legacy");
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();
    let receipt_path = home.migrations_dir().join("layout-v1-to-v2.complete");
    let receipt = std::fs::read(&receipt_path).unwrap();

    // Recreate an interrupted retirement, with Finder touching the tree
    // after the durable cutover. The original receipt must remain unchanged.
    write_released_legacy_store(&home, b"legacy");
    std::fs::write(home.state_db_path().join(".DS_Store"), b"new metadata").unwrap();
    home.ensure().unwrap();
    home.complete_layout_v2(&migration_target()).unwrap();
    assert!(!home.state_db_path().exists());
    assert_eq!(std::fs::read(receipt_path).unwrap(), receipt);
    assert_eq!(
        std::fs::read(home.storage_volume_path()).unwrap(),
        b"test-volume"
    );
}

#[cfg(unix)]
#[test]
fn test_layout_migration_rejects_redirected_or_directory_finder_metadata() {
    for directory in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(test_home_root(&dir));
        crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
        std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
        home.ensure().unwrap();
        let legacy = write_released_legacy_store(&home, b"preserve-me");
        let metadata = home.state_db_path().join(".DS_Store");
        if directory {
            std::fs::create_dir(&metadata).unwrap();
        } else {
            std::fs::write(outside.path().join("keep"), b"outside").unwrap();
            std::os::unix::fs::symlink(outside.path().join("keep"), &metadata).unwrap();
        }
        assert!(home.begin_layout_v2_migration(&migration_target()).is_err());
        assert_eq!(std::fs::read(legacy).unwrap(), b"preserve-me");
        assert!(!home.migrations_dir().exists());
        if !directory {
            assert_eq!(
                std::fs::read(outside.path().join("keep")).unwrap(),
                b"outside"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn test_layout_v2_startup_defers_interrupted_legacy_retirement_to_kernel_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    write_released_legacy_store(&home, b"legacy");
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();

    // Recreate the exact post-sentinel/pre-retirement crash shape. The
    // directory bootstrap must retain both sources because only the kernel's
    // global component ledger can authorize post-barrier retirement.
    write_released_legacy_store(&home, b"legacy");
    let legacy_cow_file = home.cow_dir().join("workspace").join("merged");
    std::fs::create_dir_all(legacy_cow_file.parent().unwrap()).unwrap();
    std::fs::write(&legacy_cow_file, b"disposable-cow-bytes").unwrap();
    home.ensure().unwrap();

    assert!(home.state_db_path().exists());
    assert!(home.cow_dir().exists());
    home.ensure().unwrap();
    assert!(home.state_db_path().exists());
    assert!(home.cow_dir().exists());
}

#[cfg(unix)]
#[test]
fn test_layout_v2_ensure_rejects_fresh_regular_cow_sidecar_without_deleting_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    assert!(!home.cow_dir().exists());

    let nested_file = home.cow_dir().join("capsule").join("merged").join("file");
    std::fs::create_dir_all(nested_file.parent().unwrap()).unwrap();
    std::fs::write(&nested_file, b"legacy workspace bytes").unwrap();

    let error = home.ensure().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("unadmitted entry"));
    assert_eq!(
        std::fs::read(&nested_file).unwrap(),
        b"legacy workspace bytes"
    );
}

#[cfg(unix)]
#[test]
fn test_layout_v2_ensure_rejects_but_does_not_delete_legacy_cow_symlink() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("must-survive");
    std::fs::write(&outside_file, b"outside bytes").unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();

    symlink(outside.path(), home.cow_dir()).unwrap();

    let error = home.ensure().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("unadmitted entry"));
    assert_eq!(std::fs::read(outside_file).unwrap(), b"outside bytes");
    assert!(
        std::fs::symlink_metadata(home.cow_dir())
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[cfg(unix)]
#[test]
fn test_layout_v2_ensure_rejects_but_does_not_delete_legacy_cow_special_entry() {
    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    let retained = home.cow_dir().join("workspace").join("retained");
    std::fs::create_dir_all(retained.parent().unwrap()).unwrap();
    std::fs::write(&retained, b"must survive rejection").unwrap();
    let fifo = home.cow_dir().join("workspace").join("unsafe.fifo");
    mkfifo(&fifo, Mode::from_bits_truncate(0o600)).unwrap();

    let error = home.ensure().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("unadmitted entry"));
    assert_eq!(std::fs::read(retained).unwrap(), b"must survive rejection");
    assert!(fifo.exists());
    assert!(home.cow_dir().exists());
}

#[test]
fn runtime_principal_scratch_is_cleared_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    let stale = home.run_dir().join("principals").join("uid-a").join("tmp");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("leftover"), b"ephemeral").unwrap();

    home.clear_runtime_principal_scratch().unwrap();

    assert!(home.run_dir().join("principals").is_dir());
    assert!(!stale.parent().unwrap().exists());
}

#[test]
fn resolved_principal_scratch_clear_does_not_follow_the_live_run_dir() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    let live = home
        .runtime_principal_scratch_root()
        .join("uid-live")
        .join("tmp");
    std::fs::create_dir_all(&live).unwrap();
    std::fs::write(live.join("keep"), b"live").unwrap();

    let captured = tempfile::tempdir().unwrap();
    let captured_root = captured.path().join("principals");
    let stale = captured_root.join("uid-a").join("tmp");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("leftover"), b"ephemeral").unwrap();

    crate::clear_resolved_runtime_principal_scratch(&captured_root).unwrap();

    assert!(captured_root.is_dir());
    assert!(!stale.exists());
    assert_eq!(std::fs::read(live.join("keep")).unwrap(), b"live");
}

#[test]
fn directory_scratch_clear_keeps_a_root_file_and_removes_uid_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("principals");
    let stale = root.join("uid-a").join("tmp");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("leftover"), b"ephemeral").unwrap();
    let host = root.join("scratch.blob");
    std::fs::write(&host, b"host-excluded").unwrap();

    crate::clear_resolved_runtime_principal_directories(&root).unwrap();

    assert_eq!(std::fs::read(&host).unwrap(), b"host-excluded");
    assert!(!stale.exists());
    assert!(root.is_dir());
}

#[cfg(unix)]
#[test]
fn runtime_principal_scratch_rejects_redirects_without_following_or_deleting() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    let principals = home.run_dir().join("principals");
    std::fs::create_dir_all(&principals).unwrap();
    let outside_file = outside.path().join("survive");
    std::fs::write(&outside_file, b"outside").unwrap();
    let redirect = principals.join("uid-a");
    symlink(outside.path(), &redirect).unwrap();

    let error = home.clear_runtime_principal_scratch().unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("redirect"));
    assert_eq!(std::fs::read(outside_file).unwrap(), b"outside");
    assert!(
        std::fs::symlink_metadata(redirect)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[cfg(unix)]
#[test]
fn runtime_principal_scratch_rejects_special_entries_without_partial_delete() {
    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();
    let principal = home.run_dir().join("principals").join("uid-a");
    std::fs::create_dir_all(&principal).unwrap();
    let retained = principal.join("retained");
    std::fs::write(&retained, b"must survive").unwrap();
    let fifo = principal.join("unsafe.fifo");
    mkfifo(&fifo, Mode::from_bits_truncate(0o600)).unwrap();

    let error = home.clear_runtime_principal_scratch().unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("special file"));
    assert_eq!(std::fs::read(retained).unwrap(), b"must survive");
    assert!(fifo.exists());
}

#[cfg(not(windows))]
#[test]
fn test_layout_v2_startup_accepts_live_volume_changes_after_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    write_released_legacy_store(&home, b"legacy");
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"cutover-volume");
    home.complete_layout_v2(&migration_target()).unwrap();
    assert!(!home.state_db_path().exists());

    // The completion receipt records the cutover point, not an immutable
    // identity for the live volume after Astrid begins serving writes.
    write_test_storage_volume(&home, b"live-post-cutover-write");

    home.ensure().unwrap();
    assert_eq!(
        std::fs::read(home.storage_volume_path()).unwrap(),
        b"live-post-cutover-write"
    );
}

#[cfg(not(windows))]
#[test]
fn test_layout_v2_startup_rejects_corrupt_receipt_without_retiring_source() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();
    let surviving = write_released_legacy_store(&home, b"");
    std::fs::write(
        home.migrations_dir().join("layout-v1-to-v2.complete"),
        b"not-json\n",
    )
    .unwrap();

    let error = home.complete_layout_v2(&migration_target()).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(surviving.exists());
    assert!(home.state_db_path().exists());
}

#[cfg(not(windows))]
#[test]
fn test_layout_v2_startup_retires_drifted_source_after_live_volume_change() {
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();
    let surviving = write_released_legacy_store(&home, b"");
    write_test_storage_volume(&home, b"changed-volume");

    home.complete_layout_v2(&migration_target()).unwrap();
    assert!(!surviving.exists());
    assert!(!home.state_db_path().exists());
}

#[cfg(unix)]
#[test]
fn test_layout_v2_startup_rejects_substituted_destination_without_retiring_source() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LEGACY_LAYOUT_VERSION).unwrap();
    home.ensure().unwrap();
    home.begin_layout_v2_migration(&migration_target()).unwrap();
    write_test_storage_volume(&home, b"test-volume");
    home.complete_layout_v2(&migration_target()).unwrap();
    let surviving = write_released_legacy_store(&home, b"");
    let foreign_volume = outside.path().join("foreign.volume");
    std::fs::write(&foreign_volume, b"foreign-volume").unwrap();
    std::fs::remove_file(home.storage_volume_path()).unwrap();
    std::os::unix::fs::symlink(&foreign_volume, home.storage_volume_path()).unwrap();

    let error = home.complete_layout_v2(&migration_target()).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("redirected"), "{error}");
    assert!(surviving.exists());
    assert!(home.state_db_path().exists());
}

#[cfg(unix)]
#[test]
fn test_astrid_home_ensure_sets_private_root_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();

    let root_perms = std::fs::metadata(home.root()).unwrap().permissions();
    assert_eq!(root_perms.mode() & 0o777, 0o700);

    assert_eq!(root_perms.mode() & 0o777, 0o700);
    assert_eq!(std::fs::read_dir(home.root()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn fresh_ensure_private_root_has_no_state_sidecars() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    home.ensure().unwrap();

    let root_perms = std::fs::metadata(home.root()).unwrap().permissions();
    assert_eq!(root_perms.mode() & 0o777, 0o700);
    assert_eq!(std::fs::read_dir(home.root()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn test_astrid_home_ensure_leaves_legacy_secrets_untouched() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(test_home_root(&dir));
    std::fs::create_dir_all(home.secrets_dir()).unwrap();
    crate::platform_fs::ensure_private_directory(&home.etc_dir()).unwrap();
    std::fs::write(home.layout_version_path(), LAYOUT_VERSION).unwrap();
    let secret = home.secrets_dir().join("existing-secret");
    let bytes = b"preserve-these-secret-bytes";
    std::fs::write(&secret, bytes).unwrap();
    std::fs::set_permissions(home.secrets_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();

    home.ensure().unwrap();

    let permissions = std::fs::metadata(home.secrets_dir()).unwrap().permissions();
    // Legacy file-secret roots are an explicit migration source only; a
    // steady-state ensure must not recreate or rewrite their permissions.
    assert_eq!(permissions.mode() & 0o777, 0o755);
    assert_eq!(std::fs::read(secret).unwrap(), bytes);
}

// ── AstridHome path accessors ────────────────────────────────────

#[test]
fn test_astrid_home_fhs_paths() {
    let home = AstridHome::from_path("/tmp/test-astrid");
    let r = "/tmp/test-astrid";

    assert_eq!(home.root(), Path::new(r));
    assert_eq!(home.etc_dir(), PathBuf::from(format!("{r}/etc")));
    assert_eq!(
        home.config_path(),
        PathBuf::from(format!("{r}/etc/config.toml"))
    );
    assert_eq!(
        home.servers_config_path(),
        PathBuf::from(format!("{r}/etc/servers.toml"))
    );
    assert_eq!(
        home.gateway_config_path(),
        PathBuf::from(format!("{r}/etc/gateway.toml"))
    );
    assert_eq!(home.hooks_dir(), PathBuf::from(format!("{r}/etc/hooks")));
    assert_eq!(home.var_dir(), PathBuf::from(format!("{r}/var")));
    assert_eq!(
        home.layout_version_path(),
        PathBuf::from(format!("{r}/etc/layout-version"))
    );
    assert_eq!(
        home.state_db_path(),
        PathBuf::from(format!("{r}/var/state.db"))
    );
    assert_eq!(
        home.principal_store_path(),
        PathBuf::from(format!("{r}/var/principal-store"))
    );
    assert_eq!(
        home.content_staging_path(),
        PathBuf::from(format!("{r}/var/content-staging"))
    );
    assert_eq!(
        home.migrations_dir(),
        PathBuf::from(format!("{r}/var/migrations"))
    );
    assert_eq!(home.run_dir(), PathBuf::from(format!("{r}/run")));
    assert_eq!(
        home.socket_path(),
        PathBuf::from(format!("{r}/run/system.sock"))
    );
    assert_eq!(
        home.token_path(),
        PathBuf::from(format!("{r}/run/system.token"))
    );
    assert_eq!(
        home.ready_path(),
        PathBuf::from(format!("{r}/run/system.ready"))
    );
    assert_eq!(
        home.deferred_db_path(),
        PathBuf::from(format!("{r}/run/deferred.db"))
    );
    assert_eq!(home.log_dir(), PathBuf::from(format!("{r}/log")));
    assert_eq!(home.keys_dir(), PathBuf::from(format!("{r}/keys")));
    assert_eq!(
        home.runtime_key_path(),
        PathBuf::from(format!("{r}/keys/runtime.key"))
    );
    assert_eq!(home.bin_dir(), PathBuf::from(format!("{r}/bin")));
    assert_eq!(home.home_dir(), PathBuf::from(format!("{r}/home")));
}

// ── PrincipalHome ────────────────────────────────────────────────

#[test]
fn test_principal_home_from_astrid_home() {
    let home = AstridHome::from_path("/tmp/test-astrid");
    let principal = PrincipalId::default();
    let ph = home.principal_home(&principal);
    assert_eq!(ph.root(), Path::new("/tmp/test-astrid/home/default"));
}

#[test]
fn test_principal_home_paths() {
    let ph = PrincipalHome::from_path("/tmp/test-astrid/home/alice");
    let r = "/tmp/test-astrid/home/alice";

    assert_eq!(ph.root(), Path::new(r));
    assert_eq!(
        ph.capsules_dir(),
        PathBuf::from(format!("{r}/.local/capsules"))
    );
    assert_eq!(ph.kv_dir(), PathBuf::from(format!("{r}/.local/kv")));
    assert_eq!(ph.log_dir(), PathBuf::from(format!("{r}/.local/log")));
    assert_eq!(ph.audit_dir(), PathBuf::from(format!("{r}/.local/audit")));
    assert_eq!(ph.tokens_dir(), PathBuf::from(format!("{r}/.local/tokens")));
    assert_eq!(ph.tmp_dir(), PathBuf::from(format!("{r}/.local/tmp")));
    assert_eq!(ph.config_dir(), PathBuf::from(format!("{r}/.config")));
    assert_eq!(ph.env_dir(), PathBuf::from(format!("{r}/.config/env")));
}

#[test]
fn test_principal_home_ensure_creates_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let ph = PrincipalHome::from_path(dir.path().join("alice"));
    ph.ensure().unwrap();

    assert!(ph.capsules_dir().exists());
    assert!(ph.kv_dir().exists());
    assert!(ph.log_dir().exists());
    assert!(ph.audit_dir().exists());
    assert!(ph.tokens_dir().exists());
    assert!(ph.tmp_dir().exists());
    assert!(!ph.env_dir().exists());
}

#[cfg(unix)]
#[test]
fn test_principal_home_ensure_sets_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ph = PrincipalHome::from_path(dir.path().join("bob"));
    ph.ensure().unwrap();

    let root_perms = std::fs::metadata(ph.root()).unwrap().permissions();
    assert_eq!(root_perms.mode() & 0o777, 0o700);

    let local_perms = std::fs::metadata(ph.root().join(".local"))
        .unwrap()
        .permissions();
    assert_eq!(local_perms.mode() & 0o777, 0o700);

    assert!(
        !ph.root().join(".config").exists(),
        "fresh principal homes must not recreate the legacy config/env tree"
    );
}

#[test]
fn test_principal_home_ensure_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let ph = PrincipalHome::from_path(dir.path().join("charlie"));
    ph.ensure().unwrap();
    ph.ensure().unwrap(); // second call should not fail
}

// ── WorkspaceDir ─────────────────────────────────────────────────

#[test]
fn workspace_layout_defaults_to_dot_astrid() {
    let layout = WorkspaceLayout::default();
    assert_eq!(layout.state_dir_name(), ".astrid");
    assert_eq!(
        layout.capsules_dir(Path::new("/project")),
        PathBuf::from("/project/.astrid/capsules")
    );
}

#[test]
fn workspace_layout_accepts_one_portable_directory_name() {
    let layout = WorkspaceLayout::new(".alternate-runtime").unwrap();
    assert_eq!(
        layout.config_path(Path::new("/project")),
        PathBuf::from("/project/.alternate-runtime/config.toml")
    );
}

#[test]
fn workspace_layout_rejects_ambiguous_or_unsafe_names() {
    for value in [
        "",
        ".",
        "..",
        "/absolute",
        "nested/path",
        "nested\\path",
        "../escape",
        "name with spaces",
        "drive:name",
        ".trailing.",
        "CON",
        "nul.txt",
        "COM1",
        ".LPT9",
    ] {
        assert!(
            WorkspaceLayout::new(value).is_err(),
            "{value:?} must be rejected"
        );
    }
}

#[test]
fn workspace_selection_identity_covers_root_and_layout() {
    let root_a = tempfile::tempdir().unwrap();
    let root_b = tempfile::tempdir().unwrap();
    let default = WorkspaceLayout::default();
    let alternate = WorkspaceLayout::new(".alternate-runtime").unwrap();

    let selected = workspace_selection_fingerprint(root_a.path(), &default);
    assert_eq!(
        selected,
        workspace_selection_fingerprint(root_a.path(), &default)
    );
    assert_ne!(
        selected,
        workspace_selection_fingerprint(root_a.path(), &alternate)
    );
    assert_ne!(
        selected,
        workspace_selection_fingerprint(root_b.path(), &default)
    );
}

#[test]
fn workspace_selection_accepts_missing_then_real_state_directory() {
    let root = tempfile::tempdir().unwrap();
    let layout = WorkspaceLayout::new(".alternate-runtime").unwrap();
    let selection = layout.resolve(root.path()).unwrap();

    assert!(!selection.state_dir().exists());
    selection.ensure_state_dir().unwrap();
    selection.verify().unwrap();
    assert!(selection.state_dir().is_dir());
    assert_eq!(
        selection.project_root(),
        root.path().canonicalize().unwrap()
    );
}

#[cfg(unix)]
#[test]
fn workspace_selection_rejects_state_directory_symlink_escape() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), root.path().join(".alternate-runtime")).unwrap();

    let error = WorkspaceLayout::new(".alternate-runtime")
        .unwrap()
        .resolve(root.path())
        .unwrap_err();
    assert!(error.to_string().contains("redirect"));
}

#[cfg(unix)]
#[test]
fn workspace_selection_detects_post_selection_symlink_swap() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let layout = WorkspaceLayout::new(".alternate-runtime").unwrap();
    let selection = layout.resolve(root.path()).unwrap();
    selection.ensure_state_dir().unwrap();

    std::fs::remove_dir(selection.state_dir()).unwrap();
    symlink(outside.path(), selection.state_dir()).unwrap();

    assert!(selection.verify().is_err());
    assert!(checked_workspace_selection_fingerprint(root.path(), &layout).is_err());
}

#[cfg(unix)]
#[test]
fn workspace_selection_rejects_redirected_capsule_directory() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let selection = WorkspaceLayout::default().resolve(root.path()).unwrap();
    selection.ensure_state_dir().unwrap();
    symlink(outside.path(), selection.state_dir().join("capsules")).unwrap();

    assert!(selection.capsules_dir().is_err());
    assert!(selection.resolve_directory("capsules/example").is_err());
}

#[cfg(unix)]
#[test]
fn workspace_selection_rejects_persistent_redirects_anywhere_in_checked_trees() {
    use std::os::unix::fs::symlink;

    for relative in [
        "capsules/child",
        "capsules/child/Capsule.toml",
        "capsules/child/meta.json",
        "capsules/child/.env.json",
        "capsules/child/component.wasm",
        "hooks/direct.toml",
    ] {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let selection = WorkspaceLayout::default().resolve(root.path()).unwrap();
        selection.ensure_state_dir().unwrap();
        let redirected = selection.state_dir().join(relative);
        std::fs::create_dir_all(redirected.parent().unwrap()).unwrap();
        if relative == "capsules/child" {
            symlink(outside.path(), &redirected).unwrap();
        } else {
            let outside_file = outside.path().join("outside");
            std::fs::write(&outside_file, b"outside bytes").unwrap();
            symlink(outside_file, &redirected).unwrap();
        }
        let tree = if relative.starts_with("hooks/") {
            "hooks"
        } else {
            "capsules"
        };
        assert!(selection.verify_tree(tree).is_err(), "accepted {relative}");
    }
}

#[cfg(unix)]
#[test]
fn workspace_selection_rejects_redirected_config_file() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    let selection = WorkspaceLayout::default().resolve(root.path()).unwrap();
    selection.ensure_state_dir().unwrap();
    symlink(outside.path(), selection.state_dir().join("config.toml")).unwrap();

    assert!(selection.config_path().is_err());
}

#[test]
fn checked_workspace_fingerprint_binds_state_directory_target() {
    let root = tempfile::tempdir().unwrap();
    let default = WorkspaceLayout::default();
    let alternate = WorkspaceLayout::new(".alternate-runtime").unwrap();

    let default_fingerprint =
        checked_workspace_selection_fingerprint(root.path(), &default).unwrap();
    let alternate_fingerprint =
        checked_workspace_selection_fingerprint(root.path(), &alternate).unwrap();

    assert_ne!(default_fingerprint, alternate_fingerprint);
    assert_eq!(default_fingerprint.len(), 64);
}

#[test]
fn workspace_detect_uses_only_the_selected_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let default_root = dir.path().join("default");
    let alternate_root = default_root.join("nested");
    std::fs::create_dir_all(default_root.join(".astrid")).unwrap();
    std::fs::create_dir_all(alternate_root.join(".alternate-runtime")).unwrap();
    let start = alternate_root.join("src");
    std::fs::create_dir_all(&start).unwrap();

    let alternate = WorkspaceLayout::new(".alternate-runtime").unwrap();
    assert_eq!(
        WorkspaceDir::detect_with_layout(&start, alternate).root(),
        alternate_root
    );
    assert_eq!(WorkspaceDir::detect(&start).root(), default_root);
}

#[test]
fn test_workspace_detect_with_dot_astrid() {
    let dir = tempfile::tempdir().unwrap();
    let astrid_dir = dir.path().join(".astrid");
    std::fs::create_dir(&astrid_dir).unwrap();

    let sub = dir.path().join("src").join("deep");
    std::fs::create_dir_all(&sub).unwrap();

    let ws = WorkspaceDir::detect(&sub);
    assert_eq!(ws.root(), dir.path());
}

#[test]
fn test_workspace_detect_with_git() {
    let dir = tempfile::tempdir().unwrap();
    let git_dir = dir.path().join(".git");
    std::fs::create_dir(&git_dir).unwrap();

    let sub = dir.path().join("src");
    std::fs::create_dir_all(&sub).unwrap();

    let ws = WorkspaceDir::detect(&sub);
    assert_eq!(ws.root(), dir.path());
}

#[test]
fn test_workspace_detect_with_astrid_md() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ASTRID.md"), "# Project").unwrap();

    let sub = dir.path().join("src");
    std::fs::create_dir_all(&sub).unwrap();

    let ws = WorkspaceDir::detect(&sub);
    assert_eq!(ws.root(), dir.path());
}

#[test]
fn test_workspace_detect_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let isolated = dir.path().join("isolated");
    std::fs::create_dir_all(&isolated).unwrap();

    let ws = WorkspaceDir::from_path(&isolated);
    assert_eq!(ws.root(), isolated);
}

#[test]
fn test_workspace_detect_prefers_dot_astrid_over_git() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".astrid")).unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();

    let sub = dir.path().join("src");
    std::fs::create_dir_all(&sub).unwrap();

    let ws = WorkspaceDir::detect(&sub);
    assert_eq!(ws.root(), dir.path());
}

#[test]
fn test_workspace_ensure_creates_dirs_and_id() {
    let dir = tempfile::tempdir().unwrap();
    let ws = WorkspaceDir::from_path(dir.path());
    ws.ensure().unwrap();

    assert!(ws.dot_astrid().exists());
    assert!(ws.workspace_id_path().exists());

    let content = std::fs::read_to_string(ws.workspace_id_path()).unwrap();
    uuid::Uuid::parse_str(content.trim()).expect("workspace-id should be a valid UUID");
}

#[test]
fn test_workspace_id_adopts_existing() {
    let dir = tempfile::tempdir().unwrap();
    let ws = WorkspaceDir::from_path(dir.path());

    crate::platform_fs::ensure_private_directory(&ws.dot_astrid()).unwrap();
    let pre_id = uuid::Uuid::new_v4();
    #[cfg(windows)]
    crate::platform_fs::atomic_write_private_file(
        &ws.workspace_id_path(),
        pre_id.to_string().as_bytes(),
    )
    .unwrap();
    #[cfg(not(windows))]
    std::fs::write(ws.workspace_id_path(), pre_id.to_string()).unwrap();

    let id = ws.workspace_id().unwrap();
    assert_eq!(id, pre_id);
}

#[test]
fn test_workspace_id_stable_across_calls() {
    let dir = tempfile::tempdir().unwrap();
    let ws = WorkspaceDir::from_path(dir.path());
    let id1 = ws.workspace_id().unwrap();
    let id2 = ws.workspace_id().unwrap();
    assert_eq!(id1, id2);
}

#[test]
fn test_workspace_path_accessors() {
    let ws = WorkspaceDir::from_path("/home/user/project");
    assert_eq!(ws.root(), Path::new("/home/user/project"));
    assert_eq!(ws.dot_astrid(), PathBuf::from("/home/user/project/.astrid"));
    assert_eq!(
        ws.capsules_dir(),
        PathBuf::from("/home/user/project/.astrid/capsules")
    );
    assert_eq!(
        ws.workspace_id_path(),
        PathBuf::from("/home/user/project/.astrid/workspace-id")
    );
    assert_eq!(
        ws.instructions_path(),
        PathBuf::from("/home/user/project/.astrid/ASTRID.md")
    );
}

#[test]
fn workspace_path_accessors_use_injected_layout() {
    let layout = WorkspaceLayout::new(".alternate-runtime").unwrap();
    let ws = WorkspaceDir::from_path_with_layout("/home/user/project", layout);
    assert_eq!(
        ws.state_dir(),
        PathBuf::from("/home/user/project/.alternate-runtime")
    );
    assert_eq!(
        ws.capsules_dir(),
        PathBuf::from("/home/user/project/.alternate-runtime/capsules")
    );
    assert_eq!(
        ws.workspace_id_path(),
        PathBuf::from("/home/user/project/.alternate-runtime/workspace-id")
    );
}
