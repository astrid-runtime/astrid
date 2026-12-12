use super::*;

fn rule(principal: AclPrincipal, directory: bool) -> AclRule {
    AclRule {
        principal,
        access: AclAccess::AllowFullControl,
        inheritance: if directory {
            AclInheritance::Children
        } else {
            AclInheritance::None
        },
    }
}

#[test]
fn private_acl_requires_exact_principal_set_and_protection() {
    let rules = [
        rule(AclPrincipal::CurrentUser, true),
        rule(AclPrincipal::LocalSystem, true),
        rule(AclPrincipal::Administrators, true),
    ];
    assert!(acl_rules_are_private(true, true, true, &rules));
    assert!(!acl_rules_are_private(true, false, true, &rules));
    assert!(!acl_rules_are_private(true, true, false, &rules));
}

#[test]
fn private_acl_rejects_extra_or_weakened_entries() {
    let mut rules = vec![
        rule(AclPrincipal::CurrentUser, false),
        rule(AclPrincipal::LocalSystem, false),
        rule(AclPrincipal::Administrators, false),
    ];
    assert!(acl_rules_are_private(false, true, true, &rules));

    rules.push(rule(AclPrincipal::Other, false));
    assert!(!acl_rules_are_private(false, true, true, &rules));
    rules.pop();

    rules[0].access = AclAccess::Other;
    assert!(!acl_rules_are_private(false, true, true, &rules));
    rules[0].access = AclAccess::AllowFullControl;
    rules[0].inheritance = AclInheritance::InheritedOrOther;
    assert!(!acl_rules_are_private(false, true, true, &rules));
}

#[test]
fn private_acl_distinguishes_file_and_directory_inheritance() {
    let directory_rules = [
        rule(AclPrincipal::CurrentUser, true),
        rule(AclPrincipal::LocalSystem, true),
        rule(AclPrincipal::Administrators, true),
    ];
    assert!(!acl_rules_are_private(false, true, true, &directory_rules));

    let file_rules = [
        rule(AclPrincipal::CurrentUser, false),
        rule(AclPrincipal::LocalSystem, false),
        rule(AclPrincipal::Administrators, false),
    ];
    assert!(!acl_rules_are_private(true, true, true, &file_rules));
}

#[cfg(unix)]
#[test]
fn unix_private_atomic_write_repairs_permissive_replacement() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("secret");
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(validate_private_file(&path).is_err());

    atomic_write_private_file(&path, b"new").unwrap();

    assert_eq!(std::fs::read(&path).unwrap(), b"new");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(validate_private_file(&path).is_ok());
}

#[cfg(unix)]
#[test]
fn unix_private_file_validation_rejects_external_hard_links() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let volume = root.path().join("astrid.volume");
    let external = root.path().join("external.volume");
    std::fs::write(&volume, b"durable media").unwrap();
    std::fs::set_permissions(&volume, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&volume, &external).unwrap();

    let error = validate_private_file(&volume)
        .expect_err("durable media with a second link must fail closed");
    assert!(error.to_string().contains("2 links"), "{error}");

    std::fs::remove_file(&external).unwrap();
    assert!(validate_private_file(&volume).is_ok());
}

#[cfg(unix)]
#[test]
fn unix_private_directory_validation_rejects_permissive_modes() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(validate_private_directory(root.path()).is_err());

    ensure_private_directory(root.path()).unwrap();
    assert!(validate_private_directory(root.path()).is_ok());
    assert_eq!(
        std::fs::metadata(root.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_private_paths_do_not_use_macos_system_aliases() {
    let path = PathBuf::from("/tmp/astrid-private");

    assert_eq!(normalize_unix_system_alias(path.clone()), path);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_private_paths_resolve_system_tmp_alias() {
    assert_eq!(
        normalize_unix_system_alias(PathBuf::from("/tmp/astrid-private")),
        PathBuf::from("/private/tmp/astrid-private")
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_private_file_validation_rejects_and_restriction_removes_extended_acl() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("secret");
    std::fs::write(&path, b"secret").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let status = std::process::Command::new("/bin/chmod")
        .arg("+a")
        .arg("everyone allow read")
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());

    assert!(validate_private_file(&path).is_err());
    restrict_private_file(&path).unwrap();
    assert!(validate_private_file(&path).is_ok());
}

#[cfg(unix)]
#[test]
fn unix_private_directory_creation_rejects_redirected_components() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let redirect = root.path().join("redirect");
    symlink(outside.path(), &redirect).unwrap();

    assert!(ensure_private_directory(&redirect.join("private")).is_err());
    assert!(verify_no_redirects(&redirect).is_err());
    assert!(!outside.path().join("private").exists());
}

#[cfg(unix)]
#[test]
fn unix_redirect_validation_accepts_regular_leaf_files_but_not_symlinks() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("intent");
    let redirect = root.path().join("redirect");
    std::fs::write(&file, b"intent").unwrap();
    symlink(&file, &redirect).unwrap();

    verify_no_redirects(&file).unwrap();
    assert!(verify_no_redirects(&redirect).is_err());
}

#[test]
fn exclusive_private_directory_creation_refuses_existing_names() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("private");
    create_private_directory(&path).unwrap();
    validate_private_directory(&path).unwrap();
    std::fs::write(path.join("preserved"), b"original").unwrap();
    assert_eq!(
        create_private_directory(&path).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(path.join("preserved")).unwrap(), b"original");
}

#[cfg(unix)]
#[test]
fn private_record_read_requires_the_named_parent_to_exist() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("private");
    super::ensure_private_directory(&root).unwrap();
    super::atomic_write_private_file(&root.join("receipt"), b"ancestor").unwrap();

    let error =
        super::read_private_file_with_directory_identity(&root.join("missing").join("receipt"), 64)
            .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a private mount namespace with CAP_SYS_ADMIN"]
fn bind_mount_private_record_read_rejects_a_mounted_leaf() {
    use super::mount_fixtures::{BindMount, require_private_namespace};

    require_private_namespace();
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("private");
    super::ensure_private_directory(&root).unwrap();
    let receipt = root.join("receipt");
    super::atomic_write_private_file(&receipt, b"expected").unwrap();
    assert_eq!(
        super::read_private_file_with_directory_identity(&receipt, 64)
            .unwrap()
            .1,
        b"expected"
    );
    let _mount = BindMount::attach(&receipt).unwrap();
    assert!(super::read_private_file_with_directory_identity(&receipt, 64).is_err());
}

#[cfg(unix)]
#[test]
fn private_observations_require_the_named_directory() {
    let scratch = tempfile::tempdir().unwrap();
    let parent = scratch.path().join("private");
    ensure_private_directory(&parent).unwrap();
    ensure_private_directory(&parent.join("child")).unwrap();
    let parent_id = private_directory_identity(&parent).unwrap();
    let child_id = private_directory_identity(&parent.join("child")).unwrap();
    let missing = parent.join("missing");

    assert_eq!(
        private_directory_identity(&missing).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        observe_private_directory_inventory(&missing, parent_id, &["child"])
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        observe_private_child_directory(&missing, parent_id, "child", child_id)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
}
