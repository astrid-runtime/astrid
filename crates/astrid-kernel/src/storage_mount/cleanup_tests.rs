use super::*;

#[test]
fn cleanup_preserves_parent_opened_by_another_lease() {
    use nix::sys::stat::{Mode, mkdirat};

    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("mounts");
    let retiring = root.join("retiring");
    astrid_core::platform_fs::ensure_private_directory(&retiring).unwrap();
    let callback = retiring.join("control.sock");
    let listener = std::os::unix::net::UnixListener::bind(&callback).unwrap();
    std::fs::write(retiring.join(LEASE_MANIFEST_NAME), b"test lease").unwrap();

    // The private-directory walker holds the parent open while creating the
    // next lease. Retiring the last existing lease must not unlink that parent.
    let parent = std::fs::File::open(&root).unwrap();
    drop(listener);
    cleanup_resource(&retiring, &callback);
    assert!(!retiring.exists());
    mkdirat(&parent, "arriving", Mode::S_IRWXU).unwrap();
    assert!(root.join("arriving").is_dir());
    astrid_core::platform_fs::validate_private_directory(&root).unwrap();
}

#[test]
fn failed_mount_manifest_closes_the_prepared_listener_and_cleans_its_socket() {
    let temporary = tempfile::tempdir().unwrap();
    let resource = temporary.path().join("mount");
    std::fs::create_dir(&resource).unwrap();
    let endpoint = resource.join("control.sock");
    let manifest = resource.join(LEASE_MANIFEST_NAME);
    std::fs::create_dir(&manifest).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).unwrap();

    let candidate: io::Result<(_, ())> = lease_authority::reservation::prepare_publication(
        Ok(listener),
        || std::fs::write(&manifest, b"mount receipt"),
        |listener| {
            drop(listener);
            cleanup_resource(&resource, &endpoint);
        },
    );

    assert!(candidate.is_err());
    assert!(!endpoint.exists());
    assert!(
        manifest.is_dir(),
        "rollback must preserve unrelated directory contents"
    );
}
