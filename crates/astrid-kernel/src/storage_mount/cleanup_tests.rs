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

#[tokio::test]
async fn failed_mount_manifest_closes_the_prepared_listener_and_cleans_its_socket() {
    let temporary = tempfile::tempdir().unwrap();
    let resource = temporary.path().join("mount");
    std::fs::create_dir(&resource).unwrap();
    let endpoint = resource.join("control.sock");
    let manifest = resource.join(LEASE_MANIFEST_NAME);
    std::fs::create_dir(&manifest).unwrap();
    let listener = local_transport::bind(&endpoint).unwrap();

    let candidate: io::Result<(_, ())> = lease_authority::reservation::prepare_publication(
        Ok(listener),
        &manifest,
        |path| std::fs::write(path, b"mount receipt"),
        |listener| rollback_private_listener(listener, &resource, &endpoint),
    );

    assert!(candidate.is_err());
    assert!(!endpoint.exists());
    assert!(
        manifest.is_dir(),
        "rollback must preserve unrelated directory contents"
    );
}

#[test]
fn rollback_preserves_a_real_manifest_removal_error() {
    let temporary = tempfile::Builder::new()
        .prefix("astrid-rollback-")
        .tempdir_in("/tmp")
        .unwrap();
    let resource = temporary.path().join("mount");
    astrid_core::platform_fs::ensure_private_directory(&resource).unwrap();
    let endpoint = resource.join("control.sock");
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).unwrap();
    let manifest = resource.join(LEASE_MANIFEST_NAME);
    std::fs::create_dir(&manifest).unwrap();
    drop(listener);

    let (endpoint_removal, directory) =
        listener_preparation::attempt_mount_rollback(&resource, &endpoint);
    let (manifest_removal, root_removal) = directory.unwrap();
    assert!(endpoint_removal.is_ok());
    assert!(manifest_removal.is_err());
    assert_eq!(
        root_removal.unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    assert!(!endpoint.exists());
    assert!(manifest.is_dir());
    assert!(resource.is_dir());

    // Once the obstruction has been resolved, repeating cleanup must treat the
    // already absent endpoint as success and remove only the selected resource.
    std::fs::remove_dir(&manifest).unwrap();
    let (endpoint_retry, directory_retry) =
        listener_preparation::attempt_mount_rollback(&resource, &endpoint);
    assert!(endpoint_retry.is_ok());
    let (manifest_retry, root_retry) = directory_retry.unwrap();
    assert_eq!(manifest_retry.unwrap_err().kind(), io::ErrorKind::NotFound);
    assert!(root_retry.is_ok());
    assert!(!resource.exists());
    assert!(temporary.path().is_dir());
}

#[tokio::test]
async fn refused_listener_publication_rolls_back_its_socket_and_manifest() {
    let temporary = tempfile::Builder::new()
        .prefix("astrid-publish-")
        .tempdir_in("/tmp")
        .unwrap();
    let resource = temporary.path().join("mount");
    astrid_core::platform_fs::ensure_private_directory(&resource).unwrap();
    let endpoint = resource.join("control.sock");
    let manifest = resource.join(LEASE_MANIFEST_NAME);
    let prepared = lease_authority::reservation::prepare_publication(
        bind_private_listener(&resource, &endpoint),
        &manifest,
        |path| std::fs::write(path, b"mount receipt").map_err(|error| error.to_string()),
        |listener| rollback_private_listener(listener, &resource, &endpoint),
    );
    assert!(prepared.is_ok());
    assert!(endpoint.exists());
    assert!(manifest.exists());

    let result = lease_authority::reservation::publish_prepared(
        prepared,
        |listener| {
            lease_authority::reservation::install_bound_listener(listener, true, false, |_| {
                panic!("listener installation ran after channel refusal");
            })
        },
        "publication refused".to_owned(),
        |listener| rollback_private_listener(listener, &resource, &endpoint),
    );

    assert_eq!(result, Err("publication refused".to_owned()));
    assert!(!endpoint.exists());
    assert!(!manifest.exists());
    assert!(!resource.exists());
    assert!(temporary.path().is_dir());
}

#[tokio::test]
async fn failed_bind_removes_empty_resource_directory_and_preserves_live_endpoint() {
    let temporary = tempfile::Builder::new()
        .prefix("astrid-bind-")
        .tempdir_in("/tmp")
        .unwrap();
    let callback = temporary.path().join("active.sock");
    let existing = std::os::unix::net::UnixListener::bind(&callback).unwrap();
    let resource = temporary.path().join("mount");
    astrid_core::platform_fs::ensure_private_directory(&resource).unwrap();

    assert!(bind_private_listener(&resource, &callback).is_err());
    assert!(!resource.exists());
    assert!(std::os::unix::net::UnixStream::connect(&callback).is_ok());
    drop(existing);
}

#[tokio::test]
async fn failed_listener_validation_removes_owned_endpoint_and_resource_directory() {
    let temporary = tempfile::Builder::new()
        .prefix("astrid-bind-")
        .tempdir_in("/tmp")
        .unwrap();
    let shared = temporary.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let callback = shared.join("control.sock");
    let resource = temporary.path().join("mount");
    astrid_core::platform_fs::ensure_private_directory(&resource).unwrap();

    let error = bind_private_listener(&resource, &callback).unwrap_err();
    assert!(
        error.contains("validate private mount callback parent"),
        "{error}"
    );
    assert!(!callback.exists());
    assert!(!resource.exists());
}

#[test]
fn rollback_reports_endpoint_failure_and_continues_cleanup() {
    #[derive(Clone, Default)]
    struct Warnings(Arc<AtomicU64>);

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::WARN
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if self.enabled(event.metadata()) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let temporary = tempfile::tempdir().unwrap();
    let resource = temporary.path().join("mount");
    let callback = temporary.path().join("callback-directory");
    std::fs::create_dir(&resource).unwrap();
    std::fs::create_dir(&callback).unwrap();
    std::fs::write(resource.join(LEASE_MANIFEST_NAME), b"test lease").unwrap();

    let warnings = Warnings::default();
    tracing::subscriber::with_default(warnings.clone(), || {
        cleanup_resource(&resource, &callback);
        cleanup_resource(&resource, &temporary.path().join("absent"));
    });

    assert_eq!(warnings.0.load(Ordering::Relaxed), 1);
    assert!(callback.is_dir());
    assert!(!resource.exists());
}
