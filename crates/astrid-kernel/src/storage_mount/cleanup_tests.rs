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
