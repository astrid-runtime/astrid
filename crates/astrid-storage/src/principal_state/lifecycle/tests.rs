use super::*;
use crate::{ContentName, open_runtime_principal_store};

#[cfg(unix)]
#[test]
fn failed_enclosing_namespace_sync_withholds_custody_and_retries_under_lock() {
    let fixture = tempfile::tempdir().unwrap();
    let existing = fixture.path().canonicalize().unwrap();
    let outer = existing.join("outer");
    let inner = outer.join("inner");
    let home = AstridHome::from_path(inner.join("home"));

    let mut failed_paths = Vec::new();
    let failed = RuntimeLifecycleGuard::acquire_with(&home, |path| {
        failed_paths.push(path.to_owned());
        if path != outer {
            return Ok(());
        }
        let competing = RuntimeLifecycleGuard::acquire_with(&home, |_| {
            panic!("a contender cannot reach the namespace barrier")
        });
        assert!(matches!(competing, Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        Err(io::Error::other("injected namespace sync failure"))
    });

    assert!(matches!(failed, Err(error) if error.to_string() == "injected namespace sync failure"));
    assert_eq!(failed_paths, [inner.clone(), outer.clone()]);
    assert!(!home.root().exists());
    assert!(home.lifecycle_lock_path().unwrap().is_file());
    let mut retried_paths = Vec::new();
    let guard = RuntimeLifecycleGuard::acquire_with(&home, |path| {
        retried_paths.push(path.to_owned());
        native_io::sync_directory(path).map_err(io::Error::other)
    })
    .unwrap();
    assert!(retried_paths.starts_with(&[inner, outer, existing]));
    guard.native_containment_journal().unwrap();
}

struct RecreatingLogSubscriber(std::path::PathBuf);

impl tracing::Subscriber for RecreatingLogSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("astrid_storage::")
            && *metadata.level() == tracing::Level::DEBUG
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
            std::fs::create_dir_all(self.0.parent().unwrap()).unwrap();
            std::fs::write(&self.0, b"subscriber wrote a log\n").unwrap();
        }
    }
}

#[tokio::test]
async fn retained_finalizer_diagnostics_do_not_recreate_retired_logs() {
    let (_parent, home, lifecycle, store) = retained_fixture().await;
    let token = store.handoff_for_finalization(&home).unwrap();
    let log = home.root().join("log/finalizer.log");
    tracing::subscriber::with_default(RecreatingLogSubscriber(log.clone()), || {
        tracing::debug!(
            target: "astrid_storage::principal_state::lifecycle",
            "verify the subscriber really materializes a log"
        );
        assert!(log.is_file());
        assert!(tracing::enabled!(
            target: "astrid_storage::principal_state::lifecycle",
            tracing::Level::DEBUG
        ));
        lifecycle.finish_retained(token).unwrap();
    });
    let names = std::fs::read_dir(home.root())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(names, ["astrid.volume"]);
}

#[tokio::test]
async fn finalizer_fences_replacement_and_is_idempotent() {
    let parent = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(parent.path().join("runtime"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    assert!(
        !home.root().exists(),
        "fencing must not preempt fresh-home admission"
    );
    let original_path = home.lifecycle_lock_path().unwrap();
    assert_eq!(
        original_path.parent().unwrap().parent().unwrap(),
        std::fs::canonicalize(parent.path()).unwrap(),
        "control storage must be a stable sibling, not process temp storage"
    );
    let other_temp = tempfile::tempdir().unwrap();
    let probe = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "principal_state::lifecycle::tests::different_temp_process_cannot_acquire_fence",
            "--nocapture",
        ])
        .env("ASTRID_TEST_LIFECYCLE_ROOT", home.root())
        .env("TMPDIR", other_temp.path())
        .env("TMP", other_temp.path())
        .env("TEMP", other_temp.path())
        .output()
        .unwrap();
    assert!(
        probe.status.success(),
        "{}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let store = open_runtime_principal_store(&home, quota.clone())
        .await
        .unwrap();
    let name = ContentName::new("bin/test.wasm").unwrap();
    store
        .content()
        .put(&StateOwner::System, &name, b"capsule")
        .unwrap();
    store.publish_runtime_projection(&home).unwrap();
    drop(store);
    assert_eq!(original_path, home.lifecycle_lock_path().unwrap());
    assert!(RuntimeLifecycleGuard::acquire(&home).is_err());
    lifecycle.finish().await.unwrap();
    let entries = std::fs::read_dir(home.root())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].file_name(), "astrid.volume");
    RuntimeLifecycleGuard::acquire(&home)
        .unwrap()
        .finish()
        .await
        .unwrap();
    let store = open_runtime_principal_store(&home, quota).await.unwrap();
    assert_eq!(
        store.content().read(&StateOwner::System, &name).unwrap(),
        Some(b"capsule".to_vec())
    );
}

#[test]
fn lifecycle_contention_is_distinct_from_unsafe_control_state() {
    let parent = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(parent.path().join("runtime"));
    let owner = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let contention = RuntimeLifecycleGuard::acquire(&home).err().unwrap();
    assert_eq!(contention.kind(), std::io::ErrorKind::WouldBlock);
    drop(owner);
    let path = home.lifecycle_lock_path().unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let unsafe_state = RuntimeLifecycleGuard::acquire(&home).err().unwrap();
    assert_ne!(unsafe_state.kind(), std::io::ErrorKind::WouldBlock);
    assert!(!home.root().exists());
}

#[cfg(unix)]
#[tokio::test]
async fn failed_finalization_preserves_recovery_evidence() {
    let parent = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(parent.path().join("runtime"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let store = open_runtime_principal_store(&home, quota).await.unwrap();
    std::fs::write(home.root().join("config.toml"), b"keep").unwrap();
    drop(store);
    std::os::unix::fs::symlink(parent.path(), home.root().join("redirect")).unwrap();
    assert!(lifecycle.finish().await.is_err());
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"keep"
    );
    assert!(home.root().join("redirect").symlink_metadata().is_ok());
    assert!(RuntimeLifecycleGuard::acquire(&home).is_ok());
}

#[test]
fn different_temp_process_cannot_acquire_fence() {
    let Some(root) = std::env::var_os("ASTRID_TEST_LIFECYCLE_ROOT") else {
        return;
    };
    assert!(RuntimeLifecycleGuard::acquire(&AstridHome::from_path(root)).is_err());
}

async fn retained_fixture() -> (
    tempfile::TempDir,
    AstridHome,
    RuntimeLifecycleGuard,
    super::super::RuntimePrincipalStore,
) {
    let parent = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(parent.path().join("runtime"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let store = open_runtime_principal_store(&home, quota).await.unwrap();
    std::fs::write(home.root().join("config.toml"), b"before shutdown").unwrap();
    store.publish_runtime_projection(&home).unwrap();
    (parent, home, lifecycle, store)
}

#[tokio::test]
async fn retained_finalizer_packs_late_host_writes_without_reopening_locked_engine() {
    let (_parent, home, lifecycle, store) = retained_fixture().await;
    std::fs::write(
        home.root().join("config.toml"),
        b"intermediate host generation",
    )
    .unwrap();
    let token = store.handoff_for_finalization(&home).unwrap();
    // Moving verified custody must not publish the host generation that still
    // has pending runtime writers. Only the later final pack may ingest it.
    assert_eq!(
        token
            .store
            .content()
            .read(
                &StateOwner::System,
                &ContentName::new("config.toml").unwrap()
            )
            .unwrap(),
        Some(b"before shutdown".to_vec())
    );
    std::fs::write(home.root().join("config.toml"), b"after task teardown").unwrap();
    // A second open cannot recover this volume while the retained engine owns
    // it. Successful finalization must use the original engine despite the
    // former store remaining alive across the call.
    assert!(crate::volume::HostedFileVolume::open(home.storage_volume_path()).is_err());
    lifecycle.finish_retained(token).unwrap();
    assert!(store.kv().get("system:test", "late").await.is_err());
    assert!(!home.root().join("config.toml").exists());
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let reopened = open_runtime_principal_store(&home, quota).await.unwrap();
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"after task teardown"
    );
    reopened.kv().close().await.unwrap();
}

#[tokio::test]
async fn abandoned_token_closes_surviving_store_and_releases_volume() {
    let (_parent, home, _lifecycle, store) = retained_fixture().await;
    drop(store.handoff_for_finalization(&home).unwrap());
    assert!(
        store
            .kv()
            .set("system:test", "late", b"rejected".to_vec())
            .await
            .is_err()
    );
    let volume = crate::volume::HostedFileVolume::open(home.storage_volume_path()).unwrap();
    drop(volume);
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"before shutdown"
    );
}

#[tokio::test]
async fn retained_finalizer_rejects_wrong_home_before_packing_and_closes_original() {
    let (_parent, home, _lifecycle, store) = retained_fixture().await;
    let (_other_parent, other_home, other_lifecycle, other_store) = retained_fixture().await;
    std::fs::write(other_home.root().join("config.toml"), b"other home").unwrap();
    assert!(
        other_lifecycle
            .finish_retained(store.handoff_for_finalization(&home).unwrap())
            .is_err()
    );
    assert!(store.kv().get("system:test", "late").await.is_err());
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"before shutdown"
    );
    assert_eq!(
        std::fs::read(other_home.root().join("config.toml")).unwrap(),
        b"other home"
    );
    other_store.kv().close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn projection_retirement_rechecks_volume_before_removing_host_files() {
    let (parent, home, _lifecycle, store) = retained_fixture().await;
    let volume = home.storage_volume_path();
    let original = parent.path().join("owned-original.volume");
    std::fs::rename(&volume, &original).unwrap();
    std::fs::copy(&original, &volume).unwrap();
    let replacement = std::fs::read(&volume).unwrap();
    let host = home.root().join("config.toml");
    std::fs::write(&host, b"latest host generation").unwrap();

    // Exercise packing directly, without the finalizer's entry check. The
    // engine still writes its captured original; this pathname is foreign.
    let error = store.pack_and_retire_runtime_projection(&home).unwrap_err();
    assert!(
        error.to_string().contains("volume inode changed"),
        "{error}"
    );
    assert_eq!(std::fs::read(&host).unwrap(), b"latest host generation");
    store.kv().close().await.unwrap();
    assert_eq!(std::fs::read(&volume).unwrap(), replacement);
}

#[cfg(unix)]
#[tokio::test]
async fn retained_finalizer_rejects_replaced_volume_and_preserves_host() {
    let (_parent, home, lifecycle, store) = retained_fixture().await;
    let token = store.handoff_for_finalization(&home).unwrap();
    let volume_path = home.storage_volume_path();
    let original = home.root().join("original.volume");
    std::fs::rename(&volume_path, &original).unwrap();
    std::fs::copy(&original, &volume_path).unwrap();
    let replacement = std::fs::read(&volume_path).unwrap();
    assert!(lifecycle.finish_retained(token).is_err());
    assert_eq!(std::fs::read(&volume_path).unwrap(), replacement);
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"before shutdown"
    );
    assert!(store.kv().get("system:test", "late").await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn retained_finalizer_rejects_volume_symlink_and_closes_original() {
    let (_parent, home, lifecycle, store) = retained_fixture().await;
    let token = store.handoff_for_finalization(&home).unwrap();
    let volume_path = home.storage_volume_path();
    let original = home.root().join("original.volume");
    std::fs::rename(&volume_path, &original).unwrap();
    std::os::unix::fs::symlink(&original, &volume_path).unwrap();
    assert!(lifecycle.finish_retained(token).is_err());
    assert!(volume_path.symlink_metadata().unwrap().is_symlink());
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"before shutdown"
    );
    assert!(store.kv().get("system:test", "late").await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn retained_finalizer_closes_storage_when_host_pack_fails() {
    let (parent, home, lifecycle, store) = retained_fixture().await;
    std::os::unix::fs::symlink(parent.path(), home.root().join("redirect")).unwrap();
    assert!(
        lifecycle
            .finish_retained(store.handoff_for_finalization(&home).unwrap())
            .is_err()
    );
    assert!(store.kv().get("system:test", "late").await.is_err());
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"before shutdown"
    );
    assert!(crate::volume::HostedFileVolume::open(home.storage_volume_path()).is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn retained_finalizer_uses_current_handle_after_legitimate_reclaim() {
    use crate::volume::AstridVolume as _;
    use std::os::unix::fs::MetadataExt as _;

    let (_parent, home, lifecycle, store) = retained_fixture().await;
    store.engine.flush().unwrap();
    let before = std::fs::metadata(home.storage_volume_path()).unwrap().ino();
    let volume = store.volume_binding.upgrade().unwrap();
    volume.reclaim().unwrap();
    let after = std::fs::metadata(home.storage_volume_path()).unwrap().ino();
    assert_ne!(before, after, "reclaim must exercise an inode replacement");
    drop(volume);
    lifecycle
        .finish_retained(store.handoff_for_finalization(&home).unwrap())
        .unwrap();
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let reopened = open_runtime_principal_store(&home, quota).await.unwrap();
    assert_eq!(
        std::fs::read(home.root().join("config.toml")).unwrap(),
        b"before shutdown"
    );
    reopened.kv().close().await.unwrap();
}

#[tokio::test]
async fn transferred_finalizer_preserves_live_quota_policy() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let parent = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(parent.path().join("runtime"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let limit = Arc::new(AtomicU64::new(u64::MAX));
    let policy = Arc::clone(&limit);
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> =
        Arc::new(move |_: &StateOwner| Ok(Some(policy.load(Ordering::Acquire))));
    let store = open_runtime_principal_store(&home, quota).await.unwrap();
    store.publish_runtime_projection(&home).unwrap();
    let token = store.handoff_for_finalization(&home).unwrap();
    limit.store(0, Ordering::Release);
    let error = token
        .store
        .content()
        .put(
            &StateOwner::System,
            &ContentName::new("capsules/quota-test.wasm").unwrap(),
            b"must respect the same quota",
        )
        .unwrap_err();
    assert!(matches!(
        error,
        crate::PrincipalContentError::QuotaExceeded { .. }
    ));
    limit.store(u64::MAX, Ordering::Release);
    lifecycle.finish_retained(token).unwrap();
}
