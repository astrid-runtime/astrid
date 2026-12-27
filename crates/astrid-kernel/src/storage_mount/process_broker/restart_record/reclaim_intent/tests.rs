use super::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::storage_mount::process_broker::restart_record::inspect_previous_launches;
use crate::storage_mount::process_broker::restart_record::{
    read_launch, record_launch, tests::prepare_test_layout,
};

/// The level and message of every event one run of the startup scan emits.
#[derive(Clone, Default, Debug)]
struct Events(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

impl tracing::Subscriber for Events {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(Option<String>);
        impl tracing::field::Visit for Message {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "message" {
                    self.0 = Some(value.to_owned());
                }
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut message = Message(None);
        event.record(&mut message);
        if let Some(message) = message.0 {
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), message));
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

impl Events {
    /// Run `run` with this collector installed for its thread.
    fn capture(run: impl FnOnce()) -> Self {
        let events = Self::default();
        tracing::subscriber::with_default(events.clone(), run);
        events
    }

    fn at(&self, level: tracing::Level) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(seen, _)| *seen == level)
            .map(|(_, message)| message.clone())
            .collect()
    }

    fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
}

#[test]
fn only_canonical_drain_checkpoint_names_can_trigger_replay() {
    let projection = uuid::Uuid::new_v4();
    let checkpoint = drained_name(projection);
    assert_eq!(
        projection_from_record_name(&checkpoint, DRAINED_PREFIX),
        Some(projection)
    );
    assert!(projection_from_record_name(&checkpoint, PREFIX).is_none());
    assert!(projection_from_record_name(&format!("{checkpoint}.tmp"), DRAINED_PREFIX).is_none());
    // Drained checkpoints are reclaim names only on the platforms whose startup
    // scanner resumes them. Other Unix targets leave that name unrecognized.
    assert_eq!(
        projection_from_reclaim_name(OsStr::new(&checkpoint)),
        cfg_select! {
            any(windows, target_os = "linux", target_os = "macos") => Some(projection),
            _ => None,
        }
    );
}

#[test]
fn only_a_canonical_retired_name_is_a_relocated_root() {
    // Fixed with letters in it: the uppercase case below is rejected only
    // when the canonical form differs from it.
    let projection = uuid::Uuid::parse_str("1f2e3d4c-5b6a-4c7d-8e9f-0a1b2c3d4e5f").unwrap();
    assert_eq!(
        projection_from_moved_name(OsStr::new(&moved_name(projection))),
        Some(projection)
    );
    for other in [
        ".retired-".to_owned(),
        format!(".retired-{}", projection.hyphenated()),
        format!(
            ".retired-{}",
            projection.simple().to_string().to_uppercase()
        ),
        format!(".retired-{}.json", projection.simple()),
        format!(".reclaim-{}", projection.simple()),
        projection.simple().to_string(),
    ] {
        assert_eq!(
            projection_from_moved_name(OsStr::new(&other)),
            None,
            "{other}"
        );
    }
    // The retired and reclaim name spaces do not overlap.
    assert_eq!(
        projection_from_reclaim_name(OsStr::new(&moved_name(projection))),
        None
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_retired_root_counts_as_awaiting_its_intent_only_while_one_is_recorded() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("process-storage");
    platform_fs::ensure_private_directory(&directory).unwrap();
    let projection = uuid::Uuid::new_v4();
    assert!(!intent_is_recorded(&directory, projection).unwrap());
    platform_fs::ensure_private_directory(&directory.join(moved_name(projection))).unwrap();
    // The retired root alone does not stand in for the intent.
    assert!(!intent_is_recorded(&directory, projection).unwrap());
    std::fs::write(directory.join(name(projection)), b"{}").unwrap();
    assert!(intent_is_recorded(&directory, projection).unwrap());
    assert!(!intent_is_recorded(&directory, uuid::Uuid::new_v4()).unwrap());
    // A directory named like an intent is not one.
    let other = uuid::Uuid::new_v4();
    platform_fs::ensure_private_directory(&directory.join(name(other))).unwrap();
    assert!(!intent_is_recorded(&directory, other).unwrap());
}

#[test]
fn restart_retries_the_fence_only_for_a_validated_moved_root() {
    use std::cell::Cell;

    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("process-storage");
    platform_fs::ensure_private_directory(&directory).unwrap();
    let projection = uuid::Uuid::new_v4();
    let root = directory.join(projection.simple().to_string());
    platform_fs::ensure_private_directory(&root).unwrap();
    record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
    let record = read_launch(&root).unwrap();
    persist(&directory, &record).unwrap();

    let calls = Cell::new(0);
    let fail_once = || {
        let attempt = calls.get();
        calls.set(attempt + 1);
        if attempt == 0 {
            Err(io::Error::other("interrupted fence"))
        } else {
            Ok(())
        }
    };
    assert_eq!(
        resume_moved(&directory, projection, fail_once).unwrap(),
        ReclaimProgress::Prepared
    );
    assert_eq!(calls.get(), 0);

    let moved = directory.join(moved_name(projection));
    std::fs::rename(&root, &moved).unwrap();
    assert!(resume_moved(&directory, projection, fail_once).is_err());
    assert_eq!(
        observe(&directory, projection).unwrap(),
        ReclaimProgress::Moved
    );
    assert_eq!(
        resume_moved(&directory, projection, fail_once).unwrap(),
        ReclaimProgress::Moved
    );
    assert_eq!(calls.get(), 2);

    platform_fs::ensure_private_directory(&root).unwrap();
    assert!(resume_moved(&directory, projection, fail_once).is_err());
    assert_eq!(calls.get(), 2);
}

fn write_test_receipt(
    root: &Path,
    record: &LaunchRecord,
    role: super::super::ProviderRole,
) -> Vec<u8> {
    let receipt = super::super::ProviderReceipt {
        version: super::super::PROVIDER_RECEIPT_VERSION,
        role,
        projection: record.projection,
        root_identity: record.root_identity,
        mount_id: uuid::Uuid::new_v4(),
        pid: 43,
        start: "provider".into(),
    };
    // Preserve an exact valid serialization that differs from the canonical one.
    let bytes = serde_json::to_vec_pretty(&receipt).unwrap();
    platform_fs::atomic_write_private_file(&root.join(role.receipt_name()), &bytes).unwrap();
    bytes
}

#[test]
fn drained_receipt_snapshot_binds_exact_bytes_and_exited_instances() {
    use super::super::ProviderRole;

    let temporary = tempfile::tempdir().unwrap();
    let projection = uuid::Uuid::new_v4();
    let root = temporary.path().join(projection.simple().to_string());
    platform_fs::ensure_private_directory(&root).unwrap();
    record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
    let record = read_launch(&root).unwrap();
    let intent = serde_json::to_vec(&record).unwrap();
    let workspace = write_test_receipt(&root, &record, ProviderRole::Workspace);
    assert!(DrainedReceipts::capture(&root, projection, &intent, |_, _| true).is_err());
    let owner = write_test_receipt(&root, &record, ProviderRole::Owner);
    assert!(DrainedReceipts::capture(&root, projection, &intent, |pid, _| pid == 42).is_err());
    let receipts = DrainedReceipts::capture(&root, projection, &intent, |_, _| true).unwrap();
    assert_eq!(receipts.launch, intent);
    assert_eq!(receipts.workspace, workspace);
    assert_eq!(receipts.owner, owner);
    assert!(receipts.shared.is_none());
    let snapshot = serde_json::to_vec(&receipts).unwrap();
    assert!(snapshot.len() as u64 <= DrainedReceipts::MAX_BYTES);
    let mut reopened: DrainedReceipts = serde_json::from_slice(&snapshot).unwrap();
    assert!(reopened.validate(projection, Some(&intent)).is_ok());
    assert!(
        reopened
            .validate(uuid::Uuid::new_v4(), Some(&intent))
            .is_err()
    );
    std::mem::swap(&mut reopened.workspace, &mut reopened.owner);
    assert!(reopened.validate(projection, Some(&intent)).is_err());
    let leaf = "drained.json";
    let persist = |bytes: &[u8]| persist_bytes_at(&root, leaf, bytes, DrainedReceipts::MAX_BYTES);
    persist(&snapshot).unwrap();
    persist(&snapshot).unwrap();
    assert_eq!(
        persist(b"other").unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(root.join(leaf)).unwrap(), snapshot);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_reclaim_relocates_the_recorded_empty_root_and_replays_the_fence() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("process-storage");
    let projection = uuid::Uuid::new_v4();
    let root = directory.join(projection.simple().to_string());
    platform_fs::ensure_private_directory(&root).unwrap();
    let canonical = directory.canonicalize().unwrap();
    record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
    let record = read_launch(&root).unwrap();
    write_test_receipt(&root, &record, super::super::ProviderRole::Workspace);
    write_test_receipt(&root, &record, super::super::ProviderRole::Owner);
    persist(&directory, &record).unwrap();
    let payload = root.join(super::super::OWNER_MOUNTPOINT).join("unexpected");
    std::fs::write(&payload, b"preserve").unwrap();
    let reclaim = || reclaim_unmounted_unix(&directory, &canonical, projection);
    assert!(reclaim().is_err());
    assert_eq!(std::fs::read(&payload).unwrap(), b"preserve");
    std::fs::remove_file(payload).unwrap();
    let retired = directory.join(moved_name(projection));
    let mut observations = 0;
    let mut fail_after_first_removal = || {
        observations += 1;
        if observations == 3 {
            Err(io::Error::other("interrupted"))
        } else {
            Ok(())
        }
    };
    platform_fs::move_private_child_directory(
        &directory,
        platform_fs::private_directory_identity(&directory).unwrap(),
        &projection.simple().to_string(),
        &moved_name(projection),
        record.root_identity,
    )
    .unwrap();
    let checkpoint = directory.join(drained_name(projection));
    assert!(
        drain_unix_mountpoints_with_process_check(
            &directory,
            projection,
            &mut fail_after_first_removal,
            |_, _| true
        )
        .is_err()
    );
    assert!(!retired.join(super::super::WORKSPACE_MOUNTPOINT).exists());
    assert!(retired.join(super::super::OWNER_MOUNTPOINT).exists());
    assert!(!checkpoint.exists());
    let replay = |process_is_gone| {
        drain_unix_mountpoints_with_process_check(
            &directory,
            projection,
            || Ok(()),
            process_is_gone,
        )
    };
    assert!(replay((|_, _| false) as fn(u32, &str) -> bool).is_err());
    assert!(!checkpoint.exists());
    assert_eq!(
        replay((|_, _| true) as fn(u32, &str) -> bool).unwrap(),
        ReclaimProgress::MountpointsRemoved
    );
    assert_eq!(
        replay((|_, _| true) as fn(u32, &str) -> bool).unwrap(),
        ReclaimProgress::MountpointsRemoved
    );
    let snapshot: DrainedReceipts =
        serde_json::from_slice(&std::fs::read(checkpoint).unwrap()).unwrap();
    assert!(
        snapshot
            .validate(projection, Some(&serde_json::to_vec(&record).unwrap()))
            .is_ok()
    );
    assert_eq!(
        snapshot.workspace,
        std::fs::read(retired.join(super::super::ProviderRole::Workspace.receipt_name())).unwrap()
    );
    assert!(!root.exists());
    assert_eq!(
        platform_fs::private_directory_identity(&retired).unwrap(),
        record.root_identity
    );
    assert!(!retired.join(super::super::WORKSPACE_MOUNTPOINT).exists());
    assert!(!retired.join(super::super::OWNER_MOUNTPOINT).exists());
    assert!(retired.join(super::super::RECORD_NAME).is_file());
    assert!(directory.join(name(projection)).is_file());
    assert_unix_receipt_replay(&directory, &retired, projection, &snapshot);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_unix_receipt_replay(
    directory: &Path,
    retired: &Path,
    projection: uuid::Uuid,
    snapshot: &DrainedReceipts,
) {
    use super::super::ProviderRole;
    let workspace = retired.join(ProviderRole::Workspace.receipt_name());
    let owner = retired.join(ProviderRole::Owner.receipt_name());
    let launch = retired.join(super::super::RECORD_NAME);
    platform_fs::atomic_write_private_file(&owner, b"changed").unwrap();
    let resume = || resume_unix_receipts(directory, projection, || Ok(()));
    assert!(resume().is_err());
    assert!(!workspace.exists());
    assert_eq!(std::fs::read(&owner).unwrap(), b"changed");
    assert!(launch.is_file());
    platform_fs::atomic_write_private_file(&owner, &snapshot.owner).unwrap();
    let checkpoint = directory.join(drained_name(projection));
    let saved_checkpoint = std::fs::read(&checkpoint).unwrap();
    let intent = directory.join(name(projection));
    let supplied_intent = std::fs::read(&intent).unwrap();
    assert_eq!(resume().unwrap(), Some(ReclaimProgress::RootRemoved));
    assert!(resume().unwrap().is_none());
    assert!(!retired.exists());
    assert!(!intent.exists());
    assert!(!checkpoint.exists());

    // Replay a committed root removal interrupted between sibling records.
    platform_fs::atomic_write_private_file(&checkpoint, &saved_checkpoint).unwrap();
    let original = directory.join(projection.simple().to_string());
    platform_fs::ensure_private_directory(&original).unwrap();
    assert!(resume().is_err());
    assert!(original.is_dir());
    std::fs::remove_dir(original).unwrap();
    platform_fs::ensure_private_directory(retired).unwrap();
    std::fs::write(retired.join("foreign"), b"preserve").unwrap();
    assert!(resume().is_err());
    assert_eq!(std::fs::read(retired.join("foreign")).unwrap(), b"preserve");
    std::fs::remove_file(retired.join("foreign")).unwrap();
    std::fs::remove_dir(retired).unwrap();

    // An unexpected intent is preserved along with the checkpoint.
    platform_fs::atomic_write_private_file(&intent, b"foreign").unwrap();
    assert!(resume().is_err());
    assert!(checkpoint.is_file());
    assert_eq!(std::fs::read(&intent).unwrap(), b"foreign");
    platform_fs::atomic_write_private_file(&intent, &supplied_intent).unwrap();
    std::fs::remove_file(&intent).unwrap();

    assert_eq!(resume().unwrap(), Some(ReclaimProgress::RootRemoved));
    assert!(!checkpoint.exists());
}

/// A recorded root with its intent, its mountpoints and provider receipts,
/// relocated to the retired name.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct MovedRoot {
    _temporary: tempfile::TempDir,
    directory: std::path::PathBuf,
    projection: uuid::Uuid,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl MovedRoot {
    /// The same root before anything has moved it.
    fn recorded() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("process-storage");
        let projection = uuid::Uuid::new_v4();
        let root = directory.join(projection.simple().to_string());
        platform_fs::ensure_private_directory(&root).unwrap();
        record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
        let record = read_launch(&root).unwrap();
        write_test_receipt(&root, &record, super::super::ProviderRole::Workspace);
        write_test_receipt(&root, &record, super::super::ProviderRole::Owner);
        persist(&directory, &record).unwrap();
        Self {
            _temporary: temporary,
            directory,
            projection,
        }
    }

    fn new() -> Self {
        let this = Self::recorded();
        let original = this.original();
        platform_fs::move_private_child_directory(
            &this.directory,
            platform_fs::private_directory_identity(&this.directory).unwrap(),
            &this.projection.simple().to_string(),
            &moved_name(this.projection),
            read_launch(&original).unwrap().root_identity,
        )
        .unwrap();
        this
    }

    /// A recorded root already at the retired name, its intent beside it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn already_retired() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("process-storage");
        let projection = uuid::Uuid::new_v4();
        let retired = directory.join(moved_name(projection));
        platform_fs::ensure_private_directory(&retired).unwrap();
        record_launch(
            &retired,
            projection,
            42,
            "daemon",
            &prepare_test_layout(&retired),
        )
        .unwrap();
        let record = super::super::read_launch_at(&retired, projection).unwrap();
        write_test_receipt(&retired, &record, super::super::ProviderRole::Workspace);
        write_test_receipt(&retired, &record, super::super::ProviderRole::Owner);
        persist(&directory, &record).unwrap();
        Self {
            _temporary: temporary,
            directory,
            projection,
        }
    }

    /// The run directory the startup scan is given.
    fn run(&self) -> std::path::PathBuf {
        self.directory.parent().unwrap().to_path_buf()
    }

    fn original(&self) -> std::path::PathBuf {
        self.directory.join(self.projection.simple().to_string())
    }

    fn retired(&self) -> std::path::PathBuf {
        self.directory.join(moved_name(self.projection))
    }

    /// The whole reclaim behind the caller's mount-boundary check.
    fn reclaim(
        &self,
        verify_mount_boundary: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<ReclaimProgress> {
        reclaim_with_boundary(&self.directory, self.projection, verify_mount_boundary)
    }

    fn mountpoints(&self) -> (bool, bool) {
        (
            self.retired()
                .join(super::super::WORKSPACE_MOUNTPOINT)
                .is_dir(),
            self.retired().join(super::super::OWNER_MOUNTPOINT).is_dir(),
        )
    }

    fn checkpoint(&self) -> std::path::PathBuf {
        self.directory.join(drained_name(self.projection))
    }

    /// Bytes of every record still present in the relocated root.
    fn surviving_receipts(&self) -> Vec<(String, Vec<u8>)> {
        Self::surviving_receipts_in(&self.retired())
    }

    /// Bytes of every record still present in `root`.
    fn surviving_receipts_in(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
        [
            super::super::RECORD_NAME,
            super::super::ProviderRole::Workspace.receipt_name(),
            super::super::ProviderRole::Owner.receipt_name(),
        ]
        .into_iter()
        .map(str::to_owned)
        .filter_map(|leaf| {
            std::fs::read(root.join(&leaf))
                .ok()
                .map(|bytes| (leaf, bytes))
        })
        .collect()
    }

    fn drain(
        &self,
        verify_mount_boundary: impl FnMut() -> io::Result<()>,
    ) -> io::Result<ReclaimProgress> {
        drain_unix_mountpoints_with_process_check(
            &self.directory,
            self.projection,
            verify_mount_boundary,
            |_, _| true,
        )
    }

    fn resume(&self, verify_mount_boundary: impl Fn() -> io::Result<()>) -> io::Result<()> {
        resume_unix_receipts(&self.directory, self.projection, verify_mount_boundary).map(|_| ())
    }
}

/// A boundary check that fails on its `attempt`-th call, counting from zero.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn boundary_failing_at(attempt: usize) -> impl Fn() -> io::Result<()> {
    use std::cell::Cell;

    let calls = Cell::new(0_usize);
    move || {
        let call = calls.replace(calls.get().saturating_add(1));
        if call == attempt {
            Err(io::Error::other("mount boundary changed"))
        } else {
            Ok(())
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_reclaim_resumes_after_a_mount_boundary_loss_before_any_mutation() {
    use std::cell::Cell;

    let boundary_checks = |run: fn(&MovedRoot, &dyn Fn() -> io::Result<()>)| {
        let root = MovedRoot::new();
        let calls = Cell::new(0_usize);
        let counting = || {
            calls.set(calls.get().saturating_add(1));
            Ok(())
        };
        run(&root, &counting);
        (root, calls.get())
    };

    // Drain: a loss before any mountpoint removal keeps every record, and a
    // loss after one keeps the rest. No checkpoint is written before success.
    let (root, checks) = boundary_checks(|root, verify| {
        root.drain(verify).unwrap();
    });
    drop(root);
    // One check before reading, one before each of the two mountpoint
    // removals, one before the inventory, and one before the checkpoint.
    assert_eq!(checks, 5, "mountpoint drain boundary checks");
    for attempt in 0..checks {
        let root = MovedRoot::new();
        let receipts = root.surviving_receipts();
        assert!(root.drain(boundary_failing_at(attempt)).is_err());
        assert!(!root.checkpoint().exists());
        assert_eq!(root.surviving_receipts(), receipts);
        // Each removal follows its own boundary check.
        assert_eq!(
            root.mountpoints(),
            match attempt {
                0 | 1 => (true, true),
                2 => (false, true),
                _ => (false, false),
            },
            "drain attempt {attempt}"
        );
        assert_eq!(
            root.drain(|| Ok(())).unwrap(),
            ReclaimProgress::MountpointsRemoved
        );
        assert!(root.checkpoint().is_file());
    }

    // Receipt removal: the checkpoint is removed last, so every interrupted
    // state keeps it, and the records left in place are the recorded ones.
    let (root, checks) = boundary_checks(|root, verify| {
        root.drain(|| Ok(())).unwrap();
        root.resume(verify).unwrap();
    });
    drop(root);
    // One check before reading the checkpoint, one before each of the three
    // receipt removals, one before the inventory, one before the root removal,
    // one before the occupancy check, and one before each of the intent and
    // checkpoint removals.
    assert_eq!(checks, 9, "receipt removal boundary checks");
    for attempt in 0..checks {
        let root = MovedRoot::new();
        root.drain(|| Ok(())).unwrap();
        let checkpoint = std::fs::read(root.checkpoint()).unwrap();
        let receipts = root.surviving_receipts();
        assert!(root.resume(boundary_failing_at(attempt)).is_err());
        assert_eq!(std::fs::read(root.checkpoint()).unwrap(), checkpoint);
        let kept = root.surviving_receipts();
        assert!(kept.iter().all(|kept| {
            receipts
                .iter()
                .any(|(leaf, bytes)| leaf == &kept.0 && bytes == &kept.1)
        }));
        // Each receipt removal, the root removal and the intent removal
        // follow their own boundary checks, and the checkpoint goes last.
        assert_eq!(
            kept.len(),
            match attempt {
                0 | 1 => 3,
                2 => 2,
                3 => 1,
                _ => 0,
            },
            "resume attempt {attempt}"
        );
        assert_eq!(
            root.retired().is_dir(),
            attempt < 6,
            "resume attempt {attempt}"
        );
        assert_eq!(
            root.directory.join(name(root.projection)).is_file(),
            attempt < 8,
            "resume attempt {attempt}"
        );
        root.resume(|| Ok(()))
            .expect("the next boot completes the interrupted removal");
        assert!(!root.checkpoint().exists());
        assert!(!root.retired().exists());
        assert!(!root.directory.join(name(root.projection)).exists());
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_relocation_waits_for_a_clear_mount_boundary() {
    use std::cell::Cell;

    let root = MovedRoot::recorded();
    let calls = Cell::new(0_usize);
    let counting = || {
        calls.set(calls.get().saturating_add(1));
        Ok(())
    };
    root.reclaim(&counting).unwrap();
    // One check before the checkpoint read, one before the inspection, one
    // before the relocation, one after it, five in the mountpoint drain and
    // nine in the receipt removal.
    assert_eq!(calls.get(), 18, "reclaim boundary checks");
    drop(root);

    for attempt in 0..18 {
        let root = MovedRoot::recorded();
        let original = root.original();
        let receipts = MovedRoot::surviving_receipts_in(&original);
        assert_eq!(receipts.len(), 3);
        assert!(
            root.reclaim(&boundary_failing_at(attempt)).is_err(),
            "attempt {attempt}"
        );
        if attempt < 3 {
            // A loss before the relocation keeps the root where it was recorded,
            // with every receipt and no checkpoint.
            assert!(original.is_dir(), "attempt {attempt} relocated the root");
            assert!(!root.retired().exists(), "attempt {attempt}");
            assert_eq!(MovedRoot::surviving_receipts_in(&original), receipts);
            assert!(!root.checkpoint().exists(), "attempt {attempt}");
        } else {
            assert!(
                !original.exists(),
                "attempt {attempt} kept the original name"
            );
            if attempt == 3 {
                // A loss right after the relocation keeps every receipt in the
                // retired root, and nothing has been drained yet.
                assert!(root.retired().is_dir(), "attempt {attempt}");
                assert_eq!(root.surviving_receipts(), receipts);
                assert!(!root.checkpoint().exists(), "attempt {attempt}");
            }
        }
        assert_eq!(
            root.reclaim(&|| Ok(())).unwrap(),
            ReclaimProgress::RootRemoved,
            "attempt {attempt} did not complete on the next boot"
        );
        assert!(!root.retired().exists(), "attempt {attempt}");
        assert!(
            !root.directory.join(name(root.projection)).exists(),
            "attempt {attempt}"
        );
        assert!(!root.checkpoint().exists(), "attempt {attempt}");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn startup_scan_finishes_a_retired_root_through_its_intent_without_a_warning() {
    let root = MovedRoot::already_retired();
    let run = root.run();
    let events = Events::capture(|| inspect_previous_launches(&run).unwrap());
    assert!(events.at(tracing::Level::WARN).is_empty(), "{events:?}");
    assert!(!root.retired().exists());
    assert!(!root.directory.join(name(root.projection)).exists());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn startup_scan_reports_a_retired_root_that_no_intent_names() {
    let root = MovedRoot::already_retired();
    std::fs::remove_file(root.directory.join(name(root.projection))).unwrap();
    let run = root.run();
    let events = Events::capture(|| inspect_previous_launches(&run).unwrap());
    assert_eq!(
        events.at(tracing::Level::WARN),
        ["Preserving a retired projection root without a reclaim intent"]
    );
    assert!(root.retired().is_dir());
    assert_eq!(root.surviving_receipts().len(), 3);
}

#[test]
fn retired_root_report_distinguishes_each_state() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("process-storage");
    platform_fs::ensure_private_directory(&directory).unwrap();
    let projection = uuid::Uuid::new_v4();
    let retired = directory.join(moved_name(projection));
    platform_fs::ensure_private_directory(&retired).unwrap();
    std::fs::write(directory.join(name(projection)), b"{}").unwrap();
    let report = |mount_blocked| {
        Events::capture(|| {
            super::super::report_retired_root(&directory, projection, &retired, mount_blocked);
        })
    };

    // A mount that keeps this pass from reclaiming is reported, and nothing
    // else is said about the root.
    let events = report(true);
    assert_eq!(
        events.at(tracing::Level::WARN),
        ["Retired projection root awaits a clear mount boundary"]
    );
    assert_eq!(events.0.lock().unwrap().len(), 1);

    // With a clear boundary it is a relocation in progress.
    let events = report(false);
    assert_eq!(events.at(tracing::Level::WARN).len(), 0);
    assert_eq!(
        events.at(tracing::Level::DEBUG),
        ["Retired projection root has a recorded reclaim intent"]
    );

    // A root an earlier intent already removed draws nothing, even though no
    // intent remains beside it.
    std::fs::remove_dir(&retired).unwrap();
    std::fs::remove_file(directory.join(name(projection))).unwrap();
    assert!(report(true).is_empty());
    assert!(report(false).is_empty());
}

#[cfg(windows)]
#[test]
fn windows_reclaim_moves_only_the_recorded_root() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("process-storage");
    platform_fs::ensure_private_directory(&directory).unwrap();
    let projection = uuid::Uuid::new_v4();
    let root = directory.join(projection.simple().to_string());
    platform_fs::ensure_private_directory(&root).unwrap();
    record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
    let record = read_launch(&root).unwrap();
    let workspace = write_test_receipt(&root, &record, super::super::ProviderRole::Workspace);
    write_test_receipt(&root, &record, super::super::ProviderRole::Owner);
    let reclaim = || reclaim_mountpoints_after_process_check(&directory, projection, |_, _| true);
    persist(&directory, &record).unwrap();
    let destination = directory.join(moved_name(projection));
    platform_fs::ensure_private_directory(&destination).unwrap();
    assert!(move_original(&directory, &record).is_err());
    assert!(root.join(super::super::RECORD_NAME).exists());
    std::fs::remove_dir(&destination).unwrap();
    move_original(&directory, &record).unwrap();
    move_original(&directory, &record).unwrap();
    assert_eq!(
        observe(&directory, projection).unwrap(),
        ReclaimProgress::Moved
    );
    assert!(destination.join(super::super::RECORD_NAME).exists());
    let owner = destination.join(super::super::OWNER_MOUNTPOINT);
    let payload = owner.join("unexpected");
    std::fs::write(&payload, b"preserve").unwrap();
    assert!(reclaim().is_err());
    assert!(
        !destination
            .join(super::super::WORKSPACE_MOUNTPOINT)
            .exists()
    );
    assert_eq!(std::fs::read(&payload).unwrap(), b"preserve");
    assert!(!directory.join(drained_name(projection)).exists());
    std::fs::remove_file(payload).unwrap();
    let extra = destination.join("unrecorded");
    std::fs::write(&extra, b"preserve").unwrap();
    assert!(reclaim().is_err());
    assert_eq!(std::fs::read(&extra).unwrap(), b"preserve");
    assert!(!directory.join(drained_name(projection)).exists());
    std::fs::remove_file(extra).unwrap();
    assert_eq!(reclaim().unwrap(), ReclaimProgress::MountpointsRemoved);
    assert_eq!(reclaim().unwrap(), ReclaimProgress::MountpointsRemoved);
    assert!(directory.join(drained_name(projection)).exists());
    let snapshot = std::fs::read(directory.join(drained_name(projection))).unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(decoded["workspace"], serde_json::json!(workspace));
    let role = super::super::ProviderRole::Workspace;
    let changed = write_test_receipt(&destination, &record, role);
    assert_ne!(changed, workspace);
    assert_eq!(reclaim().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        std::fs::read(directory.join(drained_name(projection))).unwrap(),
        snapshot
    );
    platform_fs::atomic_write_private_file(&destination.join(role.receipt_name()), &workspace)
        .unwrap();

    let lock = destination.join(platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME);
    std::fs::write(&lock, b"unexpected lock data").unwrap();
    assert!(reclaim().is_err());
    assert_eq!(std::fs::read(lock).unwrap(), b"unexpected lock data");
    assert!(!owner.exists());
    assert!(destination.join(super::super::RECORD_NAME).exists());
    assert!(directory.join(name(projection)).exists());

    assert_receipt_replay(&directory, &destination, projection);
}

#[cfg(windows)]
fn assert_receipt_replay(directory: &Path, destination: &Path, projection: uuid::Uuid) {
    // Simulate interruption after receipt deletion has started: the
    // conflicting lock remains, but the next boot cannot read launch.
    let resume = || resume_receipt_removal(directory, projection);
    assert!(resume().is_err());
    assert!(!destination.join(super::super::RECORD_NAME).exists());
    assert_eq!(
        std::fs::read(destination.join(platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME)).unwrap(),
        b"unexpected lock data"
    );
    std::fs::write(
        destination.join(platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME),
        [],
    )
    .unwrap();
    // Missing intent permits marker cleanup only after both root names
    // are absent. The retired directory is still present at this point.
    let intent = directory.join(name(projection));
    let intent_bytes = std::fs::read(&intent).unwrap();
    std::fs::remove_file(&intent).unwrap();
    assert!(resume().is_err());
    assert!(destination.is_dir());
    platform_fs::atomic_write_private_file(&intent, &intent_bytes).unwrap();

    let checkpoint = directory.join(drained_name(projection));
    let checkpoint_bytes = std::fs::read(&checkpoint).unwrap();
    assert_eq!(resume().unwrap(), Some(ReclaimProgress::RootRemoved));
    assert!(!destination.exists());
    assert!(!intent.exists());
    assert!(!checkpoint.exists());

    // Simulate interruption between deleting the two sibling records.
    platform_fs::atomic_write_private_file(&checkpoint, &checkpoint_bytes).unwrap();
    let original = directory.join(projection.simple().to_string());
    platform_fs::ensure_private_directory(&original).unwrap();
    assert!(resume().is_err());
    assert!(original.is_dir());
    assert!(checkpoint.is_file());
    std::fs::remove_dir(original).unwrap();
    platform_fs::ensure_private_directory(destination).unwrap();
    std::fs::write(destination.join("unrecorded"), b"preserve").unwrap();
    assert!(resume().is_err());
    assert_eq!(
        std::fs::read(destination.join("unrecorded")).unwrap(),
        b"preserve"
    );
    std::fs::remove_file(destination.join("unrecorded")).unwrap();
    std::fs::remove_dir(destination).unwrap();
    assert_eq!(resume().unwrap(), Some(ReclaimProgress::RootRemoved));
    assert!(resume().unwrap().is_none());
    assert!(!checkpoint.exists());
}

#[test]
fn reclaim_intent_survives_projection_rename_and_refuses_changed_record() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("process-storage");
    platform_fs::ensure_private_directory(&directory).unwrap();
    let projection = uuid::Uuid::new_v4();
    let root = directory.join(projection.simple().to_string());
    platform_fs::ensure_private_directory(&root).unwrap();
    record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
    let mut record = read_launch(&root).unwrap();
    persist(&directory, &record).unwrap();
    persist(&directory, &record).unwrap();
    assert_eq!(
        observe(&directory, projection).unwrap(),
        ReclaimProgress::Prepared
    );
    let renamed = directory.join(moved_name(projection));
    std::fs::rename(&root, &renamed).unwrap();
    let path = directory.join(name(projection));
    let content = std::fs::read(&path).unwrap();
    assert_eq!(
        observe(&directory, projection).unwrap(),
        ReclaimProgress::Moved
    );
    platform_fs::ensure_private_directory(&root).unwrap();
    assert!(observe(&directory, projection).is_err());
    std::fs::remove_dir(&root).unwrap();
    record.parent_start = "replacement".to_owned();
    assert_eq!(
        persist(&directory, &record).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(path).unwrap(), content);
    assert!(renamed.join(super::super::RECORD_NAME).is_file());
}
