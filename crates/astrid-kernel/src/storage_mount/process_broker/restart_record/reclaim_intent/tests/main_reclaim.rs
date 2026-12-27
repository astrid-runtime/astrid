use super::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::storage_mount::process_broker::restart_record::inspect_previous_launches;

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
        write_test_receipt(&root, &record, super::super::super::ProviderRole::Workspace);
        write_test_receipt(&root, &record, super::super::super::ProviderRole::Owner);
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
        let record = super::super::super::read_launch_at(&retired, projection).unwrap();
        write_test_receipt(
            &retired,
            &record,
            super::super::super::ProviderRole::Workspace,
        );
        write_test_receipt(&retired, &record, super::super::super::ProviderRole::Owner);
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
                .join(super::super::super::WORKSPACE_MOUNTPOINT)
                .is_dir(),
            self.retired()
                .join(super::super::super::OWNER_MOUNTPOINT)
                .is_dir(),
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
            super::super::super::RECORD_NAME,
            super::super::super::ProviderRole::Workspace.receipt_name(),
            super::super::super::ProviderRole::Owner.receipt_name(),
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
            super::super::super::report_retired_root(
                &directory,
                projection,
                &retired,
                mount_blocked,
            );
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
