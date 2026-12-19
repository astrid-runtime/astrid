use super::super::super::{OWNER_MOUNTPOINT, ProviderRole, RECORD_NAME, WORKSPACE_MOUNTPOINT};
use super::*;

/// A relocated root with its recorded mountpoints and provider receipts.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct MovedRoot {
    _temporary: tempfile::TempDir,
    directory: std::path::PathBuf,
    projection: uuid::Uuid,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl MovedRoot {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("process-storage");
        let projection = uuid::Uuid::new_v4();
        let root = directory.join(projection.simple().to_string());
        platform_fs::ensure_private_directory(&root).unwrap();
        record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
        let record = read_launch(&root).unwrap();
        write_test_receipt(&root, &record, ProviderRole::Workspace);
        write_test_receipt(&root, &record, ProviderRole::Owner);
        persist(&directory, &record).unwrap();
        platform_fs::move_private_child_directory(
            &directory,
            platform_fs::private_directory_identity(&directory).unwrap(),
            &projection.simple().to_string(),
            &moved_name(projection),
            record.root_identity,
        )
        .unwrap();
        Self {
            _temporary: temporary,
            directory,
            projection,
        }
    }

    fn retired(&self) -> std::path::PathBuf {
        self.directory.join(moved_name(self.projection))
    }

    fn mountpoints(&self) -> (bool, bool) {
        (
            self.retired().join(WORKSPACE_MOUNTPOINT).is_dir(),
            self.retired().join(OWNER_MOUNTPOINT).is_dir(),
        )
    }

    fn checkpoint(&self) -> std::path::PathBuf {
        self.directory.join(drained_name(self.projection))
    }

    /// Bytes of every record still present in the relocated root.
    fn surviving_receipts(&self) -> Vec<(String, Vec<u8>)> {
        [
            ProviderRole::Workspace.receipt_name(),
            ProviderRole::Owner.receipt_name(),
            RECORD_NAME,
        ]
        .into_iter()
        .map(str::to_owned)
        .filter_map(|leaf| {
            std::fs::read(self.retired().join(&leaf))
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
fn unix_reclaim_resumes_after_each_mount_boundary_check_fails() {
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
    assert_eq!(checks, 5);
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
    assert_eq!(checks, 9);
    for attempt in 0..checks {
        let root = MovedRoot::new();
        root.drain(|| Ok(())).unwrap();
        let checkpoint = std::fs::read(root.checkpoint()).unwrap();
        let receipts = root.surviving_receipts();
        assert!(root.resume(boundary_failing_at(attempt)).is_err());
        assert_eq!(std::fs::read(root.checkpoint()).unwrap(), checkpoint);
        // The surviving records are the exact suffix in removal order.
        let removed = match attempt {
            0 | 1 => 0,
            2 => 1,
            3 => 2,
            _ => 3,
        };
        assert_eq!(
            root.surviving_receipts(),
            receipts[removed..],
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
