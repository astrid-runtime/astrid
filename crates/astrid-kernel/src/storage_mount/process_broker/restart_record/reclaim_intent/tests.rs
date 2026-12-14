use super::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tests/boundary_replay.rs"]
mod boundary_replay;
use crate::storage_mount::process_broker::restart_record::{
    read_launch, record_launch, tests::prepare_test_layout,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn fresh_reclaim_boundary_uses_one_snapshot_for_the_selected_projection() {
    use super::super::super::restart_identity::check_fresh_reclaim_boundary;
    use std::cell::Cell;

    let target = ("process-storage", uuid::Uuid::new_v4());
    let calls = Cell::new(0);
    for outcome in [
        Err("read failed"),
        Ok((false, true, true)),
        Ok((true, false, true)),
        Ok((true, true, false)),
        Ok((true, true, true)),
    ] {
        let read = || {
            calls.set(calls.get() + 1);
            outcome
        };
        let result = check_fresh_reclaim_boundary(
            &target,
            read,
            |snapshot, selected| {
                assert_eq!(*selected, target);
                snapshot.0
            },
            |snapshot, selected| {
                assert_eq!(*selected, target);
                snapshot.1
            },
            |snapshot, selected| {
                assert_eq!(*selected, target);
                snapshot.2
            },
            || "boundary changed",
        );
        assert_eq!(
            result,
            outcome.and_then(|flags| {
                if flags == (true, true, true) {
                    Ok(())
                } else {
                    Err("boundary changed")
                }
            })
        );
    }
    assert_eq!(calls.get(), 5);
}

#[test]
fn failed_mount_check_prevents_removal_of_the_recorded_target() {
    use super::super::super::restart_identity::mutate_after_mount_check;

    let target = ("workspace", 35);
    assert_eq!(
        mutate_after_mount_check(target, || Err("mounted"), |_| panic!("remove on failure")),
        Err("mounted")
    );
    assert_eq!(
        mutate_after_mount_check(
            target,
            || Ok(()),
            |observed| {
                assert_eq!(observed, target);
                Err("nonempty")
            }
        ),
        Err("nonempty")
    );
}

#[test]
fn relocation_completes_only_with_a_clear_boundary_on_both_sides() {
    use super::super::super::restart_identity::move_under_rechecked_boundary;
    use std::cell::RefCell;

    let calls = RefCell::new(Vec::new());
    let target = ("original", "retired", 35);
    let replay = |before, movement, after| {
        move_under_rechecked_boundary(
            target,
            || {
                calls.borrow_mut().push("before");
                before
            },
            |selected| {
                assert_eq!(selected, target);
                calls.borrow_mut().push("move");
                movement
            },
            || {
                calls.borrow_mut().push("after");
                after
            },
        )
    };
    assert_eq!(replay(Err("blocked"), Ok(()), Ok(())), Err("blocked"));
    assert_eq!(calls.replace(Vec::new()), ["before"]);
    assert_eq!(replay(Ok(()), Err("occupied"), Ok(())), Err("occupied"));
    assert_eq!(calls.replace(Vec::new()), ["before", "move"]);
    assert_eq!(replay(Ok(()), Ok(()), Err("mounted")), Err("mounted"));
    assert_eq!(calls.replace(Vec::new()), ["before", "move", "after"]);
    assert_eq!(replay(Ok(()), Ok(()), Ok(())), Ok(()));
    assert_eq!(calls.into_inner(), ["before", "move", "after"]);
}

#[test]
fn terminal_replay_preserves_present_root_without_intent() {
    use super::super::super::restart_identity::{ReclaimRootAction, classify_reclaim_root};

    assert!(matches!(
        classify_reclaim_root(true, false),
        ReclaimRootAction::Preserve
    ));
    assert!(matches!(
        classify_reclaim_root(true, true),
        ReclaimRootAction::RemoveRecordedRoot
    ));
    assert!(matches!(
        classify_reclaim_root(false, false),
        ReclaimRootAction::FinishAbsentRoot
    ));
    assert!(matches!(
        classify_reclaim_root(false, true),
        ReclaimRootAction::FinishAbsentRoot
    ));
}

#[test]
fn terminal_replay_needs_absence_observed_after_successful_root_fence() {
    use super::super::super::restart_identity::retire_after_root_absence;
    use std::cell::RefCell;

    let calls = RefCell::new(Vec::new());
    let replay = |sync_result, observed| {
        retire_after_root_absence(
            &("parent", "original", "retired"),
            |target| {
                assert_eq!(*target, ("parent", "original", "retired"));
                calls.borrow_mut().push("sync");
                sync_result
            },
            |target| {
                assert_eq!(*target, ("parent", "original", "retired"));
                calls.borrow_mut().push("observe");
                observed
            },
            |target| {
                assert_eq!(*target, ("parent", "original", "retired"));
                calls.borrow_mut().push("retire");
                Ok(())
            },
            "occupied",
        )
    };
    assert_eq!(replay(Err("sync failed"), Ok(true)), Err("sync failed"));
    assert_eq!(calls.replace(Vec::new()), ["sync"]);
    for (observed, expected) in [(Ok(false), "occupied"), (Err("unknown"), "unknown")] {
        assert_eq!(replay(Ok(()), observed), Err(expected));
        assert_eq!(calls.replace(Vec::new()), ["sync", "observe"]);
    }
    assert_eq!(replay(Ok(()), Ok(true)), Ok(()));
    assert_eq!(calls.into_inner(), ["sync", "observe", "retire"]);
}

#[test]
fn terminal_replay_preserves_checkpoint_when_intent_fence_fails() {
    use super::super::super::restart_identity::retire_reclaim_records;
    use std::cell::RefCell;

    let calls = RefCell::new(Vec::new());
    let replay = |fence_result| {
        retire_reclaim_records(
            &35,
            &"intent",
            &"checkpoint",
            |parent, record: &&str| {
                assert_eq!(*parent, 35);
                calls.borrow_mut().push(*record);
                Ok(())
            },
            |parent| {
                assert_eq!(*parent, 35);
                calls.borrow_mut().push("intent fence");
                fence_result
            },
            |parent| {
                assert_eq!(*parent, 35);
                calls.borrow_mut().push("checkpoint fence");
                Ok(())
            },
        )
    };

    assert_eq!(replay(Err("interrupted fence")), Err("interrupted fence"));
    assert_eq!(calls.replace(Vec::new()), ["intent", "intent fence"]);
    assert_eq!(replay(Ok(())), Ok(()));
    assert_eq!(
        calls.into_inner(),
        ["intent", "intent fence", "checkpoint", "checkpoint fence"]
    );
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
    #[cfg(windows)]
    assert_eq!(
        projection_from_reclaim_name(OsStr::new(&checkpoint)),
        Some(projection)
    );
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

    let changed = resume_moved(&directory, projection, || std::fs::rename(&moved, &root));
    assert!(matches!(changed, Err(error) if error.kind() == io::ErrorKind::InvalidData));
    assert_eq!(
        observe(&directory, projection).unwrap(),
        ReclaimProgress::Prepared
    );
    std::fs::rename(&root, &moved).unwrap();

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
    assert!(
        DrainedReceipts::capture(&root, projection, b"different intent", |_, _| {
            panic!("mismatched intent reached process observation")
        })
        .is_err()
    );
    assert!(DrainedReceipts::capture(&root, projection, &intent, |pid, _| pid != 42).is_err());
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
    reopened.shared = Some(workspace);
    let Err(unexpected_shared) = reopened.validate(projection, Some(&intent)) else {
        panic!("unexpected Fleet receipt was accepted");
    };
    assert_eq!(unexpected_shared.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        unexpected_shared.to_string(),
        "drained receipt checkpoint differs from reclaim intent"
    );
    reopened.shared = None;
    let oversized = vec![
        b' ';
        usize::try_from(super::super::MAX_PROVIDER_RECEIPT_BYTES)
            .unwrap()
            .strict_add(1)
    ];
    let saved_workspace = std::mem::replace(&mut reopened.workspace, oversized);
    let Err(oversized_receipt) = reopened.validate(projection, Some(&intent)) else {
        panic!("oversized provider receipt was accepted");
    };
    assert_eq!(oversized_receipt.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        oversized_receipt.to_string(),
        "drained provider receipt exceeds read limit"
    );
    reopened.workspace = saved_workspace;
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

    let retained_parent = directory.with_extension("retained");
    let checks = std::cell::Cell::new(0u8);
    let replaced = resume_unix_receipts(directory, projection, || {
        checks.set(checks.get().strict_add(1));
        if checks.get() == 2 {
            std::fs::rename(directory, &retained_parent)?;
            platform_fs::ensure_private_directory(directory)?;
            platform_fs::atomic_write_private_file(&checkpoint, &saved_checkpoint)?;
            platform_fs::atomic_write_private_file(&intent, &supplied_intent)?;
        }
        Ok(())
    });
    let error = replaced.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "absence parent changed");
    for parent in [directory, retained_parent.as_path()] {
        assert_eq!(
            std::fs::read(parent.join(name(projection))).unwrap(),
            supplied_intent
        );
        assert_eq!(
            std::fs::read(parent.join(drained_name(projection))).unwrap(),
            saved_checkpoint
        );
    }
    std::fs::remove_file(&intent).unwrap();
    std::fs::remove_file(&checkpoint).unwrap();
    std::fs::remove_dir(directory).unwrap();
    std::fs::rename(retained_parent, directory).unwrap();
    std::fs::remove_file(&intent).unwrap();

    assert_eq!(resume().unwrap(), Some(ReclaimProgress::RootRemoved));
    assert!(!checkpoint.exists());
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
    let altered = serde_json::to_vec(&record).unwrap();
    platform_fs::atomic_write_private_file(&renamed.join(super::super::RECORD_NAME), &altered)
        .unwrap();
    let error = observe(&directory, projection).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "reclaim root differs from intent");
    assert_eq!(
        persist(&directory, &record).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(path).unwrap(), content);
    assert!(renamed.join(super::super::RECORD_NAME).is_file());
}

#[path = "tests/main_reclaim.rs"]
mod main_reclaim;
