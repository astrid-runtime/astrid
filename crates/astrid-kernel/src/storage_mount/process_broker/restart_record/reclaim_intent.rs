//! Durable reclaim intent lives beside the projection so it survives root retirement.

use super::LaunchRecord;
use astrid_core::platform_fs::{self, PrivateProjectionInspection};
use std::{ffi::OsStr, io, path::Path};

const PREFIX: &str = ".reclaim-";
const SUFFIX: &str = ".json";
const MAX_INTENT_BYTES: u64 = 4096;

pub(super) fn name(projection: uuid::Uuid) -> String {
    format!("{PREFIX}{}{SUFFIX}", projection.simple())
}

pub(super) fn projection_from_intent_name(name: &OsStr) -> Option<uuid::Uuid> {
    let value = name.to_str()?.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    uuid::Uuid::parse_str(value)
        .ok()
        .filter(|id| id.simple().to_string() == value)
}

pub(super) fn moved_name(projection: uuid::Uuid) -> String {
    format!(".retired-{}", projection.simple())
}

#[cfg(windows)]
fn drained_name(projection: uuid::Uuid) -> String {
    format!(".reclaim-drained-{}{SUFFIX}", projection.simple())
}

#[cfg(windows)]
pub(super) fn with_private_transaction_lock<'a>(
    root: &Path,
    expected: &[&'a str],
) -> Option<Vec<&'a str>> {
    let name = platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME;
    let inspection = PrivateProjectionInspection::try_open(root).ok()?;
    if !inspection.matches_private_file(Path::new(name), &[]).ok()? {
        return None;
    }
    let mut names = expected.to_vec();
    names.push(name);
    Some(names)
}

#[cfg(windows)]
fn drained_inventory(has_shared: bool) -> &'static [&'static str] {
    const PERSONAL: &[&str] = &[
        super::RECORD_NAME,
        super::ProviderRole::Workspace.receipt_name(),
        super::ProviderRole::Owner.receipt_name(),
    ];
    const FLEET: &[&str] = &[
        super::RECORD_NAME,
        super::ProviderRole::Workspace.receipt_name(),
        super::ProviderRole::Owner.receipt_name(),
        super::ProviderRole::Shared.receipt_name(),
    ];
    if has_shared { FLEET } else { PERSONAL }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReclaimProgress {
    Prepared,
    Moved,
    #[cfg(windows)]
    MountpointsRemoved,
}

pub(super) fn observe(directory: &Path, projection: uuid::Uuid) -> io::Result<ReclaimProgress> {
    let path = directory.join(name(projection));
    let (_, contents) =
        platform_fs::read_private_file_with_directory_identity(&path, MAX_INTENT_BYTES)?;
    let intended: LaunchRecord = serde_json::from_slice(&contents).map_err(io::Error::other)?;
    if intended.projection != projection {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim intent name mismatch",
        ));
    }
    let source = directory.join(projection.simple().to_string());
    let destination = directory.join(moved_name(projection));
    let exists = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    };
    let (retained, progress) = match (exists(&source)?, exists(&destination)?) {
        (true, false) => (source, ReclaimProgress::Prepared),
        (false, true) => (destination, ReclaimProgress::Moved),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ambiguous reclaim root",
            ));
        },
    };
    let observed = super::read_launch_at(&retained, projection)?;
    if serde_json::to_vec(&observed).map_err(io::Error::other)? != contents {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim root differs from intent",
        ));
    }
    Ok(progress)
}

/// Only a validated moved root needs to commit the parent namespace again.
#[cfg(any(windows, test))]
fn resume_moved(
    directory: &Path,
    projection: uuid::Uuid,
    sync: impl FnOnce() -> io::Result<()>,
) -> io::Result<ReclaimProgress> {
    let progress = observe(directory, projection)?;
    if super::super::restart_identity::must_refence_reclaim(progress == ReclaimProgress::Moved) {
        sync()?;
        if observe(directory, projection)? != ReclaimProgress::Moved {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim move changed during sync",
            ));
        }
    }
    Ok(progress)
}

#[cfg(windows)]
pub(super) fn resume(directory: &Path, projection: uuid::Uuid) -> io::Result<ReclaimProgress> {
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    resume_moved(directory, projection, || inspection.open_writer()?.sync())
}

#[cfg(windows)]
pub(super) fn reclaim_mountpoints(
    directory: &Path,
    projection: uuid::Uuid,
) -> io::Result<ReclaimProgress> {
    let progress = resume(directory, projection)?;
    if progress != ReclaimProgress::Moved {
        return Ok(progress);
    }
    let destination = directory.join(moved_name(projection));
    let record = super::read_launch_at(&destination, projection)?;
    let (_, intent) = platform_fs::read_private_file_with_directory_identity(
        &directory.join(name(projection)),
        MAX_INTENT_BYTES,
    )?;
    if serde_json::to_vec(&record).map_err(io::Error::other)? != intent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim record changed",
        ));
    }
    let expected = with_private_transaction_lock(
        &destination,
        drained_inventory(record.mountpoints.fleet_shared.is_some()),
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected private transaction lock",
        )
    })?;
    let root = platform_fs::CapturedDirectory::open(&destination)?;
    if root.identity() != record.root_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim root changed",
        ));
    }
    let fence = root.open_paired_flush()?;
    fence.flush()?;
    for (name, identity) in super::super::restart_identity::reclaim_child_targets(
        (super::WORKSPACE_MOUNTPOINT, record.mountpoints.workspace),
        (super::OWNER_MOUNTPOINT, record.mountpoints.home),
        (super::SHARED_MOUNTPOINT, record.mountpoints.fleet_shared),
    ) {
        if let Some(identity) = identity {
            root.remove_recorded_empty_child(OsStr::new(name), identity)?;
        }
    }
    fence.flush()?;
    let exact = root.private_inventory_matches(&expected)?;
    if !super::super::restart_identity::may_record_mountpoints_removed(exact) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected retained projection inventory",
        ));
    }
    persist_at(directory, &drained_name(projection), &record)?;
    Ok(ReclaimProgress::MountpointsRemoved)
}

#[cfg(windows)]
pub(super) fn move_original(directory: &Path, record: &LaunchRecord) -> io::Result<()> {
    if resume(directory, record.projection)? == ReclaimProgress::Moved {
        return Ok(());
    }
    let source = directory.join(record.projection.simple().to_string());
    let destination = directory.join(moved_name(record.projection));
    let mut captured = platform_fs::CapturedDirectory::open(&source)?;
    if captured.identity() != record.root_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim source changed",
        ));
    }
    captured.rename_to(&destination)?;
    drop(captured);
    if resume(directory, record.projection)? != ReclaimProgress::Moved {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim move was not observed",
        ));
    }
    Ok(())
}

pub(super) fn persist(directory: &Path, record: &LaunchRecord) -> io::Result<()> {
    persist_at(directory, &name(record.projection), record)
}

fn persist_at(directory: &Path, leaf: &str, record: &LaunchRecord) -> io::Result<()> {
    let relative = Path::new(leaf);
    let path = directory.join(relative);
    let expected = serde_json::to_vec(record).map_err(io::Error::other)?;
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    let writer = inspection.open_writer()?;
    match platform_fs::read_private_file_with_directory_identity(&path, MAX_INTENT_BYTES) {
        Ok((_, existing)) if existing == expected => writer.sync(),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "reclaim intent differs",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => writer.write(relative, &expected),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_mount::process_broker::restart_record::{
        read_launch, record_launch, tests::prepare_test_layout,
    };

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
        for role in [
            super::super::ProviderRole::Workspace,
            super::super::ProviderRole::Owner,
        ] {
            platform_fs::atomic_write_private_file(&root.join(role.receipt_name()), b"fixture")
                .unwrap();
        }
        let record = read_launch(&root).unwrap();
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
        assert!(reclaim_mountpoints(&directory, projection).is_err());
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
        assert!(reclaim_mountpoints(&directory, projection).is_err());
        assert_eq!(std::fs::read(&extra).unwrap(), b"preserve");
        assert!(!directory.join(drained_name(projection)).exists());
        std::fs::remove_file(extra).unwrap();
        assert_eq!(
            reclaim_mountpoints(&directory, projection).unwrap(),
            ReclaimProgress::MountpointsRemoved
        );
        assert_eq!(
            reclaim_mountpoints(&directory, projection).unwrap(),
            ReclaimProgress::MountpointsRemoved
        );
        assert!(directory.join(drained_name(projection)).exists());
        let lock = destination.join(platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME);
        std::fs::write(&lock, b"unexpected lock data").unwrap();
        assert!(reclaim_mountpoints(&directory, projection).is_err());
        assert_eq!(std::fs::read(lock).unwrap(), b"unexpected lock data");
        assert!(!owner.exists());
        assert!(destination.join(super::super::RECORD_NAME).exists());
        assert!(directory.join(name(projection)).exists());
        assert!(!owner.exists());
        assert!(destination.join(super::super::RECORD_NAME).exists());
        assert!(directory.join(name(projection)).exists());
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
}
