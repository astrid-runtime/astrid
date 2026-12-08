//! Durable reclaim intent lives beside the projection so it survives root retirement.

use super::LaunchRecord;
use astrid_core::platform_fs::{self, PrivateProjectionInspection};
use std::{ffi::OsStr, io, path::Path};

const PREFIX: &str = ".reclaim-";
#[cfg(any(windows, test))]
const DRAINED_PREFIX: &str = ".reclaim-drained-";
const SUFFIX: &str = ".json";
const MAX_INTENT_BYTES: u64 = 4096;

pub(super) fn name(projection: uuid::Uuid) -> String {
    format!("{PREFIX}{}{SUFFIX}", projection.simple())
}

pub(super) fn projection_from_reclaim_name(name: &OsStr) -> Option<uuid::Uuid> {
    let name = name.to_str()?;
    #[cfg(windows)]
    if let Some(projection) = projection_from_record_name(name, DRAINED_PREFIX) {
        return Some(projection);
    }
    projection_from_record_name(name, PREFIX)
}

fn projection_from_record_name(name: &str, prefix: &str) -> Option<uuid::Uuid> {
    let value = name.strip_prefix(prefix)?.strip_suffix(SUFFIX)?;
    uuid::Uuid::parse_str(value)
        .ok()
        .filter(|id| id.simple().to_string() == value)
}

pub(super) fn moved_name(projection: uuid::Uuid) -> String {
    format!(".retired-{}", projection.simple())
}

#[cfg(any(windows, test))]
fn drained_name(projection: uuid::Uuid) -> String {
    format!("{DRAINED_PREFIX}{}{SUFFIX}", projection.simple())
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

/// Exact private bytes authorized for a later handle-relative removal. The
/// typed fields fix the only file names that replay will be allowed to use.
#[cfg(any(windows, test))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DrainedReceipts {
    launch: Vec<u8>,
    workspace: Vec<u8>,
    owner: Vec<u8>,
    shared: Option<Vec<u8>>,
}

#[cfg(any(windows, test))]
impl DrainedReceipts {
    // A JSON byte array takes at most four bytes per input byte. The remaining
    // allowance covers the fixed field names, delimiters and optional `null`.
    const MAX_BYTES: u64 =
        4 * (super::MAX_RECORD_BYTES + 3 * super::MAX_PROVIDER_RECEIPT_BYTES) + 128;

    fn capture(
        root: &Path,
        projection: uuid::Uuid,
        expected_intent: &[u8],
        process_is_gone: impl Fn(u32, &str) -> bool,
    ) -> io::Result<Self> {
        use super::ProviderRole;

        let (record, launch) = super::read_launch_bytes_at(root, projection)?;
        if serde_json::to_vec(&record).map_err(io::Error::other)? != expected_intent
            || !process_is_gone(record.parent_pid, &record.parent_start)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim launch record or process observation changed",
            ));
        }
        let read = |role| -> io::Result<Vec<u8>> {
            let (receipt, bytes) = super::read_provider_receipt_bytes(root, &record, role)?;
            if !process_is_gone(receipt.pid, &receipt.start) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reclaim provider is not known to have exited",
                ));
            }
            Ok(bytes)
        };
        Ok(Self {
            launch,
            workspace: read(ProviderRole::Workspace)?,
            owner: read(ProviderRole::Owner)?,
            shared: record
                .mountpoints
                .fleet_shared
                .map(|_| read(ProviderRole::Shared))
                .transpose()?,
        })
    }

    fn validate(&self, projection: uuid::Uuid, intent: Option<&[u8]>) -> io::Result<LaunchRecord> {
        use super::ProviderRole;

        let record: LaunchRecord =
            serde_json::from_slice(&self.launch).map_err(io::Error::other)?;
        let matches_intent = match intent {
            Some(intent) => serde_json::to_vec(&record).map_err(io::Error::other)? == intent,
            None => true,
        };
        if self.launch.len() as u64 > super::MAX_RECORD_BYTES
            || record.projection != projection
            || record.version != super::RECORD_VERSION
            || self.shared.is_some() != record.mountpoints.fleet_shared.is_some()
            || record.parent_pid <= 1
            || record.parent_start.is_empty()
            || record.parent_start.chars().any(char::is_control)
            || !matches_intent
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "drained receipt checkpoint differs from reclaim intent",
            ));
        }
        for (role, bytes) in [
            (ProviderRole::Workspace, Some(self.workspace.as_slice())),
            (ProviderRole::Owner, Some(self.owner.as_slice())),
            (ProviderRole::Shared, self.shared.as_deref()),
        ] {
            let Some(bytes) = bytes else { continue };
            if bytes.len() as u64 > super::MAX_PROVIDER_RECEIPT_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "drained provider receipt exceeds read limit",
                ));
            }
            super::decode_provider_receipt(&record, role, record.root_identity, bytes)?;
        }
        Ok(record)
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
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
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    MountpointsRemoved,
    #[cfg(windows)]
    RootRemoved,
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
#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn reclaim_unmounted_unix(
    directory: &Path,
    canonical_directory: &Path,
    projection: uuid::Uuid,
) -> io::Result<ReclaimProgress> {
    let verify_mount_boundary = || {
        let mounts = super::MountTable::read()?;
        if mounts.at(canonical_directory) != super::MountObservation::Absent
            || !super::reclaim_observation_clear(canonical_directory, &mounts, projection)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim mount boundary changed",
            ));
        }
        Ok(())
    };
    verify_mount_boundary()?;
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    let sync = || inspection.open_writer()?.sync();
    if resume_moved(directory, projection, sync)? == ReclaimProgress::Moved {
        return drain_unix_mountpoints(directory, projection, &verify_mount_boundary);
    }

    let source = projection.simple().to_string();
    let destination = moved_name(projection);
    let original = directory.join(&source);
    let record = super::read_launch_at(&original, projection)?;
    let (parent_id, intent) = platform_fs::read_private_file_with_directory_identity(
        &directory.join(name(projection)),
        MAX_INTENT_BYTES,
    )?;
    if serde_json::to_vec(&record).map_err(io::Error::other)? != intent
        || !record.has_original_empty_mountpoints(&original)
        || !record.root_inventory_matches(&original)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "original projection no longer matches reclaim intent",
        ));
    }
    super::super::restart_identity::move_under_rechecked_boundary(
        verify_mount_boundary,
        || {
            platform_fs::move_private_child_directory(
                directory,
                parent_id,
                &source,
                &destination,
                record.root_identity,
            )
        },
        verify_mount_boundary,
    )?;
    if resume_moved(directory, projection, sync)? != ReclaimProgress::Moved {
        return Err(io::Error::other("reclaim move was not observed"));
    }
    drain_unix_mountpoints(directory, projection, &verify_mount_boundary)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn drain_unix_mountpoints(
    directory: &Path,
    projection: uuid::Uuid,
    verify_mount_boundary: &impl Fn() -> io::Result<()>,
) -> io::Result<ReclaimProgress> {
    verify_mount_boundary()?;
    let retired = directory.join(moved_name(projection));
    let record = super::read_launch_at(&retired, projection)?;
    let (_, intent) = platform_fs::read_private_file_with_directory_identity(
        &directory.join(name(projection)),
        MAX_INTENT_BYTES,
    )?;
    if serde_json::to_vec(&record).map_err(io::Error::other)? != intent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim root no longer matches intent",
        ));
    }
    for (leaf, identity) in super::super::restart_identity::reclaim_child_targets(
        (super::WORKSPACE_MOUNTPOINT, record.mountpoints.workspace),
        (super::OWNER_MOUNTPOINT, record.mountpoints.home),
        (super::SHARED_MOUNTPOINT, record.mountpoints.fleet_shared),
    ) {
        if let Some(identity) = identity {
            super::super::restart_identity::remove_after_mount_check(
                (leaf, identity),
                verify_mount_boundary,
                |(name, child)| {
                    platform_fs::remove_recorded_empty_private_child(
                        &retired,
                        record.root_identity,
                        name,
                        child,
                    )
                },
            )?;
        }
    }
    verify_mount_boundary()?;
    if !platform_fs::observe_private_directory_inventory(
        &retired,
        record.root_identity,
        drained_inventory(record.mountpoints.fleet_shared.is_some()),
    )? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected retained projection inventory",
        ));
    }
    Ok(ReclaimProgress::MountpointsRemoved)
}

#[cfg(windows)]
pub(super) fn reclaim_windows(
    directory: &Path,
    projection: uuid::Uuid,
) -> io::Result<ReclaimProgress> {
    if let Some(progress) = resume_receipt_removal(directory, projection)? {
        return Ok(progress);
    }
    let progress = reclaim_mountpoints_after_process_check(directory, projection, |pid, start| {
        super::observe_process(pid, start).original_instance_is_gone()
    })?;
    if progress != ReclaimProgress::MountpointsRemoved {
        return Ok(progress);
    }
    resume_receipt_removal(directory, projection)?
        .ok_or_else(|| io::Error::other("durable drain checkpoint disappeared"))
}

#[cfg(windows)]
fn resume_receipt_removal(
    directory: &Path,
    projection: uuid::Uuid,
) -> io::Result<Option<ReclaimProgress>> {
    let (parent, snapshot) = match platform_fs::read_private_file_with_directory_identity(
        &directory.join(drained_name(projection)),
        DrainedReceipts::MAX_BYTES,
    ) {
        Ok(observed) => observed,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let intent_leaf = name(projection);
    let intent = match platform_fs::read_private_file_with_directory_identity(
        &directory.join(&intent_leaf),
        MAX_INTENT_BYTES,
    ) {
        Ok((intent_parent, intent)) if parent == intent_parent => Some(intent),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim parent changed",
            ));
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let receipts: DrainedReceipts = serde_json::from_slice(&snapshot).map_err(io::Error::other)?;
    let record = receipts.validate(projection, intent.as_deref())?;
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    inspection.open_writer()?.sync()?;
    if platform_fs::private_directory_identity(directory)? != parent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim parent changed during sync",
        ));
    }
    let original = projection.simple().to_string();
    let retired = moved_name(projection);
    let open_retired = || {
        platform_fs::CapturedDirectory::open_retired(
            directory,
            parent,
            OsStr::new(&original),
            OsStr::new(&retired),
        )
    };
    use super::super::restart_identity::{
        ReclaimRootAction, classify_reclaim_root, retire_after_root_absence, retire_reclaim_records,
    };

    let root = open_retired()?;
    match classify_reclaim_root(root.is_some(), intent.is_some()) {
        ReclaimRootAction::RemoveRecordedRoot => {
            let root = root.ok_or_else(|| io::Error::other("recorded root disappeared"))?;
            remove_retired_projection(root, &record, &receipts)?;
        },
        ReclaimRootAction::FinishAbsentRoot => {},
        ReclaimRootAction::Preserve => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retired directory remains without reclaim intent",
            ));
        },
    }
    let sync_parent = || inspection.open_writer()?.sync();
    retire_after_root_absence(
        sync_parent,
        || Ok(open_retired()?.is_none()),
        || {
            // The checkpoint stays discoverable until intent removal is durable.
            let intent_bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
            let intent_target = (intent_leaf, intent_bytes.as_slice());
            let checkpoint_target = (drained_name(projection), snapshot.as_slice());
            retire_reclaim_records(
                &intent_target,
                &checkpoint_target,
                |(leaf, bytes): &(String, &[u8])| {
                    platform_fs::CapturedDirectory::remove_matching_private_file_under(
                        directory,
                        parent,
                        OsStr::new(leaf),
                        bytes,
                    )
                },
                sync_parent,
                sync_parent,
            )
        },
        io::Error::other("retired name appeared after removal"),
    )?;
    Ok(Some(ReclaimProgress::RootRemoved))
}

#[cfg(windows)]
fn remove_retired_projection(
    root: platform_fs::CapturedDirectory,
    record: &LaunchRecord,
    receipts: &DrainedReceipts,
) -> io::Result<()> {
    use super::ProviderRole;

    if root.identity() != record.root_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "retired projection identity changed",
        ));
    }
    let fence = root.open_paired_flush()?;
    for (name, bytes) in [
        (
            ProviderRole::Workspace.receipt_name(),
            Some(receipts.workspace.as_slice()),
        ),
        (
            ProviderRole::Owner.receipt_name(),
            Some(receipts.owner.as_slice()),
        ),
        (
            ProviderRole::Shared.receipt_name(),
            receipts.shared.as_deref(),
        ),
        (super::RECORD_NAME, Some(receipts.launch.as_slice())),
        (
            platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME,
            Some(&[][..]),
        ),
    ] {
        if let Some(bytes) = bytes {
            root.remove_matching_private_file(OsStr::new(name), bytes)?;
        }
    }
    fence.flush()?;
    if !root.private_inventory_matches(&[])? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected retained entry after receipt removal",
        ));
    }
    drop(fence);
    root.remove_empty()
}

#[cfg(windows)]
fn reclaim_mountpoints_after_process_check(
    directory: &Path,
    projection: uuid::Uuid,
    process_is_gone: impl Fn(u32, &str) -> bool,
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
    let receipts = DrainedReceipts::capture(&destination, projection, &intent, process_is_gone)?;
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
    let snapshot = serde_json::to_vec(&receipts).map_err(io::Error::other)?;
    persist_bytes_at(
        directory,
        &drained_name(projection),
        &snapshot,
        DrainedReceipts::MAX_BYTES,
    )?;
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
    let expected = serde_json::to_vec(record).map_err(io::Error::other)?;
    persist_bytes_at(directory, leaf, &expected, MAX_INTENT_BYTES)
}

fn persist_bytes_at(directory: &Path, leaf: &str, expected: &[u8], limit: u64) -> io::Result<()> {
    let relative = Path::new(leaf);
    let path = directory.join(relative);
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    let writer = inspection.open_writer()?;
    match platform_fs::read_private_file_with_directory_identity(&path, limit) {
        Ok((_, existing)) if existing == expected => writer.sync(),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "reclaim intent differs",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => writer.write(relative, expected),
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
    fn failed_mount_check_prevents_removal_of_the_recorded_target() {
        use super::super::super::restart_identity::remove_after_mount_check;

        let target = ("workspace", 35);
        assert_eq!(
            remove_after_mount_check(target, || Err("mounted"), |_| panic!("remove on failure")),
            Err("mounted")
        );
        assert_eq!(
            remove_after_mount_check(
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
        let replay = |before, movement, after| {
            move_under_rechecked_boundary(
                || {
                    calls.borrow_mut().push("before");
                    before
                },
                || {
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
                || {
                    calls.borrow_mut().push("sync");
                    sync_result
                },
                || {
                    calls.borrow_mut().push("observe");
                    observed
                },
                || {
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
                &"intent",
                &"checkpoint",
                |record: &&str| {
                    calls.borrow_mut().push(*record);
                    Ok(())
                },
                || {
                    calls.borrow_mut().push("intent fence");
                    fence_result
                },
                || {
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
        assert!(
            projection_from_record_name(&format!("{checkpoint}.tmp"), DRAINED_PREFIX).is_none()
        );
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
        let persist =
            |bytes: &[u8]| persist_bytes_at(&root, leaf, bytes, DrainedReceipts::MAX_BYTES);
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
        let observations = std::cell::Cell::new(0);
        let fail_after_first_removal = || {
            observations.set(observations.get() + 1);
            if observations.get() == 3 {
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
        assert!(drain_unix_mountpoints(&directory, projection, &fail_after_first_removal).is_err());
        assert!(!retired.join(super::super::WORKSPACE_MOUNTPOINT).exists());
        assert!(retired.join(super::super::OWNER_MOUNTPOINT).exists());
        assert_eq!(reclaim().unwrap(), ReclaimProgress::MountpointsRemoved);
        assert_eq!(reclaim().unwrap(), ReclaimProgress::MountpointsRemoved);
        assert!(!root.exists());
        assert_eq!(
            platform_fs::private_directory_identity(&retired).unwrap(),
            record.root_identity
        );
        assert!(!retired.join(super::super::WORKSPACE_MOUNTPOINT).exists());
        assert!(!retired.join(super::super::OWNER_MOUNTPOINT).exists());
        assert!(retired.join(super::super::RECORD_NAME).is_file());
        assert!(directory.join(name(projection)).is_file());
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
        let reclaim =
            || reclaim_mountpoints_after_process_check(&directory, projection, |_, _| true);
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
            std::fs::read(destination.join(platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME))
                .unwrap(),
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
}
